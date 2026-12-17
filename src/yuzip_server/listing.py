# —— 职责：列表解析与体积守卫：7z 列表、缓存、压缩比与预合并检查 ——

import bisect
import collections
import hashlib
import os
import struct
import subprocess
import threading
import time

from . import config as _yz_config

def _pwd_arg(password):
    """7-Zip -p 载体：-p 传参与缓存键共用同一口径。"""
    return _yz_settings.sevenz_password_arg(password or "")


# 分片共用同一命名空间，sevenz_password_arg 直接用 settings 的定义。

def _zip_listing_entries(zf):
    """把 zipfile 成员转换为统一的列表条目结构。"""
    return [{"Path": zi.filename, "Size": str(zi.file_size),
             "Folder": zi.is_dir(), "Attributes": "D" if zi.is_dir() else ""}
            for zi in zf.infolist()]

def parse_7z_listing(out):
    """解析 l -slt 的输出为成员条目，只取分隔行之后的分块。"""
    entries, cur, started = [], {}, False
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("----------"):
            started = True
            cur = {}
            continue
        if not started:
            continue
        if not stripped:
            if cur.get("Path"):
                entries.append(cur)
            cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    if cur.get("Path"):
        entries.append(cur)
    # Folder 字段在 24.x 输出 +/-、旧版输出 True/False，需显式解析。
    for e in entries:
        attrs = e.get("Attributes", "") or ""
        folder = e.get("Folder")
        if isinstance(folder, str):
            folder = folder.strip().lower() in ("+", "true", "yes", "1")
        e["Folder"] = bool(folder or attrs.lstrip().startswith("D") or
                           " D " in (" " + attrs + " "))
    folders = [e for e in entries if e["Folder"]]
    if folders:
        # 索引路径后二分求前缀总和，避免 O(n²)。
        pairs = sorted((x["Path"], int(float(x.get("Size", 0) or 0)))
                       for x in entries if not x["Folder"])
        paths = [p for p, _ in pairs]
        cumulative = [0]
        for _, size in pairs:
            cumulative.append(cumulative[-1] + size)
        for e in folders:
            prefix = e["Path"].rstrip("/") + "/"
            lo = bisect.bisect_left(paths, prefix)
            hi = bisect.bisect_right(paths, prefix + "\U0010ffff")
            under = cumulative[hi] - cumulative[lo]
            own = int(float(e.get("Size", 0) or 0))
            e["Size"] = max(own, under)
        entries.sort(key=lambda x: (not x["Folder"], x["Path"].lower()))
    return entries

# 列目录短缓存：同一归档常被列多次，7z l 对大包/网络盘不便宜，
# tar 流还要整包解压；键含 realpath/size/mtime/密码指纹/强制类型，命中浅拷贝。
_LIST_CACHE = collections.OrderedDict()
_LIST_CACHE_LOCK = threading.Lock()
_LIST_CACHE_TTL = 600.0
_LIST_CACHE_MAX_KEYS = 24
_LIST_CACHE_MAX_ENTRIES = 120000

def _list_cache_key(path, password="", forced_type=""):
    try:
        st = os.stat(path)
    except OSError:
        return None
    pwd = ""
    if password:
        pwd = hashlib.sha256(password.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    return (os.path.realpath(path), st.st_size, st.st_mtime_ns, pwd, forced_type or "")

def _list_cache_get(key):
    if not key:
        return None
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        item = _LIST_CACHE.get(key)
        if not item:
            return None
        if now - item[0] > _LIST_CACHE_TTL:
            _LIST_CACHE.pop(key, None)
            return None
        _LIST_CACHE.move_to_end(key)
        # 条目是扁平 dict，顶层浅拷贝即与缓存隔离；
        # 调用方改写顶层字段不会回写缓存，无需 deepcopy。
        return [dict(e) for e in item[1]]

def _list_cache_put(key, entries):
    if not key or not entries or len(entries) > _LIST_CACHE_MAX_ENTRIES:
        return
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        _LIST_CACHE[key] = (now, [dict(e) for e in entries])
        _LIST_CACHE.move_to_end(key)
        while len(_LIST_CACHE) > _LIST_CACHE_MAX_KEYS:
            _LIST_CACHE.popitem(last=False)
        total = sum(len(v[1]) for v in _LIST_CACHE.values())
        while total > _LIST_CACHE_MAX_ENTRIES and _LIST_CACHE:
            _oldest, _item = _LIST_CACHE.popitem(last=False)
            total -= len(_item[1])

# 解压前安全/体积判定缓存，超大归档免再整包解一遍。
_LIST_VERDICTS = collections.OrderedDict()
_LIST_VERDICT_TTL = 600.0
_LIST_VERDICT_MAX = 64

def _verdict_get(key):
    if not key:
        return None
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        item = _LIST_VERDICTS.get(key)
        if not item:
            return None
        if now - item[0] > _LIST_VERDICT_TTL:
            _LIST_VERDICTS.pop(key, None)
            return None
        return item[1]

def _verdict_put(key, total):
    if not key:
        return
    with _LIST_CACHE_LOCK:
        _LIST_VERDICTS[key] = (time.monotonic(), total)
        _LIST_VERDICTS.move_to_end(key)
        while len(_LIST_VERDICTS) > _LIST_VERDICT_MAX:
            _LIST_VERDICTS.popitem(last=False)


def _tar_list_pipeline(job, path):
    """把外层流展开成 tar 后交给 7z 列目录；返回 -slt 原始输出。"""
    p1 = subprocess.Popen([_yz_config.SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen([_yz_config.SEVENZ, "l", "-slt", "-ttar", "-si"], stdin=p1.stdout,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="surrogateescape")
    p1.stdout.close()
    _yz_core._job_update(job, procs=[p1, p2], proc=p2)
    out = _yz_runner._pump_pipeline(job, [p1, p2], stream=p2.stdout, collect=True)
    if job.get("cancelled"):
        raise RuntimeError("任务已取消")
    if p1.returncode not in (0, 1, None):
        raise RuntimeError("无法读取压缩包：数据流校验未通过（退出码 %d），文件可能已损坏或被截断"
                           % p1.returncode)
    return out

def _normalize_member_path(name):
    """统一成员路径口径：/ 分隔、去空段与首尾斜杠，与前端 selected 一致。"""
    return "/".join(p for p in str(name).replace("\\", "/").split("/")
                    if p and p != ".")

def _selected_member_size(items, wanted):
    """按选中成员估算解压体积（目录计入其下所有文件）；匹配不到成员返回 None 回退整包。"""
    if not wanted:
        return None
    total, matched = 0, False
    for raw_name, size, is_dir in items:
        if is_dir:
            continue
        names = (raw_name,) if isinstance(raw_name, str) else raw_name
        hit = False
        for name in names:
            norm = _normalize_member_path(name)
            if not norm:
                continue
            if norm in wanted:
                hit = True
                break
            # 目录选中：按 / 逐级回退查 wanted，避免每个成员都遍历全部选中项（O(成员×选中)）。
            idx = norm.rfind("/")
            while idx > 0:
                if norm[:idx] in wanted:
                    hit = True
                    break
                idx = norm.rfind("/", 0, idx)
            if hit:
                break
        if hit:
            matched = True
            try:
                total += int(float(size or 0))
            except (TypeError, ValueError):
                pass
    return total if matched else None

def _ratio_guard(plain, packed):
    """按整包体积与压缩体积之比拦截压缩炸弹；拿不到压缩体积不判断。"""
    if packed <= 0 or plain <= 0:
        return
    if plain > packed * _yz_core.EXTRACT_MAX_RATIO:
        raise _yz_extract.ExtractLimitExceeded(
            "压缩比异常（解压后约 %s，压缩包仅 %s，超过 %d 倍），疑似压缩炸弹，已中止"
            % (_yz_extract._human_bytes(plain), _yz_extract._human_bytes(packed), _yz_core.EXTRACT_MAX_RATIO))


def _load_entries(path, job=None, password_arg="", forced_type=""):
    """列目录：先读缓存，未命中再 l -slt；ZIP 列不出时用 SplitReader 直读兜底。"""
    key = _list_cache_key(path, password_arg, forced_type)
    entries = _list_cache_get(key)
    if entries is not None:
        return entries
    args = ["l", "-slt"]
    if forced_type:
        args.insert(1, "-t%s" % forced_type)
    stdin_data = None
    if password_arg:
        raw = password_arg.encode("utf-8", "surrogateescape")
        if b"\n" in raw or b"\r" in raw:
            raise ValueError("密码不支持包含换行符或回车，请修改密码后重试")
        stdin_data = raw + b"\n"
    args += ["--", path]
    _rc, out = _yz_runner.run7z(args, job=job, capture_log=False, stdin_data=stdin_data)
    entries = parse_7z_listing(out)
    if not entries and _yz_format.is_zip(path):
        try:
            with _yz_splitstream.zip_open(path) as zf:
                entries = _zip_listing_entries(zf)
        except Exception:
            entries = []
    if entries:
        _list_cache_put(key, entries)
    return entries

def _check_archive_members(entries, total, link_getter, size_confirmed=False,
                           unsafe_message="归档包含不安全的成员路径或链接，已拒绝解压",
                           members=None, fallback_size=0):
    """体积守卫共用成员判定：拒绝绝对路径/../链接，累加 Size；超限未确认抛 SizeConfirmRequired。"""
    packed = 0
    for e in entries:
        raw = e.get("Path") or ""
        name = raw.replace("\\", "/")
        parts = [p for p in name.split("/") if p]
        if name.startswith("/") or ".." in parts or link_getter(e):
            raise _yz_extract.ExtractLimitExceeded(unsafe_message)
        if e.get("Folder"):
            continue
        try:
            total += int(float(e.get("Size", 0) or 0))
        except (TypeError, ValueError):
            pass
        # 压缩比：各 solid 块首成员的 Packed Size 累加；缺字段按 0 计。
        try:
            packed += int(float(e.get("Packed Size", 0) or 0))
        except (TypeError, ValueError):
            pass
    _ratio_guard(total, packed)
    size = total
    if members:
        wanted = {_normalize_member_path(m) for m in members}
        items = [((e.get("Path") or "", e.get("FixedPath") or ""),
                  e.get("Size", 0), bool(e.get("Folder"))) for e in entries]
        selected = _selected_member_size(items, wanted)
        if selected is not None:
            size = selected
    # 列表拿不到体积时用归档磁盘大小作保守下限。
    if size <= 0 and fallback_size > 0:
        size = fallback_size
    if not size_confirmed and size > _yz_core.EXTRACT_MAX_BYTES:
        raise _yz_extract.SizeConfirmRequired(size)
    return size

def _archive_size_guard(zpath, job=None, password=None, forced_type=None,
                        size_confirmed=False, members=None):
    """7z 主路径解压前预估总体积并做体积/路径守卫，返回 (总体积, 成员条目)。"""
    password_arg = _pwd_arg(password)
    entries = _load_entries(zpath, job, password_arg, forced_type or "")
    # 列不出成员时不阻断，交给后续解压命令报错；用归档磁盘大小作保守体积兜底。
    try:
        fallback = os.path.getsize(zpath)
    except OSError:
        fallback = 0
    total = _check_archive_members(
        entries, 0, lambda e: bool(e.get("LinkTarget")) or "L" in (e.get("Attributes", "") or "").split(),
        size_confirmed=size_confirmed, members=members, fallback_size=fallback)
    return total, entries

def _premerge_size_check(path, job, password=None):
    """分卷解压前的早期体积检查：直接用首卷列目录估算，不合并。"""
    if not _yz_splitstream.split_volume_parts(path):
        return
    password_arg = _pwd_arg(password)
    try:
        entries = _load_entries(path, job, password_arg)
    except Exception:
        return  # 早期检查失败不阻断，交给合并后的既有守卫
    if not entries:
        return  # 列不出成员就跳过，避免误报/漏报
    total = 0
    for e in entries:
        if e.get("Folder"):
            continue
        try:
            total += int(float(e.get("Size", 0) or 0))
        except (TypeError, ValueError):
            pass
    if total > _yz_core.EXTRACT_MAX_BYTES:
        raise _yz_extract.SizeConfirmRequired(total)

def _split_direct_ok(path, job, password=None):
    """探测 7-Zip 能否从分卷首卷直接列出成员，以决定能否跳过合并。"""
    password_arg = _pwd_arg(password)
    cache = job.setdefault("_split_direct_cache", {}) if job is not None else None
    cache_key = (path, password_arg)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    if _yz_format.tar_wrapper(path):
        return True
    ok = False
    # ZIP 分卷中央目录可能在末卷，SplitReader 顺序读总能定位。
    try:
        ok = bool(_load_entries(path, job, password_arg))
    except Exception:
        ok = False
    if cache is not None:
        cache[cache_key] = ok
    return ok

def _tar_stream_size_guard(path, job=None, size_confirmed=False, members=None, split=False):
    """单流归档解压前的体积与链接防护；估值走 外层解压 → 7z l -ttar -si，失败不阻断。"""
    total = 0
    # gzip 尾 ISIZE 可快速否决；分卷首卷尾部无意义，跳过。
    if not split:
        try:
            with open(path, "rb") as fh:
                head = fh.read(2)
                if head == b"\x1f\x8b":
                    fh.seek(-4, os.SEEK_END)
                    isize = struct.unpack("<I", fh.read(4))[0]
                    # 按成员解压时 ISIZE 不代表选中部分，跳过该快速否决。
                    if not members and not size_confirmed and isize > _yz_core.EXTRACT_MAX_BYTES:
                        raise _yz_extract.SizeConfirmRequired(isize)
        except _yz_extract.SizeConfirmRequired:
            raise
        except OSError:
            pass

    out = ""
    key = _list_cache_key(path)
    entries = _list_cache_get(key)
    # 整包解压只需安全+总体积，复用判定缓存免重解。
    if entries is None and not members:
        cached_total = _verdict_get(key)
        if cached_total is not None:
            if not size_confirmed and cached_total > _yz_core.EXTRACT_MAX_BYTES:
                raise _yz_extract.SizeConfirmRequired(cached_total)
            return cached_total, None
    if entries is None:
        out = _tar_list_pipeline(job, path)
        entries = parse_7z_listing(out)
        if entries:
            _list_cache_put(key, entries)
    # tar 链接按 Symbolic Link/Hard Link 字段判定；返回条目数供上层统计。
    try:
        fallback = os.path.getsize(path)
    except OSError:
        fallback = 0
    # 单流归档压缩体积=整份文件；分卷首卷改用全部分卷之和。
    packed = fallback
    parts = _yz_splitstream.split_volume_parts(path) if split else None
    if parts:
        try:
            packed = sum(os.path.getsize(p) for p in parts)
        except OSError:
            packed = fallback
    _ratio_guard(sum(int(float(e.get("Size", 0) or 0)) for e in entries
                      if not e.get("Folder")), packed)
    try:
        total = _check_archive_members(entries, 0, lambda e: bool(
            e.get("Symbolic Link") or e.get("Hard Link")
            or "L" in (e.get("Attributes", "") or "").split()),
            size_confirmed=size_confirmed, members=members, fallback_size=fallback)
    except _yz_extract.SizeConfirmRequired as exc:
        # 体积已知且安全时先记判定，确认后重跑免再解。
        if not members and entries and len(entries) > 80000:
            _verdict_put(key, exc.size_bytes)
        raise
    if not members and entries and len(entries) > 80000:
        _verdict_put(key, total)
    return total, entries
