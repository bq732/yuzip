# —— 职责：列表解析与体积守卫：7z 列表、缓存、压缩比与预合并检查 ——
import bisect
import collections
import hashlib
import os
import re
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from . import config as _yz_config

def _pwd_arg(password):
    """7-Zip -p 载体：-p 传参与缓存键共用同一口径。"""
    return _yz_settings.sevenz_password_arg(password or "")


def _zip_listing_entries(zf):
    """把 zipfile 成员转换为统一的列表条目结构。"""
    return [{"Path": zi.filename, "Size": str(zi.file_size),
             "Encrypted": "+" if zi.flag_bits & 1 else "-",
             "Folder": zi.is_dir(), "Attributes": "D" if zi.is_dir() else ""}
            for zi in zf.infolist()]

class _ListingParser:
    """逐块处理 7-Zip 的 -slt 输出。保留未完的行、条目和有限错误上下文。"""
    def __init__(self):
        self.entries = []
        self.current = {}
        self.started = False
        self.pending = self.head = self.tail = b""

    def feed(self, data):
        self.head = (self.head + data)[:8192]
        self.tail = (self.tail + data)[-8192:]
        lines = (self.pending + data).split(b"\n")
        self.pending = lines.pop()
        for line in lines:
            self.line(line.decode("utf-8", "surrogateescape"))

    def line(self, line):
        stripped = line.strip()
        if stripped.startswith("----------"):
            self.started = True
            self.current = {}
        elif self.started:
            if not stripped:
                if self.current.get("Path"):
                    self.entries.append(self.current)
                self.current = {}
            elif "=" in line:
                key, value = line.split("=", 1)
                self.current[key.strip()] = value.strip()

    def finish(self):
        self.line(self.pending.decode("utf-8", "surrogateescape"))
        self.line("")
        return (self.head + b"\n" + self.tail).decode("utf-8", "surrogateescape")


def _stream_listing(args, job, stdin_data=None):
    parser = _ListingParser()
    rc, output = _yz_runner.run7z(args, job=job, capture_log=False, listing=parser, stdin_data=stdin_data)
    return rc, output, _finish_listing(parser.entries)


def parse_7z_listing(out):
    parser = _ListingParser()
    for line in out.splitlines():
        parser.line(line)
    parser.line("")
    return _finish_listing(parser.entries)


def _finish_listing(entries):
    # 识别目录：-slt 的 Folder 字段在 24.x 输出 +/-，旧版输出 True/False；直接 bool("−") 会把所有文件误判为目录，导致体积守卫漏算、冲突统计为 0，故显式解析。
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
    parts = ()
    if re.search(r"\.\d{3}$", path):
        try:
            parts = tuple(_yz_nested._original_identity(p) for p in _yz_splitstream.split_volume_parts(path) or ())
        except (OSError, ValueError):
            return None
    pwd = ""
    if password:
        pwd = hashlib.sha256(password.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    return (os.path.realpath(path), st.st_size, st.st_mtime_ns, pwd, forced_type or "",
            st.st_dev, st.st_ino, st.st_ctime_ns, parts)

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
    # 估计包含字段和路径的内存，限制超长文件名带来的缓存常驻量。
    estimate = sum(512 + len(e.get("Path", "")) * 4 + len(e) * 64 for e in entries)
    if estimate > 96 * 1024 * 1024:
        return
    with _LIST_CACHE_LOCK:
        _LIST_CACHE[key] = (now, [dict(e) for e in entries], estimate)
        _LIST_CACHE.move_to_end(key)
        while len(_LIST_CACHE) > _LIST_CACHE_MAX_KEYS:
            _LIST_CACHE.popitem(last=False)
        total = sum(len(v[1]) for v in _LIST_CACHE.values())
        while _LIST_CACHE and (total > _LIST_CACHE_MAX_ENTRIES or sum(v[2] for v in _LIST_CACHE.values()) > 96 * 1024 * 1024):
            _, evicted = _LIST_CACHE.popitem(last=False)
            total -= len(evicted[1])

# 已处理列表（含乱码判定与 FixedPath）短缓存：命中后无需逐条重复检测，条目视为只读。
_LIST_VIEW_CACHE = collections.OrderedDict()
_LIST_VIEW_MAX_KEYS = 24
_LIST_VIEW_MAX_ENTRIES = 120000
_LIST_VIEW_MAX_BYTES = 96 * 1024 * 1024

def _view_cache_get(key, codec):
    if not key:
        return None
    token = (key, codec or "")
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        item = _LIST_VIEW_CACHE.get(token)
        if not item:
            return None
        if now - item[0] > _LIST_CACHE_TTL:
            _LIST_VIEW_CACHE.pop(token, None)
            return None
        _LIST_VIEW_CACHE.move_to_end(token)
        return item[1], item[2], item[3]

def _view_cache_put(key, codec, entries, effective, guessed):
    if not key or not entries or len(entries) > _LIST_VIEW_MAX_ENTRIES:
        return
    estimate = sum(512 + len(e.get("Path", "")) * 4 + len(e) * 64 for e in entries)
    if estimate > _LIST_VIEW_MAX_BYTES:
        return
    token = (key, codec or "")
    with _LIST_CACHE_LOCK:
        _LIST_VIEW_CACHE[token] = (time.monotonic(), entries, effective, guessed, estimate)
        _LIST_VIEW_CACHE.move_to_end(token)
        while len(_LIST_VIEW_CACHE) > _LIST_VIEW_MAX_KEYS:
            _LIST_VIEW_CACHE.popitem(last=False)
        total = sum(len(v[1]) for v in _LIST_VIEW_CACHE.values())
        while _LIST_VIEW_CACHE and (total > _LIST_VIEW_MAX_ENTRIES or
                sum(v[4] for v in _LIST_VIEW_CACHE.values()) > _LIST_VIEW_MAX_BYTES):
            _, evicted = _LIST_VIEW_CACHE.popitem(last=False)
            total -= len(evicted[1])

# 同一归档的并发首次列目录只允许一个请求真正启动 7z，其余等待后复用缓存。
_LIST_FLIGHTS = {}
_LIST_FLIGHTS_LOCK = threading.Lock()

def list_flight(key, work):
    if not key:
        return work()
    with _LIST_FLIGHTS_LOCK:
        event = _LIST_FLIGHTS.get(key)
        if event is None:
            event = threading.Event()
            _LIST_FLIGHTS[key] = event
            leader = True
        else:
            leader = False
    if not leader:
        event.wait()
        return work()
    try:
        return work()
    finally:
        event.set()
        with _LIST_FLIGHTS_LOCK:
            if _LIST_FLIGHTS.get(key) is event:
                _LIST_FLIGHTS.pop(key, None)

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
        _LIST_VERDICTS.move_to_end(key)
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
    _rc, _out, entries = _stream_listing(args, job, stdin_data)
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
        entries, 0, lambda e: bool(e.get("LinkTarget") or e.get("Symbolic Link") or e.get("Hard Link")) or "L" in (e.get("Attributes", "") or "").split(),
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
    cache_key = _list_cache_key(path, password_arg)
    if cache is not None and cache_key is not None and cache_key in cache:
        return cache[cache_key]
    if _yz_format.tar_wrapper(path):
        return True
    ok = False
    # ZIP 分卷中央目录可能在末卷，SplitReader 顺序读总能定位。
    try:
        ok = bool(_load_entries(path, job, password_arg))
    except Exception:
        ok = False
    if cache is not None and cache_key is not None:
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
        # 体积已知且安全，先记判定；用户确认后重跑不必再解一遍；仅在条目没进列表缓存时留判定，供超大归档免重复解包。
        if not members and entries and len(entries) > _LIST_CACHE_MAX_ENTRIES:
            _verdict_put(key, exc.size_bytes)
        raise
    if not members and entries and len(entries) > _LIST_CACHE_MAX_ENTRIES:
        _verdict_put(key, total)
    return total, entries


# 目录引用仅保存已展示的成员路径。过期、文件替换或账号切换时拒绝提交。
_SELECTIONS = collections.OrderedDict()
_SELECTION_LOCK = threading.Lock()


def _compact_listing(result, uid, paged=False):
    entries = []
    names = []
    for e in result["entries"]:
        row = {k: e[k] for k in ("Path", "Size") if k in e}
        if _yz_extract._entry_is_folder(e):
            row["Folder"] = True
        if e.get("Garbled"):
            row["Garbled"] = True
        if e.get("FixedPath") and e["FixedPath"] != e.get("Path"):
            row["FixedPath"] = e["FixedPath"]
        names.append(None if row.get("Folder") else _normalize_member_path(row.get("FixedPath") or row.get("Path", "")))
        entries.append(row)
    result["entries"] = entries
    result.pop("output", None)
    if len(entries) < 1000:
        return
    token = uuid.uuid4().hex
    identity = selection_identity(result["path"])
    now = time.monotonic()
    pages = None
    if paged and len(entries) > 3000 and any(names):
        indices = [i for i, name in enumerate(names) if name]
        sizes = {i: int(entries[i].get("Size") or 0) for i in indices}
        folded = [name.casefold() if name else "" for name in names]
        types = {i: os.path.splitext(names[i])[1].casefold() for i in indices}
        pages = (sizes, sorted(indices, key=lambda i: folded[i]), folded, types)
        root, single = _yz_extract._top_folders(entries)
        result.update(paged=True, fileCount=len(indices), totalBytes=sum(sizes.values()),
                      outputRoot=root if single else _yz_extract._archive_stem(result["path"]))
        result.update(_page(names, pages, {}))
    with _SELECTION_LOCK:
        estimate = sum(96 + 4 * len(name or "") for name in names) + (112 * len(indices) if pages else 0)
        if estimate > 96 * 1024 * 1024:
            raise ValueError("目录索引超过 96 MiB，请拆分归档")
        _SELECTIONS[token] = (str(uid), identity, names, now + 1800, pages, estimate)
        while len(_SELECTIONS) > 1 and (len(_SELECTIONS) > 24 or
                sum(len(v[2]) for v in _SELECTIONS.values()) > 300000 or
                sum(v[5] for v in _SELECTIONS.values()) > 96 * 1024 * 1024):
            _SELECTIONS.popitem(last=False)
    result["listingId"] = token


def _resolve_selection(data, uid):
    members = data.get("members")
    if members is not None and (not isinstance(members, list) or
                                any(not isinstance(x, str) or not x for x in members)):
        raise ValueError("无效的成员选择")
    if members == []:
        raise ValueError("未选择解压成员")
    if "listingId" in data:
        data["_selection_identity"] = _selection_row(data, uid, data["listingId"])[1]
    if "selection" not in data:
        return
    spec = data.pop("selection")
    if (members is not None or not isinstance(spec, dict) or not isinstance(spec.get("ids"), list)
            or type(spec.get("exclude", False)) is not bool):
        raise ValueError("无效的成员选择")
    row = _selection_row(data, uid, spec.get("id"))
    ids, names = spec["ids"], row[2]
    if any(type(i) is not int or not 0 <= i < len(names) or not names[i] for i in ids):
        raise ValueError("无效的成员编号")
    chosen = set(ids)
    data["members"] = [name for i, name in enumerate(names)
                       if name and ((i in chosen) != bool(spec.get("exclude")))]
    if not data["members"]:
        raise ValueError("未选择解压成员")
    data["_selection_identity"] = row[1]


def _filter_args(job, members, codec):
    names = _yz_extract.member_filters(members, codec)
    if sum(len(os.fsencode(x)) + 10 for x in names) < 96000:
        return [], names
    if any(isinstance(x, bytes) or "\n" in x or "\r" in x for x in names):
        raise ValueError("选择过大且包含特殊编码或换行，请分批解压")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="YuZip-members-",
                                     delete=False) as out:
        job.setdefault("tempfiles", []).append(out.name)
        for name in names:
            out.write(name + "\n")
    return ["-scsUTF-8", "-i@" + out.name], []


def check_targets(entries, members=None, job=None):
    """先核对成员身份，再允许解压。按路径过滤的引擎无法区分同名成员。"""
    wanted = {_normalize_member_path(n) for n in members} if members else None
    seen = {}
    for index, row in enumerate(entries or (), 1):
        if _yz_extract._entry_is_folder(row):
            continue
        path = _normalize_member_path(row.get("FixedPath") or row.get("Path") or "")
        if not path:
            continue
        if wanted is not None and path not in wanted:
            parts = path.split("/")
            if not any("/".join(parts[:i]) in wanted for i in range(1, len(parts))):
                continue
        if path in seen:
            raise ValueError("包内路径重复（第 %d、%d 项）：%s。已停止并保留原包，请排除冲突项后再解压。" %
                             (seen[path], index, path))
        seen[path] = index
    if job is not None and seen:
        job["_expected_paths"] = set(seen)
    return len(seen)


def selection_identity(path):
    identity = _yz_nested._original_identity(path)
    if re.search(r"\.\d{3}$", path):
        return (identity, tuple(_yz_nested._original_identity(p)
                                for p in _yz_splitstream.split_volume_parts(path) or ()))
    return identity


def _selection_row(data, uid, key):
    with _SELECTION_LOCK:
        row = _SELECTIONS.get(str(key))
    if (not row or row[0] != str(uid) or row[3] <= time.monotonic()
            or row[1] is None or row[1] != selection_identity(data["path"])):
        raise ValueError("归档已变化或目录已过期，请重新打开")
    return row


def _page(names, pages, data):
    if len(pages) == 4:
        sizes, order, folded, types = pages
    else:
        sizes, order = pages
        folded = types = None
    term = str(data.get("query", "")).strip().casefold()
    if term:
        if folded is None:
            order = [i for i in order if term in names[i].casefold()]
        else:
            order = [i for i in order if term in folded[i]]
    if data.get("only"):
        selected = set(data["ids"])
        order = [i for i in order if (i in selected) != bool(data.get("exclude"))]
    if data.get("sort") == "size":
        order = sorted(order, key=sizes.get, reverse=True)
    elif data.get("sort") == "type":
        if types is None:
            order = sorted(order, key=lambda i: os.path.splitext(names[i])[1].casefold())
        else:
            order = sorted(order, key=types.get)
    offset = min(max(0, int(data.get("offset", 0))), max(0, (len(order)-1)//200*200))
    return {"matched": len(order), "offset": offset, "entries": [
        {"Path": names[i], "Size": sizes[i], "memberId": i} for i in order[offset:offset+200]]}


def list_page(data, uid):
    row = _selection_row(data, uid, data["listingId"])
    if not row[4]:
        raise ValueError("该归档无需分页")
    return _page(row[2], row[4], data)
