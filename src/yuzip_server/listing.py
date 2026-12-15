# —— 职责：列表解析与体积守卫：7z 列表、缓存、压缩比与预合并检查 ——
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
    # 识别目录：-slt 的 Folder 字段在 7-Zip 24.x 输出 +（目录）/-（文件），
    # 旧版本输出 True/False。直接 bool("−") 会把所有文件误判为目录，
    # 导致体积守卫漏算文件大小、冲突统计算成 0。故显式解析。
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
        import bisect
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

# 列目录短缓存：同一归档常被列两三次（体积守卫、分卷探测、解压前检查、前端预览），
# 7z l 对大包或网络盘不便宜，tar 流还要整包解压一遍。键含 realpath/size/mtime/密码
# 指纹/强制类型；条目存解析后的列表，命中时浅拷贝，避免调用方补字段污染缓存。
_LIST_CACHE = {}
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
        return [dict(e) for e in item[1]]

def _list_cache_put(key, entries):
    if not key or not entries or len(entries) > 80000:
        return
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        _LIST_CACHE[key] = (now, [dict(e) for e in entries])
        while len(_LIST_CACHE) > _LIST_CACHE_MAX_KEYS:
            oldest = min(_LIST_CACHE, key=lambda k: _LIST_CACHE[k][0])
            _LIST_CACHE.pop(oldest, None)
        total = sum(len(v[1]) for v in _LIST_CACHE.values())
        while total > _LIST_CACHE_MAX_ENTRIES and _LIST_CACHE:
            oldest = min(_LIST_CACHE, key=lambda k: _LIST_CACHE[k][0])
            total -= len(_LIST_CACHE[oldest][1])
            _LIST_CACHE.pop(oldest, None)

# 解压前的安全/体积判定缓存：只存两个数，不占多少内存。
# 大归档（成员数超过列表缓存上限）列完目录后条目不会留在 _LIST_CACHE 里，
# 但解压只需“安全 + 总体积”，缓存判定就能免掉解压前再整包解一遍。
_LIST_VERDICTS = {}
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
        while len(_LIST_VERDICTS) > _LIST_VERDICT_MAX:
            oldest = min(_LIST_VERDICTS, key=lambda k: _LIST_VERDICTS[k][0])
            _LIST_VERDICTS.pop(oldest, None)


def _tar_list_pipeline(job, path):
    """把外层流展开成 tar 后交给 7z 列目录；返回 -slt 原始输出。"""
    p1 = subprocess.Popen([SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen([SEVENZ, "l", "-slt", "-ttar", "-si"], stdin=p1.stdout,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="surrogateescape")
    p1.stdout.close()
    _job_update(job, procs=[p1, p2], proc=p2)
    out = _pump_pipeline(job, [p1, p2], stream=p2.stdout, collect=True)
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
    """按选中成员估算解压体积；选中目录时计入其下所有文件。

    items 为 (名称或名称别名元组, 体积, 是否目录)，wanted 为已规范化的选中路径集合。
    匹配不到任何成员时返回 None：调用方回退整包口径，避免误判为 0 绕过体积守卫。
    """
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
            if norm in wanted or any(norm.startswith(w + "/") for w in wanted):
                hit = True
                break
        if hit:
            matched = True
            try:
                total += int(float(size or 0))
            except (TypeError, ValueError):
                pass
    return total if matched else None

def _ratio_guard(plain, packed):
    """按整包体积与压缩体积之比拦截压缩炸弹；拿不到压缩体积时不做判断。

    与 _extract_guard 的逐块累计口径不同，这里用列表阶段的一次性估算，
    覆盖 7-Zip 主路径与 tar 流路径（自研 zipfile 写入/读取路径另有逐块守卫）。
    用户确认体积继续解压不解除该限制——炸弹的体积往往正是用户已确认的那个数。
    """
    if packed <= 0 or plain <= 0:
        return
    if plain > packed * EXTRACT_MAX_RATIO:
        raise ExtractLimitExceeded(
            "压缩比异常（解压后约 %s，压缩包仅 %s，超过 %d 倍），疑似压缩炸弹，已中止"
            % (_human_bytes(plain), _human_bytes(packed), EXTRACT_MAX_RATIO))

def _check_archive_members(entries, total, link_getter, size_confirmed=False,
                           unsafe_message="归档包含不安全的成员路径或链接，已拒绝解压",
                           members=None, fallback_size=0):
    """体积守卫共用的成员判定：拒绝绝对路径/.. /链接成员，累加非目录成员的 Size。

    link_getter(entry) 返回成员是否为链接；不同 listing 的链接字段不同。
    members 为界面选中的成员时，体积按选中项估算（目录含其下文件），而非整包。
    体积超限时：未确认则抛 SizeConfirmRequired 等用户拍板；已确认则放行。
    压缩比超限一律拒绝，即使用户已确认体积继续解压也不放行。
    """
    packed = 0
    for e in entries:
        raw = e.get("Path") or ""
        name = raw.replace("\\", "/")
        parts = [p for p in name.split("/") if p]
        if name.startswith("/") or ".." in parts or link_getter(e):
            raise ExtractLimitExceeded(unsafe_message)
        if e.get("Folder"):
            continue
        try:
            total += int(float(e.get("Size", 0) or 0))
        except (TypeError, ValueError):
            pass
        # 压缩比：-slt 的 Packed Size 只在每个 solid 块的首个成员上出现，
        # 各块累加即为整体压缩体积；缺字段（zipfile 自建条目）按 0 计，跳过该项。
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
    # 列表完全拿不到体积（例如 l -slt 对加密/特殊包列不出成员）时，size 会是 0，
    # 静默放行会让超限包绕过确认。用归档磁盘大小作保守下限：宁可多弹一次确认，也不漏拦截。
    if size <= 0 and fallback_size > 0:
        size = fallback_size
    if not size_confirmed and size > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(size)
    return size

def _archive_size_guard(zpath, job=None, password=None, forced_type=None,
                        size_confirmed=False, members=None):
    """7z 主路径解压前用 l -slt 预估总解压体积，超过上限时按确认状态拒绝或放行。

    同时扫描成员路径：拒绝 ..、绝对路径与链接成员，防止路径穿越和链接逃逸。
    返回 (总体积, 成员条目列表)，供上层统计归档内文件总数以识别同名冲突。
    """
    args = ["l", "-slt"]
    if forced_type:
        args.insert(1, "-t%s" % forced_type)
    if password:
        args.append("-p%s" % password)
    args += ["--", zpath]
    key = _list_cache_key(zpath, password, forced_type)
    entries = _list_cache_get(key)
    if entries is None:
        _rc, out = run7z(args, job=job, capture_log=False)
        entries = parse_7z_listing(out)
        if not entries and is_zip(zpath):
            # 第三方 ZIP 分卷的中央目录常在末卷，7-Zip 读首卷列不出成员；
            # 改由 SplitReader 直读，成员路径校验与体积统计才不会漏掉。
            try:
                with zip_open(zpath) as zf:
                    entries = [{"Path": zi.filename, "Size": str(zi.file_size),
                                "Folder": zi.is_dir(),
                                "Attributes": "D" if zi.is_dir() else ""}
                               for zi in zf.infolist()]
            except Exception:
                entries = []
        if entries:
            _list_cache_put(key, entries)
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
    """分卷解压前的早期体积检查：直接用首卷列目录估算解压体积，不合并。

    数字分卷的合并（materialize_split_archive）要把全部分卷逐字节拼成临时归档，
    十几 GB 上耗时很久；若等合并完才做体积守卫，用户会「处理很久才看到超限提示」。
    首卷 .001 带有归档目录，7-Zip 可直接列出成员体积，故合并前先查一次：
    超限立即抛 SizeConfirmRequired，让确认框第一时间弹出。
    ZIP 分卷的中央目录常在末卷，7-Zip 读首卷列不出成员，改用 SplitReader 顺序
    读各卷（同样不落地）拿体积；两边都列不出时不阻断，交给后面的既有守卫。

    注意：不要加 -t 强制类型——实测 -t7z 会让首卷直读失败（rc=2），
    不指定时 7-Zip 才能自行从首卷定位并列出成员。
    """
    if not split_volume_parts(path):
        return
    args = ["l", "-slt"]
    if password:
        args.append("-p%s" % password)
    args += ["--", path]
    key = _list_cache_key(path, password)
    entries = _list_cache_get(key)
    if entries is None:
        try:
            _rc, out = run7z(args, job=job, capture_log=False)
        except Exception:
            return  # 早期检查失败不阻断，交给合并后的既有守卫
        entries = parse_7z_listing(out)
        if not entries and is_zip(path):
            try:
                with zip_open(path) as zf:
                    entries = [{"Path": zi.filename, "Folder": zi.is_dir(),
                                "Size": str(zi.file_size)} for zi in zf.infolist()]
            except Exception:
                entries = []
        if entries:
            _list_cache_put(key, entries)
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
    if total > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(total)

def _split_direct_ok(path, job, password=None):
    """探测 7-Zip 能否从分卷首卷直接列出成员，用于决定能否跳过 GB 级临时包合并。

    - tar.gz 等单流分卷：直读走「首卷 x -so | 7z l -ttar -si」管道，7-Zip 对
      数字分卷的字节流拼接是通用能力，`7z l` 读首卷反而因尾部不是 gzip 尾而不可靠，
      故这类直接信任（由 extract_tar_stream 的 split 参数关闭 ISIZE 误判）。
    - 其他分卷（7z/zip/rar）：`7z l -slt` 能列出成员即认为可从首卷直读。
      列不出（旧版/某些构建无法从首卷定位后续卷）返回 False，回退合并保兼容。
    """
    if tar_wrapper(path):
        return True
    if is_zip(path):
        # ZIP 分卷的中央目录可能落在末卷：7-Zip 读首卷不一定成功，但 Python 侧
        # 用 SplitReader 顺序读多卷总能定位。任一方式能列出成员即可直读。
        try:
            with zip_open(path) as zf:
                listed = [{"Path": zi.filename, "Size": str(zi.file_size),
                           "Folder": zi.is_dir(),
                           "Attributes": "D" if zi.is_dir() else ""}
                          for zi in zf.infolist()]
                if listed:
                    _list_cache_put(_list_cache_key(path, password), listed)
                    return True
        except Exception:
            pass
    args = ["l", "-slt"]
    if password:
        args.append("-p%s" % password)
    args += ["--", path]
    try:
        rc, out = run7z(args, job=job, capture_log=False)
    except Exception:
        return False
    if rc != 0:
        return False
    entries = parse_7z_listing(out)
    if entries:
        _list_cache_put(_list_cache_key(path, password), entries)
    return bool(entries)

def _tar_stream_size_guard(path, job=None, size_confirmed=False, members=None, split=False):
    """tar.gz/tar.bz2/tar.xz 等单流归档解压前的体积与链接防护。

    gzip 头部的 ISIZE 只有低 32 位可靠（mod 2^32），仅作为快速否决；
    准确估值走「外层解压 -> 7z l -ttar -si」拿 tar 内成员 Size 之和，
    同时扫描绝对路径、.. 与符号/硬链接成员，防止路径穿越与链接逃逸。
    估值失败时不阻断，交给后续解压命令报错；真正的链接防护还由 -snl -snh 兜底。
    split=True 表示 path 是数字分卷首卷：其尾部只是分片字节，ISIZE 读到的是垃圾值，
    必须跳过快速否决，改用下方 pipeline 精确估算。
    """
    total = 0
    # gzip 流可直接读尾部 ISIZE 做一次快速否决（膨胀超过 4 GiB 时必然触发）。
    # 分卷首卷尾部不是 gzip 尾，ISIZE 无意义，跳过。
    if not split:
        try:
            import struct
            with open(path, "rb") as fh:
                head = fh.read(2)
                if head == b"\x1f\x8b":
                    fh.seek(-4, os.SEEK_END)
                    isize = struct.unpack("<I", fh.read(4))[0]
                    # 按成员解压时 ISIZE 是整流体积，不能代表选中部分，跳过该快速否决，
                    # 交给下方按选中成员精确估算。
                    if not members and not size_confirmed and isize > EXTRACT_MAX_BYTES:
                        raise SizeConfirmRequired(isize)
        except SizeConfirmRequired:
            raise
        except OSError:
            pass

    out = ""
    key = _list_cache_key(path)
    entries = _list_cache_get(key)
    # 整包解压只需「成员安全 + 总体积」：成员列表缓存不下（超大归档）时复用判定缓存，
    # 避免整包重解；小包走列表缓存以保留条目数，供上层统计同名跳过数。
    if entries is None and not members:
        cached_total = _verdict_get(key)
        if cached_total is not None:
            if not size_confirmed and cached_total > EXTRACT_MAX_BYTES:
                raise SizeConfirmRequired(cached_total)
            return cached_total, None
    if entries is None:
        out = _tar_list_pipeline(job, path)
        entries = parse_7z_listing(out)
        if entries:
            _list_cache_put(key, entries)
    # tar 的链接以 Symbolic Link/Hard Link 字段标记，故沿用各自的链接判定。
    # 返回条目数供上层统计归档文件数、识别被跳过的同名冲突。
    try:
        fallback = os.path.getsize(path)
    except OSError:
        fallback = 0
    # 单流归档的「压缩体积」就是整份文件（tar 成员列表里没有 Packed Size 字段），
    # 补进成员条目供压缩比守卫使用；分卷首卷只是一片，改用全部分卷之和。
    packed = fallback
    parts = split_volume_parts(path) if split else None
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
    except SizeConfirmRequired as exc:
        # 体积已知且安全，先记下判定；用户确认后重跑不必再解一遍。
        # 仅在条目没能进列表缓存时留判定，供超大归档免重复解包。
        if not members and entries and len(entries) > 80000:
            _verdict_put(key, exc.size_bytes)
        raise
    if not members and entries and len(entries) > 80000:
        _verdict_put(key, total)
    return total, entries

# 任务管理

