# —— 职责：解压：探测、列表、ZIP/AES/tar 解压、名称修复、智能布局 ——
def probe_archive(path, uid=None):
    """按文件头探测能否作为压缩包打开，失败返回可直接展示的中文提示。

    与列目录一致做读权限校验，避免借探测接口猜他人目录下的文件。
    """
    path = safe_path(path, must_exist=True)
    if acl_denied(path, uid):
        raise ValueError("当前用户没有读取该文件的权限")
    if os.path.isdir(path):
        raise ValueError("这是一个文件夹，不是压缩包")
    fmt, from_suffix = detect_with_fallback(path)
    if not fmt:
        raise ValueError("无法识别该文件为压缩包（按文件头和扩展名都没有匹配到已知压缩格式），已中止操作")
    result = {"path": path, "format": fmt, "zip": is_zip(path) or fmt == "zip"}
    if from_suffix:
        # 魔数没认出但后缀匹配：允许打开，并告知是按后缀尝试的。
        result["fromSuffix"] = True
        result["notice"] = "文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % fmt
    return result

def assert_archive(path):
    """打开/解压前统一校验，非压缩包抛出可直接展示的中文错误。

    返回 True 表示格式靠后缀兜底推断，调用方据此强制 7-Zip 类型并提示。
    """
    fmt, from_suffix = detect_with_fallback(path)
    if not fmt:
        raise ValueError("无法识别该文件为压缩包（按文件头和扩展名都没有匹配到已知压缩格式），已中止操作")
    return from_suffix

def do_list(job, params):
    # 打开大包/分卷耗时定位：逐阶段计时，随响应返回 timings 并写服务端日志。
    # NAS 上的 7-Zip 版本/网络盘与本地不同，只有现场数据才能 pinpoint 瓶颈。
    _tm = {"validate": 0.0, "probe": 0.0, "run7z": 0.0, "merge": 0.0,
           "parse": 0.0, "names": 0.0}
    _lap_t = [time.perf_counter()]
    def _mark(key):
        _now = time.perf_counter()
        _tm[key] += _now - _lap_t[0]
        _lap_t[0] = _now
    path = safe_path(params.get("path"), must_exist=True)
    uid = params.get("uid")
    if acl_denied(path, uid):
        raise ValueError("当前用户没有读取该文件的权限")
    from_suffix = assert_archive(path)
    mismatch = detect_mislabeled(path)
    if mismatch:
        raise ValueError(mismatch)
    _mark("validate")
    codec = params.get("codepage") or ""
    lpassword = params.get("password") or ""
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    # 7-Zip 的 -p 按原始字节传递：非 UTF-8 密码编码转成字节载体再传。
    pwd_arg = sevenz_password_arg(lpassword, pwd_encoding)
    # AES ZIP 按指定编码派生密钥，7z -p 固定 UTF-8 会误报密码错误；
    # WinZip AES 文件名头部是明文，用 zipfile 直接列目录（具体构建需实测）。
    aes_entries = None
    if (lpassword and pwd_encoding.lower() not in ("utf-8", "utf8", "auto")
            and is_zip(path)):
        try:
            with zip_open(path) as zf:
                aes_entries = _zip_listing_entries(zf)
        except (OSError, zipfile.BadZipFile, RuntimeError):
            aes_entries = None
    largs = ["l", "-slt"]
    if lpassword:
        largs.append("-p%s" % pwd_arg)
    wrapper = tar_wrapper(path)
    if wrapper:
        _mark("probe")
        # tar 流列目录要把整包解压一遍，重复打开同一归档（列表→解压前守卫）代价高，
        # 命中缓存时直接复用成员列表。
        _cached = _list_cache_get(_list_cache_key(path, pwd_arg))
        if _cached is not None:
            out, rc = "", 0
            aes_entries = _cached
        else:
            out = _tar_list_pipeline(job, path)
            rc = 0
        _mark("run7z")
    else:
        zpath, forced_type = sfx_archive_path(path, job)
        if forced_type:
            largs.insert(1, "-t%s" % forced_type)  # 强制指定真实归档类型
        elif from_suffix:
            # 后缀兜底时强制 7-Zip 按该类型试，失败就明确报错。
            forced_type = sevenz_type_for(detect_with_fallback(path)[0])
            if forced_type:
                largs.insert(1, "-t%s" % forced_type)
        largs += ["--", zpath]
        _mark("probe")
        _cached = _list_cache_get(_list_cache_key(zpath, pwd_arg, forced_type))
        if _cached is not None:
            rc, out = 0, ""
            aes_entries = _cached
        else:
            # 某些构建从首卷定位后续分卷会失败，拼成完整归档再试。
            rc, out = run7z(largs, job=job, capture_log=False)
        _mark("run7z")
        if rc != 0 and _looks_like_split_failure(path, out):
            # ZIP 分卷先试内存直读：SplitReader 顺序读各卷，中央目录在末卷也能定位，
            # 不落任何中转文件；列不出才回退合并。
            listed = None
            if is_zip(path):
                try:
                    with zip_open(path) as zf:
                        listed = _zip_listing_entries(zf)
                except Exception:
                    listed = None
            if listed:
                aes_entries = listed
                rc = 0
            else:
                try:
                    # 列表阶段没有解压目标目录，临时归档落在分卷目录，避免再去挤系统盘。
                    merged = materialize_split_archive(
                        path, job, preferred_dir=os.path.dirname(path) or ".")
                except ValueError as exc:
                    raise ValueError(str(exc)) from None
                _mark("merge")
                largs[-1] = merged
                rc, out = run7z(largs, job=job, capture_log=False)
                _mark("run7z")
    lowered = (out or "").lower()
    if rc and aes_entries is None and _inspect_7z_errors(out)["has_pw_hint"]:
        raise PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试" if lpassword else
                               "该压缩包已加密（含文件名），需要密码才能列出内容")
    # 非 UTF-8 密码的 AES ZIP：7z 用 UTF-8 解释 -p 会误报密码错，但此时
    # aes_entries 已由 zipfile 无密码列出。用自研派生实测 verifier 来定夺，
    # 别冤枉正确密码，也别放过错密码（批量预检要靠它标 wrongPassword）。
    if (aes_entries is not None and lpassword and pwd_encoding
            and pwd_encoding.lower() not in ("utf-8", "utf8", "auto")):
        verdict = verify_aes_zip_password(job, path, lpassword, pwd_encoding)
        if verdict is False:
            raise PasswordRequired("密码错误（按 %s 编码派生），请确认密码和编码" % pwd_encoding)
        # verdict is None（非 AES / 无法判定）维持原状，不误伤普通包。
    if aes_entries is not None:
        parsed = aes_entries
    else:
        parsed = parse_7z_listing(out)
        if rc != 0 and not parsed:
            # 魔数与后缀都走不通时给明确的「非压缩包」提示。
            if from_suffix and "is not archive" in lowered:
                raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
            raise RuntimeError("7-Zip 无法读取压缩包（可能需要密码或分卷不完整）")
    entries = parsed
    # 前端「先列表、后解压」会让同一归档在守卫/探测/列表里被列多次；此处回填缓存。
    cache_path, cache_type = path, ""
    if not wrapper:
        cache_path, cache_type = zpath, forced_type
    _list_cache_put(_list_cache_key(cache_path, pwd_arg, cache_type), parsed)
    # 无法解码的名称按所选代码页以文本回传。
    guessed = ""
    _mark("parse")
    # 每条目的乱码判定只算一次并复用。
    garbled_flags = [looks_garbled(e.get("Path", "")) for e in entries]
    if not codec and any(garbled_flags):
        guessed = guess_codepage(entries)
    effective = codec or guessed
    for e, garbled in zip(entries, garbled_flags):
        original = e.get("Path", "")
        if effective and garbled:
            e["FixedPath"] = fix_name(original, effective, from_bytes=True)
        else:
            e["FixedPath"] = original
        e["Garbled"] = garbled
    _mark("names")
    # 耗时明细写服务端日志（毫秒），并随响应返回给前端便于现场定位。
    _tm_ms = {k: round(v * 1000, 1) for k, v in _tm.items()}
    try:
        log("列目录耗时 path=%s entries=%d %s" % (path, len(entries), _tm_ms))
    except Exception:
        pass
    return {
        "path": path, "entries": entries, "count": len(entries),
        "zip": is_zip(path), "format": detect_format(path), "codepage": effective,
        "guessedCodepage": guessed,
        "suggestCodepage": bool(guessed),
        "output": out[-4000:],
        "fromSuffix": from_suffix,
        "notice": ("文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % detect_with_fallback(path)[0]) if from_suffix else "",
        "timings": _tm_ms,
    }

def precheck_batch(paths, password="", password_encoding="", uid=None, codepage=""):
    """批量解压提交前的一次性预检。

    逐个包调用与 /api/list 相同的 do_list 逻辑，判断是否需要密码 / 密码是否
    错误、是否为 .001/.002 这类分卷包；前端据此只弹一次提示窗，或对分卷多选
    直接拦截。返回 JSON 可序列化结构：
      needPassword  —— 整体是否需要补/改密码（任一包缺或错即 True）
      wrongPassword —— 传了密码仍判定需要密码的包路径列表
      splitVolumes  —— 分卷包路径列表（多选里的分卷）
      results       —— 每个包一条 {path, needPassword, wrongPassword, isSplit, error, message}
    """
    if not isinstance(paths, list) or not paths:
        raise ValueError("paths 必须是非空数组")
    sent_password = bool(password)

    def _precheck_one(path):
        # 单包预检：分卷判定 + 调用与 /api/list 相同的 do_list 逻辑。
        # 结果按路径索引回填，parallel 化不改变返回顺序。
        is_split = False
        split_error = ""
        try:
            if isinstance(path, str) and re.search(r"\.\d{3}$", path):
                parts = split_volume_parts(path)
                is_split = bool(parts) and len(parts) > 1
        except ValueError as exc:
            split_error = str(exc)
            is_split = True
        except Exception:
            is_split = False

        need_pwd = False
        wrong_pwd = False
        message = ""
        error_text = split_error
        job = {"id": "-", "kind": "list", "progress": 0, "log": [],
               "proc": None, "procs": [], "cancelled": False}
        try:
            params = {"path": path, "password": password, "uid": uid,
                      "codepage": codepage, "passwordEncoding": password_encoding}
            auto_list_with_password(job, params)
        except PasswordRequired as exc:
            need_pwd = True
            message = str(exc)
            if sent_password:
                wrong_pwd = True
        except Exception as exc:
            # probe/do_list 的普通错误（格式不认、无权限、文件不存在等）逐条回传，
            # 不阻断其他包的预检；不要泄漏异常类型以外的内部细节。
            error_text = error_text or str(exc)
        finally:
            # 预检不经过 worker()，SFX 临时切片在这里清理。
            for tmp in job.pop("tempfiles", []):
                _unlink_quiet(tmp)
        return {
            "path": path,
            "needPassword": need_pwd,
            "wrongPassword": wrong_pwd,
            "isSplit": is_split,
            "error": error_text,
            "message": message,
        }

    # 多包并行预检：每个包独立 do_list，彼此无共享可变状态；
    # 上限 8 并发，避免一次选中几十个包起过多 7z 进程。
    if len(paths) > 1:
        with ThreadPoolExecutor(max_workers=min(8, len(paths))) as pool:
            results = list(pool.map(_precheck_one, paths))
    else:
        results = [_precheck_one(paths[0])]

    wrong_password = [r["path"] for r in results if r["wrongPassword"]]
    split_volumes = [r["path"] for r in results if r["isSplit"]]
    any_password = any(r["needPassword"] for r in results)
    return {
        "ok": True,
        "needPassword": any_password,
        "wrongPassword": wrong_password,
        "splitVolumes": split_volumes,
        "results": results,
    }

class ExtractLimitExceeded(RuntimeError):
    """解压后体积或压缩比超过上限。"""

def _human_bytes(n):
    """把字节数转成易读的体积文本，单位与界面保持一致（KB/MB/GB/TB）。"""
    v = float(n)
    units = ("B", "KB", "MB", "GB", "TB")
    i = 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024
        i += 1
    if i == 0:
        return "%d B" % int(v)
    text = ("%.0f" % v) if v >= 10 else ("%.1f" % v)
    # 四舍五入后可能正好进位到 1024（如 1048575 B 会显示成 1024 KB），再升一级。
    if float(text) >= 1024 and i < len(units) - 1:
        i += 1
        text = "%.1f" % (float(text) / 1024)
    return "%s %s" % (text, units[i])

class SizeConfirmRequired(RuntimeError):
    """解压体积超过上限，等待用户确认是否继续；携带估算体积供界面展示。"""
    def __init__(self, size_bytes):
        self.size_bytes = size_bytes
        super().__init__("解压后体积约 %s，超过 %s 上限，已暂停。是否继续解压？"
                         % (_human_bytes(size_bytes), _human_bytes(EXTRACT_MAX_BYTES)))

def _extract_guard(state, plain_bytes, packed_bytes):
    """累计解出字节与压缩比，超限立即中止，防止压缩炸弹写满磁盘。

    packed 口径是每个成员只累加一次 compress_size（由调用方传 0 表示已计入）。
    state["size_confirmed"] 为真时跳过体积上限（用户已确认），压缩比守卫仍保留。
    """
    if packed_bytes:
        state["packed"] += packed_bytes
    state["plain"] += plain_bytes
    if not state.get("size_confirmed") and state["plain"] > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(state["plain"])
    if state["packed"] > 0 and state["plain"] > state["packed"] * EXTRACT_MAX_RATIO:
        raise ExtractLimitExceeded("压缩比异常（疑似压缩炸弹），已中止")

def _zip_extract_plan(path, dest, members, name_codec, job, size_confirmed):
    """两条 Python ZIP 解压路径共用的前置：列中央目录、估算体积、体积/空间守卫。

    返回 (zinfos, need, wanted)；wanted 为 None 表示未指定成员（解压全部）。
    """
    os.makedirs(dest, exist_ok=True)
    with zip_open(path) as _zf:
        zinfos = _zf.infolist()
    need = sum(i.file_size for i in zinfos if not i.is_dir())
    wanted = None
    if members:
        # 原始 7-Zip 名称与修复后名称都接受。
        wanted = set()
        for m in members:
            wanted.add(m)
            wanted.add(fix_name(m, name_codec, from_bytes=True))
        # 按选中成员估算体积：只算真正会被写出的文件，避免整包超限误报。
        wanted_norm = {_normalize_member_path(w) for w in wanted}
        items = [((i.filename, fix_name(i.filename, name_codec)), i.file_size, i.is_dir())
                 for i in zinfos]
        selected = _selected_member_size(items, wanted_norm)
        if selected is not None:
            need = selected
    if not size_confirmed and need > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(need)
    _check_free_space(dest, need, job=job)
    return zinfos, need, wanted

def _write_plain_zip_member(zf, zi, target, overwrite, limit_state, name,
                            chunk=1024 * 1024, zlib_corrupt_msg=None):
    """ZIP 普通（非 AES）成员写出：覆盖走临时名、CRC 通过再原子替换，失败清残留。

    zlib_corrupt_msg 非空时用它格式化 zlib.error 提示（代码页路径专用）；否则按
    通用「解压失败」处理（AES 路径）。
    """
    tmp_target, wrote_ok = None, False
    try:
        if overwrite and os.path.exists(target):
            fd, tmp_target = tempfile.mkstemp(
                prefix=".YuZip-over-", dir=os.path.dirname(target) or ".")
            os.close(fd)
            out = open(tmp_target, "wb")
        else:
            out = open(target, "wb")
        with zf.open(zi) as src, out as dst:
            while True:
                block = src.read(chunk)
                if not block:
                    break
                _extract_guard(limit_state, len(block),
                               zi.compress_size if dst.tell() == 0 else 0)
                dst.write(block)
        # 走到这里 CRC 已由 zipfile 在流末校验通过。
        if tmp_target:
            os.replace(tmp_target, target)
            tmp_target = None
        wrote_ok = True
    except zlib.error as exc:
        if zlib_corrupt_msg:
            raise RuntimeError(zlib_corrupt_msg % name) from None
        raise RuntimeError("解压失败：%s（%s）" % (name, exc)) from None
    except zipfile.BadZipFile as exc:
        raise RuntimeError("解压失败：%s（%s）" % (name, exc)) from None
    finally:
        if not wrote_ok:
            # 直写路径尚未替换成功时删半成品，避免留下截断文件。
            _unlink_quiet(tmp_target or target)

def _raise_no_zip_member_match():
    raise RuntimeError(
        "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")

def extract_zip_with_codec(job, path, dest, codec, members=None, overwrite=True,
                            auto_rename=False, size_confirmed=False):
    """用 Python 解压旧式编码的 ZIP，并修复成员名称。"""
    zinfos, _need, wanted = _zip_extract_plan(
        path, dest, members, codec, job, size_confirmed)
    count = 0
    skipped = 0
    limit_state = {"plain": 0, "packed": 0, "size_confirmed": size_confirmed}
    with zip_open(path) as zf:
        infos = zf.infolist()
        total = len(infos) or 1
        for idx, zi in enumerate(infos):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            name = fix_name(zi.filename, codec)
            if wanted is not None:
                if zi.filename not in wanted and name not in wanted:
                    continue
            target = safe_join(dest, name)
            if zi.is_dir():
                os.makedirs(target, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if auto_rename and os.path.exists(target):
                    # 自动重命名：另存「名字_1」，已有同名文件不动。
                    target = unique_target(target)
                    _job_log(job, "已改名写入 %s" % os.path.relpath(target, dest))
                elif not overwrite and os.path.exists(target):
                    skipped += 1
                    _job_log(job, "跳过已存在 %s" % name)
                    continue
                _write_plain_zip_member(
                    zf, zi, target, overwrite, limit_state, name,
                    zlib_corrupt_msg="解压失败：ZIP 数据已损坏或与目录记录不一致（%s）")
                # 只把真实文件计入数量，目录条目不算解压出来的文件。
                count += 1
            _job_progress(job, min(99, int(idx * 100 / total)))
            _job_log(job, "解出 %s" % name)
    if members and not count and not skipped:
        _raise_no_zip_member_match()
    return count, skipped

# WinZip AES 解压（按指定编码派生密码，7-Zip 无法处理）

# AES S-box（仅加密方向；纯 Python 回退实现使用）
_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)

def _xtime(x):
    """GF(2^8) 上乘 2。"""
    return ((x << 1) ^ 0x1b) & 0xff if x & 0x80 else (x << 1) & 0xff

def _aes_expand_key(key):
    """AES 密钥扩展：支持 128/192/256 位，返回 (扩展字, 轮数)。"""
    nk = len(key) // 4
    if nk not in (4, 6, 8):
        raise ValueError("不支持的 AES 密钥长度 %d 字节" % len(key))
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [_AES_SBOX[b] for b in (t[1:] + t[:1])]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:   # 仅 AES-256 需要这一步
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr

def _aes_encrypt_block(w, block, nr):
    """用扩展后的密钥加密单个 16 字节分组。"""
    s = list(block)

    def ark(rnd):
        for c in range(4):
            for r in range(4):
                s[r + 4 * c] ^= w[rnd * 4 + c][r]

    ark(0)
    for rnd in range(1, nr):
        for i in range(16):
            s[i] = _AES_SBOX[s[i]]
        for r, sh in ((1, 1), (2, 2), (3, 3)):
            t = [s[r + 4 * c] for c in range(4)]
            for c in range(4):
                s[r + 4 * c] = t[(c + sh) % 4]
        for c in range(4):
            i = 4 * c
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            s[i]     = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
            s[i + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
            s[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
            s[i + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
        ark(rnd)
    for i in range(16):
        s[i] = _AES_SBOX[s[i]]
    for r, sh in ((1, 1), (2, 2), (3, 3)):
        t = [s[r + 4 * c] for c in range(4)]
        for c in range(4):
            s[r + 4 * c] = t[(c + sh) % 4]
    ark(nr)
    return bytes(s)

_OPENSSL_CACHE = [None]

def _find_openssl():
    if _OPENSSL_CACHE[0] is None:
        _OPENSSL_CACHE[0] = shutil.which("openssl") or ""
    return _OPENSSL_CACHE[0] or None

class _EvpAes:
    """用 ctypes 调 libcrypto 的 EVP 做 AES-ECB，支持 128/192/256，优先用进程内已加载符号。"""

    _LIB_NAMES = (
        None,                    # 当前进程（内置 runtime 的静态 OpenSSL）
        "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so",
        "libcrypto.dylib", "libcrypto.3.dylib", "libcrypto.1.1.dylib",
    )

    def __init__(self, lib):
        self.lib = lib
        self._ctx_new = lib.EVP_CIPHER_CTX_new
        self._ctx_free = lib.EVP_CIPHER_CTX_free
        self._ciphers = {
            16: lib.EVP_aes_128_ecb,
            24: lib.EVP_aes_192_ecb,
            32: lib.EVP_aes_256_ecb,
        }
        for fn in self._ciphers.values():
            fn.restype = ctypes.c_void_p
        self._init = lib.EVP_EncryptInit_ex
        self._pad = lib.EVP_CIPHER_CTX_set_padding
        self._update = lib.EVP_EncryptUpdate
        self._final = lib.EVP_EncryptFinal_ex
        self._ctx_new.restype = ctypes.c_void_p
        self._ctx_free.argtypes = [ctypes.c_void_p]
        self._init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_char_p, ctypes.c_void_p]
        self._pad.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._update.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                 ctypes.POINTER(ctypes.c_int), ctypes.c_void_p,
                                 ctypes.c_int]
        self._final.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                ctypes.POINTER(ctypes.c_int)]

    def encrypt(self, key, data):
        cipher_fn = self._ciphers.get(len(key))
        if cipher_fn is None:
            raise ValueError("不支持的 AES 密钥长度 %d" % len(key))
        ctx = self._ctx_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            # 缓冲区留整块余量；无填充时输出长度等于输入。
            out = ctypes.create_string_buffer(len(data) + 16)
            n1 = ctypes.c_int(0)
            n2 = ctypes.c_int(0)
            if self._init(ctx, cipher_fn(), None, key, None) != 1:
                raise RuntimeError("EVP_EncryptInit_ex failed")
            self._pad(ctx, 0)
            self._update(ctx, out, ctypes.byref(n1), data, len(data))
            self._final(ctx, ctypes.byref(out, n1.value), ctypes.byref(n2))
# 个别 OpenSSL 忽略 set_padding(0) 补一整块；ECB 分组独立，丢掉即可。
            return out.raw[:len(data)]
        finally:
            self._ctx_free(ctx)

def _load_evp_aes():
    """尝试加载一个可用的 EVP 实现；失败时返回 None 并记住失败。"""
    global _EVP_AES, _EVP_AES_FAILED
    if _EVP_AES is not None or _EVP_AES_FAILED:
        return _EVP_AES
    for name in _EvpAes._LIB_NAMES:
        try:
            lib = ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL) if name else ctypes.CDLL(None)
            _EVP_AES = _EvpAes(lib)
            return _EVP_AES
        except Exception:
            continue
    _EVP_AES_FAILED = True
    return None

def _aes_ecb_encrypt(key, data):
    """AES-ECB 加密（长度须为 16 的倍数）；EVP → openssl → 纯 Python 逐级降级。"""
    bits = len(key) * 8
    if bits not in (128, 192, 256):
        raise ValueError("不支持的 AES 密钥长度 %d 字节" % len(key))
    evp = _load_evp_aes()
    if evp is not None:
        try:
            return evp.encrypt(key, data)
        except Exception:
            # EVP 可能不兼容，标记失败并永久回退。
            global _EVP_AES_FAILED
            _EVP_AES_FAILED = True
    openssl = _find_openssl()
    if openssl:
        try:
            r = subprocess.run([openssl, "enc", "-aes-%d-ecb" % bits, "-K", key.hex(), "-nopad"],
                               input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=120)
            if r.returncode == 0 and len(r.stdout) == len(data):
                return r.stdout
        except Exception:
            pass
    w, nr = _aes_expand_key(key)
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        out[off:off + 16] = _aes_encrypt_block(w, data[off:off + 16], nr)
    return bytes(out)

class _AES_CTR:
    """WinZip AES 的 CTR：16 字节小端计数器，从 1 开始逐块递增。"""

    CHUNK_BLOCKS = 16384  # 每次生成 256 KiB 密钥流：有 AES-NI 时够快，软回退时保留上一块即可续解

    def __init__(self, key):
        self.key = key
        self.block = 0
        self.buf = b""

    def decrypt(self, data):
        out = bytearray(len(data))
        pos = 0
        while pos < len(data):
            if not self.buf:
                n = self.CHUNK_BLOCKS
                counters = b"".join(
                    (self.block + i + 1).to_bytes(16, "little") for i in range(n))
                self.buf = _aes_ecb_encrypt(self.key, counters)
                self.block += n
            take = min(len(self.buf), len(data) - pos)
            chunk = data[pos:pos + take]
            # 大整数整块异或，比逐字节快一个数量级，结果一致。
            xored = int.from_bytes(chunk, "big") ^ int.from_bytes(self.buf[:take], "big")
            out[pos:pos + take] = xored.to_bytes(take, "big")
            self.buf = self.buf[take:]
            pos += take
        return bytes(out)

def _parse_aes_extra(extra):
    """解析 AES 扩展字段 0x9901，返回 (vendor_version, strength, actual_method)。"""
    i = 0
    while i + 4 <= len(extra):
        hid, sz = struct.unpack_from("<HH", extra, i)
        if hid == 0x9901 and sz >= 7:
            d = extra[i + 4:i + 4 + sz]
            if d[2:4] != b"AE":
                return None
            return struct.unpack_from("<H", d, 0)[0], d[4], struct.unpack_from("<H", d, 5)[0]
        i += 4 + sz
    return None

def verify_aes_zip_password(job, path, password, encoding):
    """用自研 PBKDF2+verifier 校验 AES ZIP 密码。

    返回 True=正确 / False=错误 / None=无法判定（非 AES 或解析失败）。
    7-Zip 把 -p 密码固定按 UTF-8 解释，非 UTF-8 编码的密码即使正确也会误报
    "wrong password"，不能拿它的退出码判错；这里与 extract_zip_aes 同款派生，
    实测第一个 AES 成员的 2 字节 verifier，既避免冤枉正确密码，也让批量预检
    能抓到真正的错密码。
    """
    try:
        pwbytes = password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    try:
        with zip_open_stream(path) as (zf, f):
            for zi in zf.infolist():
                if zi.is_dir() or not (zi.flag_bits & 1) or zi.compress_type != 99:
                    continue
                f.seek(zi.header_offset)
                hdr = f.read(30)
                if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
                    continue
                nl, el = struct.unpack_from("<HH", hdr, 26)
                f.seek(zi.header_offset + 30 + nl)
                extra = f.read(el)
                aes = _parse_aes_extra(extra)
                if aes is None:
                    continue
                _vendor, strength, _actual = aes
                if strength not in (1, 2, 3):
                    continue
                keylen = 8 * (strength + 1)
                salt_len = 4 * (strength + 1)
                salt = f.read(salt_len)
                verifier = f.read(2)
                if len(salt) < salt_len or len(verifier) < 2:
                    continue
                derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000, 2 * keylen + 2)
                return hmac.compare_digest(derived[2 * keylen:], verifier)
    except Exception:
        return None
    return None

def extract_zip_aes(job, path, dest, password, encoding, members=None, overwrite=True,
                    codec="", auto_rename=False, size_confirmed=False):
    """自行实现 WinZip AES 解密：7-Zip 的 -p 只按 UTF-8 处理密码。"""
    try:
        pwbytes = password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)
    name_codec = codec or encoding
    zinfos, _need, wanted = _zip_extract_plan(
        path, dest, members, name_codec, job, size_confirmed)
    count, skipped = 0, 0
    chunk = 1024 * 1024
    limit_state = {"plain": 0, "packed": 0, "size_confirmed": size_confirmed}
    with zip_open_stream(path) as (zf, f):
        infos = zf.infolist()
        total = len(infos) or 1
        for idx, zi in enumerate(infos):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            f.seek(zi.header_offset)
            hdr = f.read(30)
            if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
                raise RuntimeError("成员 %s 的局部头损坏" % zi.filename)
            _, _, flag, method, _, _, crc, csize, usize, nl, el = struct.unpack(
                "<4s5H3L2H", hdr)
            nb = f.read(nl)
            extra = f.read(el)
            # 名称可能是 UTF-8（未置 0x800）或旧式代码页。
            if flag & 0x800:
                name = nb.decode("utf-8", "replace")
            else:
                try:
                    name = nb.decode("utf-8")
                except UnicodeDecodeError:
                    try:
                        name = nb.decode(name_codec)
                    except (UnicodeDecodeError, LookupError):
                        name = nb.decode("latin-1")
            if wanted and not (zi.filename in wanted or name in wanted
                               or name.replace("\\", "/") in wanted):
                continue
            target = safe_join(dest, name)
            if zi.is_dir():
                # 目录条目不属于解出来的文件，不计数。
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if auto_rename and os.path.exists(target):
                # 自动重命名：另存「名字_1」，已有文件不动。
                target = unique_target(target)
                _job_log(job, "已改名写入 %s" % os.path.relpath(target, dest))
            elif not overwrite and os.path.exists(target):
                skipped += 1
                _job_log(job, "跳过已存在 %s" % name)
                continue
            aes = _parse_aes_extra(extra) if (flag & 1) and method == 99 else None
            if aes is None:
                if flag & 1:
                    raise RuntimeError(
                        "成员 %s 使用非 AES 加密，请改用默认编码解密" % name)
                # 与代码页路径共用写出逻辑：覆盖走临时名、CRC 通过再原子替换。
                _write_plain_zip_member(zf, zi, target, overwrite, limit_state,
                                        name, chunk=chunk)
                count += 1
            else:
                vendor, strength, actual_method = aes
                # WinZip AES：strength 1/2/3 = AES-128/192/256，salt 8/12/16 字节。
                if strength not in (1, 2, 3):
                    raise RuntimeError(
                        "成员 %s 的 AES 强度不受支持（strength=%d）" % (name, strength))
                if actual_method != 8:
                    raise RuntimeError(
                        "成员 %s 的压缩方式不受支持（method=%d）" % (name, actual_method))
                keylen = 8 * (strength + 1)   # 1/2/3 → 16/24/32 字节
                salt_len = 4 * (strength + 1) # 1/2/3 → 8/12/16 字节
                # 长度以中央目录为准，兼容 data descriptor（本地头 csize 为 0）。
                data_len = zi.compress_size - (12 + salt_len)
                if zi.compress_size < 12 + salt_len or data_len < 0:
                    raise RuntimeError("成员 %s 的加密数据过短" % name)
                salt = f.read(salt_len)
                verifier = f.read(2)
                derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000,
                                              2 * keylen + 2)
                if not hmac.compare_digest(derived[2 * keylen:], verifier):
                    raise PasswordRequired(
                        "密码错误（按 %s 编码派生），请确认密码和编码" % encoding)
                key, mac = derived[:keylen], derived[keylen:2 * keylen]
                ctr = _AES_CTR(key)
                hm = hmac.new(mac, digestmod=hashlib.sha1)
                dec = zlib.decompressobj(-15)
                crc_calc, written = 0, 0
                remaining = data_len
                # 小成员（≤4 MiB）在内存里解完、校验通过再一次性写目标文件：
                # 全程不落地中转文件。大成员仍写同目录临时文件，校验全通过再原子
                # 替换，否则失败会留下部分明文并毁掉原文件。
                in_memory = usize <= AES_MEMORY_LIMIT
                buf = bytearray() if in_memory else None
                target_dir = os.path.dirname(target) or "."
                fd = tmp_target = None
                if not in_memory:
                    fd, tmp_target = tempfile.mkstemp(prefix=".YuZip-aes-", dir=target_dir)
                    job.setdefault("tempfiles", []).append(tmp_target)
                    _temp_journal_add(tmp_target)
                try:
                    dst = _io.BytesIO() if in_memory else os.fdopen(fd, "wb")
                    with dst:
                        while remaining > 0:
                            n = min(chunk, remaining)
                            block = f.read(n)
                            if len(block) != n:
                                raise RuntimeError("成员 %s 数据不完整" % name)
                            # WinZip AES 规定 HMAC 覆盖密文。
                            hm.update(block)
                            plain_ct = ctr.decrypt(block)
                            out = dec.decompress(plain_ct)
                            if out:
                                _extract_guard(limit_state, len(out), n)
                                dst.write(out)
                                crc_calc = zlib.crc32(out, crc_calc)
                                written += len(out)
                            remaining -= n
                        tail = dec.flush()
                        if tail:
                            _extract_guard(limit_state, len(tail), 0)
                            dst.write(tail)
                            crc_calc = zlib.crc32(tail, crc_calc)
                            written += len(tail)
                        auth = f.read(10)
                        if len(auth) != 10 or not hmac.compare_digest(hm.digest()[:10], auth):
                            raise RuntimeError("成员 %s 的 HMAC 校验失败（数据可能损坏）" % name)
                        # AE-2 规范说头部 CRC 固定为 0，但 WinZip/部分国产工具实际会写真实
                        # CRC，只认规范会让这类包一律报「CRC 校验失败」。因此 AE-2 只在
                        # 头部 CRC 非 0 时才比对；完整性仍以 HMAC 为准，不放松校验强度。
                        if vendor >= 2:
                            crc_ok = (crc == 0) or ((crc_calc & 0xffffffff) == crc)
                        else:
                            crc_ok = (crc_calc & 0xffffffff) == crc
                        if written != usize or not crc_ok:
                            raise RuntimeError("成员 %s 的大小或 CRC 校验失败" % name)
                        if in_memory:
                            buf = dst.getvalue()
                    if in_memory:
                        with open(target, "wb") as out_fh:
                            out_fh.write(buf)
                    else:
                        os.replace(tmp_target, target)
                        _temp_journal_remove(tmp_target)
                except Exception:
                    # 校验失败或中断：丢临时文件，目标文件不动。
                    if tmp_target is not None:
                        _unlink_quiet(tmp_target)
                    raise
                count += 1
            _job_progress(job, min(99, int((idx + 1) * 100 / total)))
            _job_log(job, "解出 %s" % name)
    if members and not count and not skipped:
        _raise_no_zip_member_match()
    return count, skipped

def zip_needs_codepage(path, password=""):
    """ZIP 里有未置 UTF-8 标志、按 UTF-8 解不开的名称时为 True。

    判定按 (realpath, 大小, mtime_ns) 短时缓存：同一次解压的多处探测共用一次
    中央目录扫描，大 ZIP 不必反复全量列出。
    """
    if password or not is_zip(path):
        return False
    try:
        st = os.stat(path)
        key = (os.path.realpath(path), st.st_size, st.st_mtime_ns)
    except OSError:
        key = None
    if key:
        with _CACHE_LOCK:
            found, hit = _lru_get(_CODEPAGE_CACHE, key)
            if found:
                return hit
    verdict = _zip_needs_codepage_uncached(path)
    if key:
        with _CACHE_LOCK:
            _lru_put(_CODEPAGE_CACHE, key, verdict, _CODEPAGE_CACHE_MAX)
    return verdict

def _zip_needs_codepage_uncached(path):
    try:
        with zip_open(path) as zf:
            for zi in zf.infolist():
                if zi.flag_bits & 0x800:
                    continue
                try:
                    zi.filename.encode("cp437").decode("utf-8")
                except (UnicodeEncodeError, UnicodeDecodeError):
                    return True
    except Exception:
        return False
    return False

def extract_tar_stream(job, path, dest, members, overwrite, threads, password, codec="",
                       existing=None, auto_rename=False, size_confirmed=False, split=False):
    """解压 tar.gz 等单流归档；选中成员时用 7-Zip 的 include filter 直接解出，不落中间包。

    7-Zip 对 -si 的 tar 流支持 -- 之后的成员过滤器（文件、目录递归、原始字节名均验证有效），
    故一次管道直解、不落中间包。注意 7-Zip 的 "Files: N" 对 tar 流报的是全包数，
    不可作产出依据，仍以磁盘快照核对实际写出。
    """
    # 按成员解压时不复制/落地中间文件，也不该因会话里残留密码就误拒绝。
    if password and members:
        raise ValueError("%s 不支持带密码按成员解压，请先解压整个流或改用 7z/zip" % os.path.basename(path))
    # 解压前按 tar 成员估算总体积并检查链接/危险路径；与 7z 主路径守卫保持一致。
    # 同时拿到成员列表，用于识别选中的名字是否匹配到归档成员。
    _tar_total, tar_entries = _tar_stream_size_guard(path, job=job, size_confirmed=size_confirmed,
                                                     members=members, split=split)
    _check_free_space(dest, _tar_total, job=job)
    tar_files = sum(1 for e in tar_entries if not e.get("Folder")) if tar_entries else None
    if members:
        tar_files = len(members)
    # 磁盘快照：覆盖/跳过/自动重命名都靠它核对真实产出（7z 的 Files:N 对 tar 流不可信）。
    tar_before = _snapshot_entries(dest)
    already = _already_present(dest, members, codec) if members else 0
    # 外层进程：7z x -so 把 gzip/bz2/xz 流解成 tar 字节流，管道喂给第二段。
    p1 = subprocess.Popen([SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    # 第二段：从 stdin 读 tar 流直接解到 dest。-snl -snh 让链接成员原样记录而不解成
    # 真实文件，防止逃逸；-bsp1 输出百分比，_pump_pipeline 按字节块解析进度。
    # 缓冲区用二进制（不给 text=True）：进度用 \x08 覆盖刷新，text 逐行读会积压到退出。
    args = ["x", "-si", "-ttar", "-y", "-snl", "-snh", "-bsp1", "-o%s" % dest,
            "-mmt=%d" % threads if threads else "-mmt=on"]
    if auto_rename:
        args.append("-aou")   # 同名文件另存成「名字_1」，原文件不动
    elif not overwrite:
        args.append("-aos")   # 同名文件跳过，磁盘状态不变
    if members:
        # 前端 selected 存的是 7z 的 Path（可能含 PUA/代理转义的原始字节名），
        # member_filters 与 7z 主路径 do_extract 同款口径还原成归档内的原始字节。
        args += ["-spd", "--"] + member_filters(members, codec)
    p2 = subprocess.Popen([SEVENZ] + args, stdin=p1.stdout, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0)
    p1.stdout.close()
    _job_update(job, procs=[p1, p2], proc=p2)
    _job_update(job, stage="正在解压", progress=0)
    out = _pump_pipeline(job, [p1, p2], stream=p2.stdout, log=job["log"],
                         collect=True, parse_percent=True)
    if job.get("cancelled"):
        raise RuntimeError("任务已取消")
    if p2.returncode != 0:
        tar_err = _inspect_7z_errors(out)
        # 与 7z 主路径同口径：数据损坏优先于密码错，避免组合话术误弹密码框。
        if tar_err["data_error"]:
            raise RuntimeError("解压失败：数据校验未通过，压缩包可能已损坏或被截断")
        if tar_err["wrong_password"]:
            raise PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
        raise RuntimeError("解压失败（退出码 %d）" % p2.returncode)
    # 外层 7z 的退出码必须单独检查：gzip/bz2/xz 的尾部 CRC/长度损坏时，第二段往往
    # 已收完所有 tar 块并成功退出，只看 p2 会把「截断/校验和错误」当成解压成功。
    if p1.returncode not in (0, 1, None):
        raise RuntimeError(
            "解压失败：外层数据流校验未通过（退出码 %d），压缩包可能已损坏或被截断" % p1.returncode)

    if members:
        # 选中的名字是否匹配到归档成员：用与前端同源的 Path/FixedPath 列表判断，
        # 避免依赖磁盘快照（重复解压相同内容时 mtime 不变会误判为 0）。
        matched = 0
        if tar_entries:
            have = set()
            for e in tar_entries:
                for key in ("Path", "FixedPath"):
                    v = e.get(key)
                    if v:
                        have.add(_normalize_member_path(v))
                        have.add(_normalize_member_path(pua_escape(v)))
            for m in members:
                if (_normalize_member_path(m) in have
                        or _normalize_member_path(pua_escape(m)) in have):
                    matched += 1
        files_after, _dirs_after = _snapshot_entries(dest)
        written = sum(1 for p, s in files_after.items() if tar_before[0].get(p) != s)
        if not matched:
            raise RuntimeError(
                "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
        result = {"dest": dest, "method": "7zzs-tar-stream", "files": written}
        notes = []
        if not written:
            if already >= len(members):
                notes.append("目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」")
                result["skipped"] = already
            else:
                notes.append("选中的文件内容与目标目录现有文件相同，未发生写入")
        else:
            skipped = max(0, matched - written)
            if skipped:
                result["skipped"] = skipped
                notes.append("有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped)
        renamed, used = repair_extracted_names(dest, codec, existing)
        if renamed:
            result["renamed"] = renamed
            result["filenameEncoding"] = used
            notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % (used.upper(), renamed))
        if notes:
            result["note"] = "；".join(notes)
        return result

    # 整包解压：管道 -aos 对 tar 流无效，只按实际写出来核对。
    # 解压管道已在上面统一执行完毕（out/p2/tar_before 均可复用）。
    files_written, note = _written_stats(out, dest, tar_before, overwrite,
                                         archive_files=tar_files)
    renamed, used = repair_extracted_names(dest, codec, existing)
    result = {"dest": dest, "files": files_written, "method": "7zzs-tar-stream", "output": out[-4000:]}
    if tar_files and files_written is not None and not overwrite:
        result["skipped"] = max(0, tar_files - files_written)
    notes = []
    if note:
        notes.append(note)
    if auto_rename:
        auto_note = _auto_rename_note(tar_before, dest)
        if auto_note:
            notes.append(auto_note)
    if renamed:
        result["renamed"] = renamed
        result["filenameEncoding"] = used
        notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % (used.upper(), renamed))
    if notes:
        result["note"] = "；".join(notes)
    return result

def _extract_result_notes(result, *, note=None, before=None, dest=None,
                          auto_rename=False, skipped=0, count=0,
                          auto_cp=False, renamed=0, used=None):
    """统一装配解压结果的 note 字段，消除三处结果分支的重复拼装。

    notes 之间用「；」连接；顺序固定：前置 note → 自动编码提示 → 自动改名 →
    跳过提示 → 名称修复。各调用方只传自己有的素材。
    """
    notes = []
    if note:
        notes.append(note)
    if auto_cp:
        notes.append("文件名非 UTF-8，已自动按 GBK 还原；若不是中文乱码，请手动选择正确编码后重试")
    if auto_rename and before is not None and dest is not None:
        auto_note = _auto_rename_note(before, dest)
        if auto_note:
            notes.append(auto_note)
    if skipped:
        notes.append(("有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped
                      if count else
                      "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」"))
    if renamed:
        result["renamed"] = renamed
        result["filenameEncoding"] = used
        notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % ((used or "").upper(), renamed))
    if notes:
        result["note"] = "；".join(notes)
    return result

def _auto_rename_note(before, dest):
    """统计因同名冲突被自动改名的文件数。

    形如「名字_1」解压前不存在、又对应一个原本就存在的同名文件，据此识别。
    """
    files_before = set(before[0])
    files_after = _snapshot_entries(dest)[0]
    renamed = 0
    for path in files_after:
        if path in files_before:
            continue
        folder, name = os.path.split(path)
        stem, ext = os.path.splitext(name)
        matched = re.match(rb"^(.*)_[0-9]+$", stem)
        if not matched:
            continue
        if os.path.join(folder, matched.group(1) + ext) in files_before:
            renamed += 1
    if not renamed:
        return ""
    return "已自动重命名 %d 个同名文件，原有文件保持不变" % renamed

def _snapshot_entries(root):
    """记录目录树条目状态：文件记 (大小, mtime)，目录单独成集。

    以字节路径为键，避免非 UTF-8 成员名在比对时丢精度。
    """
    files, dirs = {}, set()
    if not os.path.isdir(root):
        return files, dirs
    for dirpath, dirnames, filenames in os.walk(root.encode()):
        for name in dirnames:
            dirs.add(os.path.join(dirpath, name))
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                info = os.stat(full)
            except OSError:
                continue
            files[full] = (info.st_size, info.st_mtime_ns)
    return files, dirs

def _record_last_new_files(job, final_dest, before_state):
    """记录本次解压相对 before_state 新增/变化的文件路径（供嵌套解压扫描）。"""
    try:
        after = _snapshot_entries(final_dest)[0]
        before = before_state[0] if before_state else {}
        job["_last_new_files"] = [os.fsdecode(p) for p, st in after.items()
                                  if before.get(p) != st]
    except Exception:
        job["_last_new_files"] = []


def _drop_new_outputs(dest, before_files, before_dirs, dest_existed, job=None):
    """失败/取消时只删除本次新增的文件与空目录，解压前已有的一切原样保留。

    覆盖模式下被写坏的原文件无法还原（解压前没有备份），这里只负责清走残留；
    仅失败路径调用，正常成功不会触发，避免误删用户文件。
    """
    if not os.path.isdir(dest):
        return 0
    root = os.fsencode(dest)
    removed = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for name in filenames:
            p = os.path.join(dirpath, name)
            if p in before_files:
                continue
            try:
                os.unlink(p)
                removed += 1
            except OSError:
                pass
        for name in dirnames:
            p = os.path.join(dirpath, name)
            if p in before_dirs:
                continue
            try:
                os.rmdir(p)
            except OSError:
                pass
    if not dest_existed:
        try:
            os.rmdir(root)
        except OSError:
            pass
    if removed and job is not None:
        try:
            _job_log(job, "解压失败，已清理本次新增的 %d 个未完成文件" % removed)
        except Exception:
            pass
    return removed


def _run_partial_cleanup(job):
    """任务失败时按登记的快照清理未完成产物；成功后登记会被丢弃。"""
    item = job.pop("_partial_cleanup", None)
    if not item:
        return
    try:
        _drop_new_outputs(*item, job=job)
    except Exception:
        pass


def _reported_files(out):
    """取 7-Zip 自己统计的「Files: N」，没有该行时返回 None。"""
    found = re.findall(r"^\s*Files:\s*(\d+)\s*$", out or "", re.M)
    return int(found[-1]) if found else None

def _inspect_7z_errors(out):
    """解析 7-Zip 错误输出，区分数据损坏与密码错误。

    加密文件解密后 CRC 不过时，7-Zip 固定打印
    "Data Error in encrypted file. Wrong password?"，同一句里同时有
    data error 与 wrong password 两个关键词。此时头文件已用密码解开、
    其余成员也已正常解出，是数据坏而非密码错，必须按损坏处理，不能弹密码框。
    返回各标志、失败成员名与 7-Zip 自报的坏文件数。
    """
    text = out or ""
    lowered = text.lower()
    # 只有明确的数据错误文案才算损坏；"sub items errors"/"archives with errors"
    # 是汇总行，密码错与损坏都会出现，不能据此判定，否则真密码错会被误当损坏。
    data_error = ("data error" in lowered or "crc failed" in lowered)
    has_pw_hint = any(hint in lowered for hint in (
        "wrong password", "enter password", "cannot open encrypted archive",
        "password is incorrect", "password required"))
    # "Data Error in encrypted file. Wrong password?" 是「密码已解开但解密后 CRC 失败」，
    # 属数据坏；只有没有数据错误文案时的密码提示，才是真正的密码错。
    wrong_password = has_pw_hint and not data_error
    no_space = ("no space left" in lowered or "not enough space" in lowered
                or "there is not enough space" in lowered)
    not_archive = "is not archive" in lowered
    # "ERROR: ... Wrong password? : 943.mp4" → 取冒号后的成员名。
    failed = []
    for line in text.splitlines():
        if "data error" in line.lower() and " : " in line:
            name = line.rsplit(" : ", 1)[-1].strip()
            if name:
                failed.append(name)
    count = len(failed)
    if not count:
        m = re.search(r"sub items errors:\s*(\d+)", lowered)
        count = int(m.group(1)) if m else 0
    return {"data_error": data_error, "wrong_password": wrong_password,
            "has_pw_hint": has_pw_hint, "no_space": no_space, "not_archive": not_archive,
            "failed": failed, "count": count}


def _count_new_files(dest, before):
    """统计相对快照 before 本次实际写出/变化的文件数。"""
    files_before = before[0]
    files_after = _snapshot_entries(dest)[0]
    return sum(1 for path, state in files_after.items()
               if files_before.get(path) != state)


def _already_present(dest, members, codec=""):
    """统计选中成员中解压前已存在的数量。

    「-aos 跳过」与「成员名对不上」都只输出 No files to process，靠它区分；
    成员名可能是修复名或原始字节，几种写法都试。
    """
    hit = 0
    base_real = os.path.realpath(dest)  # 所有成员共用，避免逐候选重复 realpath(dest)
    for name in members or []:
        candidates = [name, pua_escape(name), fix_name(name, codec)]
        found = False
        seen = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            try:
                target = safe_join(dest, cand, base_real)
            except (ValueError, OSError):
                continue
            if os.path.exists(target):
                found = True
                break
        if found:
            hit += 1
    return hit

def _written_stats(out, dest, before, overwrite, members=None, already=0, archive_files=None):
    """核对是否真的写出内容，返回 (文件数, 提示语)。

    没写出时 7-Zip 也返回 0（名字不匹配／空包／-aos 全跳过），故按目录变化核对。
    archive_files 为归档内文件总数（不含目录），传入后可精确算出被跳过的同名冲突数。
    """
    files_before, dirs_before = before
    files_after, dirs_after = _snapshot_entries(dest)
    # 新增或 (大小, mtime) 变化的才算本次写出。
    written = sum(1 for path, state in files_after.items()
                  if files_before.get(path) != state)
    new_dirs = len(dirs_after - dirs_before)
    if written:
        # 归档文件数 - 实际写入数 = 被 -aos 跳过的冲突数（部分冲突时也要提示）。
        skipped = (archive_files - written) if archive_files is not None else 0
        if skipped > 0:
            return written, "有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped
        return written, ""
    reported = _reported_files(out)
    # 跳过时只有 Files: 0，无匹配项则是 No files to process，
    # 据此区分「跳过」与「根本没解出东西」。
    no_match = "no files to process" in (out or "").lower()
    if overwrite and reported:
        # 覆盖会还原 mtime，磁盘比对无效，以 7-Zip 统计为准。
        return reported, ""
    if overwrite and reported is None and "everything is ok" in (out or "").lower():
        # 少数条目不打 Files 行，数量未知时不谎报 0。
        return None, "7-Zip 未报告文件数量"
    if members:
        # 成员本就在目录里则全跳过属正常，否则是名字没对上。
        if not overwrite and already >= len(members):
            return 0, "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」"
        raise RuntimeError(
            "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
    if new_dirs:
        return 0, "解压完成，但压缩包内只有空文件夹，没有文件"
    if not overwrite and reported is not None and not no_match and files_before:
        return 0, "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」"
    raise RuntimeError(
        "解压失败：没有解出任何文件。若目标目录里已有同名文件，请勾选「覆盖已存在文件」"
        "或「自动重命名」后重试；若压缩包为空或已损坏，请检查文件是否完整。")

def _raw_name_entries(root, exclude=None):
    """生成 (目录, 磁盘名, 原始字节名)；兼容 7-Zip 26.x 直接透传与旧版 PUA 两种写法。"""
    for dirpath, dirnames, filenames in os.walk(root.encode(), topdown=False):
        for name in list(dirnames) + list(filenames):
            if exclude and os.path.join(dirpath, name) in exclude:
                continue
            try:
                text = name.decode("utf-8")
            except UnicodeDecodeError:
                yield dirpath, name, name          # 原始字节（26.x）
                continue
            if any(0xEF00 <= ord(ch) <= 0xEFFF for ch in text):
                yield dirpath, name, name_to_bytes(text)  # PUA 转义（旧版本）

def repair_extracted_names(dest, codec="", existing=None):
    """把 7-Zip 写出的原始字节名解码后重命名；只处理本次解压新增的文件。"""
    found = list(_raw_name_entries(dest, existing))
    if not found:
        return 0, ""

    if not codec or codec.lower() in ("utf-8", "utf8", "auto"):
        best, _ = score_codepages([name for _d, _disk, name in found])
        if not best:
            return 0, ""
        codec = best

    renamed = 0
    for dirpath, disk_name, name in found:
        try:
            text = name.decode(codec)
        except UnicodeDecodeError:
            continue
        src = os.path.join(dirpath, disk_name)
        # 即使归档中存储了斜杠或 ".."，也不要越出 dest。
        if "/" in text or text in (".", ".."):
            continue
        target = os.path.join(dirpath, text.encode("utf-8"))
        if os.path.exists(target):
            continue
        try:
            os.rename(src, target)
            renamed += 1
        except OSError:
            continue
    return renamed, codec

def member_filters(members, codec=""):
    """把界面上的成员名还原成归档里存储的原始字节，供 7-Zip 按字节匹配。"""
    out = []
    for m in members:
        if not isinstance(m, str):
            m = str(m)
        raw = None
        if has_raw_bytes(m):
            raw = name_to_bytes(m)
        elif codec and codec.lower() not in ("utf-8", "utf8", "auto"):
            try:
                raw = m.encode(codec)
            except (UnicodeEncodeError, LookupError):
                raw = None
        if raw is None:
            out.append(m)
        else:
            out.append(raw)
    return out

def _retry_aou_if_skipped(args, job, path, before_state, dest, archive_files,
                          overwrite, auto_rename, members, out):
    """-aos 把带前缀伪装 ZIP 的成员误判为已存在而全跳过时，自动改用 -aou 重试。

    返回 (可能更新的 7z 输出, 是否走了自动重命名)。只在满足全部条件时触发：
    未开覆盖/自动重命名、整包解压（非按成员）、归档列表确认有文件、磁盘一个都没解出，
    且目标目录原本为空或归档是带前缀 SFX。避免改变常规归档「跳过同名」的语义。
    """
    if (overwrite or auto_rename or members or not archive_files
            or "-aos" not in args
            or (before_state[0] and zip_prefix_offset(path) <= 0)):
        return out, auto_rename
    files_after, _dirs_after = _snapshot_entries(dest)
    wrote = sum(1 for p, s in files_after.items() if before_state[0].get(p) != s)
    if wrote:
        return out, auto_rename
    retry_args = ["-aou" if a == "-aos" else a for a in args]
    _job_log(job, "归档内有文件但常规解压未解出，已自动改用重命名方式重试")
    try:
        rc2, out2 = run7z(retry_args, job=job)
    except RuntimeError:
        return out, auto_rename
    if rc2 != 0:
        return out, auto_rename
    return out2, True


def _archive_stem(path):
    """压缩包去掉复合后缀后的名字，用作「包名文件夹」的默认名。"""
    base = os.path.basename(path)
    # 分卷首卷（x.7z.001）按逻辑包名取，不把 .001 当扩展名。
    if re.match(r"^.+\.\d{1,3}$", base):
        base = base.rsplit(".", 1)[0]
    lowered = base.lower()
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst",
                   ".tgz", ".tbz2", ".txz"):
        if lowered.endswith(suffix):
            return base[: -len(suffix)] or "extracted"
    stem = os.path.splitext(base)[0]
    return stem or "extracted"


def _unique_folder_from(number, path, job):
    """从指定序号起认领 X_N（并发安全），用于原目录已存在时的整套换名。"""
    parent, name = os.path.split(path)
    while True:
        candidate = os.path.join(parent, "%s_%d" % (name, number))
        if _claim_extract_name(candidate, job):
            return candidate
        number += 1


def _claim_extract_name(path, job, reuse=False):
    """在锁内认领输出目录名：被别的任务占用或（非复用时）已存在则失败。

    认领记录挂到 job["_claim"]，do_extract 结束时统一释放；进程内所有任务
    共用 archive 的 _CLAIMED_OUTPUTS 与 OUTPUT_NAME_LOCK，保证 check-then-act 原子。
    """
    key = os.path.realpath(path)
    with OUTPUT_NAME_LOCK:
        if key in _CLAIMED_OUTPUTS:
            return False
        if os.path.lexists(path) and not (reuse and os.path.isdir(path)):
            return False
        _CLAIMED_OUTPUTS.add(key)
        if job is not None and not job.get("_claim"):
            job["_claim"] = key
        return True


def _entry_is_folder(entry):
    value = entry.get("Folder")
    if isinstance(value, str):
        return value.strip().lower() in ("+", "true", "yes", "1")
    return bool(value)


def _top_folders(entries):
    """判断归档顶层布局。返回 (root, True) 表示只有一个顶层文件夹。"""
    roots = {}
    for entry in entries or []:
        norm = _normalize_member_path(entry.get("Path") or "")
        norm = norm.replace(os.sep, "/").strip("/")
        if not norm:
            continue
        segment = norm.split("/")[0]
        if segment in (".", ".."):
            return "", False
        slot = roots.setdefault(segment, {"dir_entry": False, "loose_file": False})
        if norm == segment:
            if _entry_is_folder(entry):
                slot["dir_entry"] = True
            else:
                slot["loose_file"] = True
        else:
            slot["dir_entry"] = True
    if len(roots) != 1:
        return "", False
    name, slot = next(iter(roots.items()))
    # 顶层出现松散文件即视为松散布局，改用包名文件夹包起来。
    if slot["loose_file"] or not slot["dir_entry"]:
        return "", False
    return name, True


def _occupied_target_plan(target, job):
    """目标名被文件占着时：找已存在的 X_N 文件夹复用，否则用 X_1 暂存落位。

    返回 (目录, 是否需要暂存)：暂存=True 时目标目录还不存在，不能直接往里写。
    复用已存在目录时不认领；需要新建 X_N 时原子认领，避免并发任务撞名。
    """
    parent, name = os.path.split(target)
    number = 1
    while True:
        candidate = os.path.join(parent, "%s_%d" % (name, number))
        if os.path.isdir(candidate):
            return candidate, False
        if not os.path.exists(candidate):
            if _claim_extract_name(candidate, job):
                return candidate, True
        number += 1


def _smart_layout(path, params, container, entries, job):
    """算解压布局：写入目录、最终结果目录、是否需要暂存后整文件夹改名。

    单顶层文件夹：直接用归档里的文件夹名，不套包名。
    松散/多根：放进包名去复合后缀的文件夹。
    自动重命名只针对文件夹（整套换名 X_N），不逐文件改名。
    """
    stem = _archive_stem(path)
    auto_rename = bool(params.get("autoRename"))
    root, single = _top_folders(entries)
    # 原始字节名无法可靠地在磁盘上比对存在性，退回包名文件夹更稳妥。
    single = single and not has_raw_bytes(root)
    note = ""
    staging = False
    if single:
        target = os.path.join(container, root)
        if os.path.isdir(target):
            if auto_rename:
                # 目标已存在且要整套换名：从 X_1 起认领一个没人用的名字。
                final = _unique_folder_from(1, target, job)
                note = "目标文件夹已存在，整套内容已另存为「%s」" % os.path.basename(final)
                staging = True
                write_dir = ""
            else:
                final = target
                write_dir = container
        elif os.path.exists(target):
            final, staging = _occupied_target_plan(target, job)
            note = "目标位置被同名文件占用，整套内容已另存为「%s」" % os.path.basename(final)
            write_dir = "" if staging else final
        else:
            final = target
            write_dir = container
    else:
        final = os.path.join(container, stem)
        if os.path.isdir(final) and auto_rename:
            final = _unique_folder_from(1, final, job)
            note = "目标文件夹已存在，整套内容已另存为「%s」" % os.path.basename(final)
        elif os.path.exists(final) and not os.path.isdir(final):
            final, _ = _occupied_target_plan(final, job)
            note = "目标位置被同名文件占用，整套内容已另存为「%s」" % os.path.basename(final)
        write_dir = final
    # 未走任何认领分支（原目录可直接写）时也要占住最终名，防止并发任务同时写入。
    if job is not None and not job.get("_claim"):
        if not _claim_extract_name(final, job, reuse=not auto_rename):
            if not auto_rename:
                raise ValueError("目标文件夹正在被其他任务使用，请稍后重试或开启自动重命名")
            final = _unique_folder_from(1, final, job)
            staging = single
            write_dir = "" if staging else final
            note = "目标文件夹已被占用，整套内容已另存为「%s」" % os.path.basename(final)
    return {
        "container": container,
        "root": root if single else stem,
        "single": single,
        "final": final,
        "staging": staging,
        "staging_dir": "",
        "write_dir": write_dir,
        "note": note,
    }


def _smart_entries(path, params, job):
    """取顶层布局需要的成员表；分卷先确定能否直读，必要时提前合并并复用。

    返回 (entries, zpath)：zpath 可能与 path 不同（提前合并的临时归档），
    调用方沿用它解压，避免二次合并几 GB 的分卷。
    """
    zpath = path
    pwd_arg = sevenz_password_arg(params.get("password") or "",
                                  params.get("passwordEncoding") or "")
    if split_volume_parts(path) and not is_zip(path):
        if _split_direct_ok(path, job, pwd_arg):
            zpath = path
        else:
            _job_update(job, stage="正在合并分卷")
            zpath = materialize_split_archive(path, job, preferred_dir=None)
            _job_update(job, _smart_merged_path=zpath)
    try:
        listing = do_list(job, {
            "path": zpath,
            "password": params.get("password") or "",
            "passwordEncoding": params.get("passwordEncoding") or "",
            "codepage": params.get("codepage") or "",
            "uid": params.get("uid"),
        })
    except (PasswordRequired, SizeConfirmRequired):
        raise
    except Exception:
        # 列不出（损坏/暂时不支持等）时不阻断：按旧布局走，真正解压时再报错。
        return None, zpath
    # 文件名可见的加密 7z 也要在创建输出目录之前进入密码流程。
    if not pwd_arg and not params.get("members") and _encrypted_7z_member(listing):
        raise PasswordRequired("该压缩包的文件内容已加密，请输入密码")
    return listing.get("entries") or [], zpath


def _smart_finish(layout, job=None):
    """单顶层文件夹需要整套换名时，把暂存目录里的顶层文件夹搬到最终名字。"""
    staging = layout.get("staging_dir")
    if not staging:
        return
    final = layout["final"]
    source = os.path.join(staging, layout["root"])
    try:
        if os.path.isdir(source):
            if os.path.exists(final):
                raise ValueError("目标位置已被占用：%s" % final)
            os.rename(source, final)
        else:
            # 空包等没解出顶层目录的情况：暂存目录本身作为结果。
            os.rename(staging, final)
    finally:
        if os.path.isdir(staging):
            shutil.rmtree(staging, ignore_errors=True)
    if job is not None and layout.get("note"):
        job["_smart_note"] = layout["note"]


def _reset_failed_attempt(job):
    """放弃一次失败的解压尝试：清理新增残留、释放目录认领与任务瞬态字段。"""
    _run_partial_cleanup(job)
    job.pop("_smart_note", None)
    job.pop("_smart_merged_path", None)
    job.pop("_last_new_files", None)


def _prompt_nested_password(job, path, reason=""):
    """阻塞等待前端提交内层包密码，返回 {action:"ok"|"skip", ...}。

    任务取消时抛 RuntimeError("任务已取消")；前端点取消/跳过时返回 action=skip。
    """
    name = os.path.basename(path)
    if reason:
        msg = "%s；点「取消」将跳过该包并保留原文件。" % reason
    else:
        msg = "内层压缩包「%s」需要密码；点「取消」将跳过该包并保留原文件。" % name
    wait = {"event": threading.Event(), "promptId": uuid.uuid4().hex[:8],
            "path": path, "name": name, "message": msg, "result": None}
    job["_pwd_wait"] = wait
    _job_update(job, stage="等待输入内层包密码：%s" % name)
    _job_log(job, "内层压缩包需要密码，等待输入：%s" % name)
    try:
        while True:
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            if wait["event"].wait(0.5):
                break
        return wait.get("result") or {"action": "skip"}
    finally:
        if job.get("_pwd_wait") is wait:
            job.pop("_pwd_wait", None)


def _extract_once(job, params):
    """每次尝试独立管理输出目录认领和失败清理，嵌套任务也走相同路径。"""
    try:
        result = _do_extract_impl(job, params)
    except BaseException:
        _reset_failed_attempt(job)
        raise
    finally:
        _release_claim(job.pop("_claim", None))
    job.pop("_partial_cleanup", None)
    note = job.pop("_smart_note", "")
    if note:
        result["note"] = note if not result.get("note") else note + "；" + result["note"]
    return result, params, job.pop("_last_new_files", [])


def _extract_attempt_trial(job, params, path, uid, cand):
    """只跳过明确错误的密码，磁盘、权限、体积等异常原样上报。"""
    if candidate_password_ok(job, path, cand, uid) is False:
        return None
    try:
        return _extract_once(job, _candidate_params(params, cand))
    except PasswordRequired:
        return None


def _extract_with_auto_password(job, params, settings, nested=False):
    """执行一次解压；密码缺失/错误时按设置自动尝试候选密码（仅 UTF-8）。

    顶层：先初始密码 -> 自动尝试密码库/当前输入（UTF-8）-> 仍失败抛 PasswordRequired 由前端弹窗。
    内层包（nested=True）：先初始外层密码 -> 自动候选（含密码库，UTF-8）-> 全部失败后阻塞等待前端输入密码（可跳过该包）。
    返回 (result, effective_params, new_files)。
    """
    try:
        return _extract_once(job, params)
    except PasswordRequired as first_exc:
        auto_on = auto_password_enabled(settings)
        if not auto_on and not nested:
            raise
        try:
            path = safe_path(params.get("path"), must_exist=True)
        except Exception:
            raise first_exc from None
        uid = params.get("uid")
        candidates = _retry_passwords(uid, path, params, settings)
        if candidates:
            _job_log(job, ("内层包" if nested else "") +
                     "密码不可用，开始自动尝试密码候选（共 %d 个）" % len(candidates))
        for idx, cand in enumerate(candidates):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            _job_update(job, stage="正在尝试自动匹配的密码（%d/%d）" % (idx + 1, len(candidates)))
            got = _extract_attempt_trial(job, params, path, uid, cand)
            if got is None:
                continue
            result, trial, new_files = got
            if result.get("partial") or not result.get("files"):
                return got
            auto_password_cache_put(uid, path, cand)
            label = auto_password_source_label(cand["source"])
            enc_label = "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand.get("encoding")
            _job_update(job, stage="已自动匹配密码")
            _job_log(job, ("内层包" if nested else "") + "已自动匹配密码（来源：%s%s）" % (
                label, ("，编码：" + enc_label) if enc_label else ""))
            result["autoPassword"] = {"used": True, "source": label,
                                      "encoding": enc_label}
            return result, trial, new_files
        if not nested:
            raise first_exc

        # 内层包：所有自动尝试失败后，才弹窗等待用户输入（可取消跳过该包）。
        reason = "密码自动尝试未成功" if candidates else "该内层包已加密"
        while True:
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            answer = _prompt_nested_password(job, path, reason)
            if (answer.get("action") or "skip") != "ok":
                raise NestedPasswordSkipped("用户跳过内层包密码输入")
            pwd = answer.get("password") or ""
            enc = (answer.get("passwordEncoding") or "").strip() or "utf-8"
            cand = {"password": pwd, "encoding": enc, "source": "manual"}
            got = _extract_attempt_trial(job, params, path, uid, cand)
            if got is not None:
                result, trial, new_files = got
                if result.get("partial") or not result.get("files"):
                    return got
                auto_password_cache_put(uid, path, cand)
                enc_label = "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand.get("encoding")
                _job_update(job, stage="已匹配内层包密码")
                _job_log(job, "内层包已用手动密码解开（手动输入%s）" % (
                    ("，编码：" + enc_label) if enc_label else ""))
                result["autoPassword"] = {"used": True, "source": "手动输入",
                                          "encoding": enc_label}
                return result, trial, new_files
            reason = "密码或编码不正确，请重新输入"


def do_extract(job, params):
    """解压入口：自动密码、失败清理与可选嵌套/清理/删原包后处理。"""
    settings = get_settings(params.get("uid"))
    original = _original_identity(params.get("path")) if settings.get("deleteOriginal") else None
    result, eff_params, new_files = _extract_with_auto_password(job, params, settings)
    if result and not params.get("_nested"):
        _apply_post_extract_options(job, eff_params, result, new_files, settings, original)
    return result


def _zip_has_aes_entries(path):
    """ZIP 是否含 WinZip AES 加密成员（compress_type=99 且加密标志置位）。"""
    try:
        with zip_open(path) as zf:
            return any(zi.compress_type == 99 and (zi.flag_bits & 1) for zi in zf.infolist())
    except Exception:
        return False


def _do_extract_impl(job, params):
    path = safe_path(params.get("path"), must_exist=True)
    uid = params.get("uid")
    if acl_denied(path, uid):
        raise ValueError("当前用户没有读取该压缩包的权限")
    from_suffix = assert_archive(path)
    mismatch = detect_mislabeled(path)
    if mismatch:
        raise ValueError(mismatch)
    # 自解压包按内层格式直读，避免把 EXE 外壳当成归档。
    zpath, forced_type = sfx_archive_path(path, job)
    # 后缀兜底时强制按该类型解压，失败明确报错。
    if not forced_type and from_suffix:
        forced_type = sevenz_type_for(detect_with_fallback(path)[0])

    dest_arg = (params.get("dest") or "").strip()
    if dest_arg:
        container = safe_path(dest_arg)
    else:
        container = safe_path(os.path.dirname(path) or ".")
    # 容器被同名文件占用时明确报错；智能解压只重命名文件夹，不改输出位置。
    if os.path.exists(container) and not os.path.isdir(container):
        raise ValueError("输出位置被同名文件占用：%s" % container)
    # acl_denied 的 write 模式内部会上溯到最近存在的目录，容器可能尚未创建。
    if acl_denied(container, uid, "write"):
        raise ValueError("当前用户没有写入目标目录的权限")

    password = params.get("password") or ""
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    # 7-Zip 的 -p 按原始字节传递：非 UTF-8 密码编码先转成字节载体。
    pwd_arg = sevenz_password_arg(password, pwd_encoding)
    # 智能解压：容器只代表「解压到哪一层」，最终文件夹由归档顶层布局决定。
    # 分卷大包：合并前先用首卷列目录做一次体积检查，超限立刻弹确认，
    # 避免把十几 GB 分卷拼完（耗时很久）才提示超限。
    # 已确认的任务跳过（用户点继续后的重跑），避免重复弹框。
    if not bool(params.get("sizeConfirmed")):
        _job_update(job, stage="正在检查压缩包")
        _premerge_size_check(path, job, password=pwd_arg)
    layout_entries, zpath = _smart_entries(path, params, job)
    layout = _smart_layout(path, params, container, layout_entries, job)
    final_dest = layout["final"]
    if layout.get("note"):
        # 说明先记在任务上：暂存/整文件夹改名只在部分分支发生，
        # 但「另存为 X_1」对用户是结果的一部分，任何分支都要带出去。
        job["_smart_note"] = layout["note"]
    # 真正写入的文件夹若已存在，必须它本身也可写：只校验容器会放过
    # 「容器有权限、目标子文件夹没有单独授权」的解压（文件会绕过网关 ACL
    # 被进程权限写进去）。新建文件夹只需容器可写即可。
    if os.path.isdir(final_dest) and acl_denied(final_dest, uid, "write"):
        raise ValueError("当前用户没有写入目标文件夹的权限：%s" % final_dest)
    if layout["staging"]:
        os.makedirs(container, exist_ok=True)
        dest = tempfile.mkdtemp(prefix=".yuzip-smart-", dir=container)
        layout["staging_dir"] = dest
    else:
        dest = layout["write_dir"]

    codec = params.get("codepage") or ""
    size_confirmed = bool(params.get("sizeConfirmed"))
    overwrite = bool(params.get("overwrite"))
    # 自动重命名 = 整套文件夹换名，由 _smart_layout 决定；解压器不做逐文件改名。
    auto_rename = False
    threads = parse_threads(params.get("threads"))
    members = params.get("members") or None
    if members and not isinstance(members, list):
        raise ValueError("members 必须是数组")
    # 最终结果目录的基线：产出统计与乱码改名都以它为准
    # （单顶层文件夹时可能位于容器之下，不能拿容器当基线）。
    target_before = _snapshot_entries(final_dest)
    # 记录目录原有文件：乱码修复只看新增，产出核对也以此为基线。
    # 单顶层文件夹会直接写入容器（容器可能是很大的共享目录），此时只快照最终
    # 文件夹，别为了解压一个包去遍历整个父目录。
    if os.path.realpath(dest) == os.path.realpath(final_dest):
        before_state = _snapshot_entries(dest)
    else:
        before_state = target_before
    if layout["staging"]:
        # 暂存目录是本任务新建的，失败时整棵删除。
        _job_update(job, _partial_cleanup=(dest, {}, set(), False))
    else:
        _job_update(job, _partial_cleanup=(final_dest, target_before[0], target_before[1],
                                            os.path.isdir(final_dest)))
    existing_before = set(before_state[0]) | before_state[1]
    existing_target = set(target_before[0]) | target_before[1]
    # 记录哪些目标文件已存在，区分跳过与名称对不上。
    already = _already_present(dest, members, codec) if members else 0
    recheck_path(dest)
    os.makedirs(dest, exist_ok=True)

    # 分卷直读：7-Zip 从首卷定位后续卷时直接用首卷解压，Python 侧经 SplitReader
    # 顺序读各卷（zip_open / zip_open_stream），均不拼 GB 级临时包。
    # 仅当首卷直读探测失败（部分 7-Zip 构建无法定位后续卷）才回退合并，这是唯一兜底。
    # 合并临时归档写进 dest 后要补进 before_state 基线：_written_stats /
    # repair_extracted_names / _auto_rename_note 以快照为准，只统计「解压真正新增」
    # 的文件，避免把几 GiB 的临时归档误报成解出的文件或尝试给它改名。
    merged_for_progress = False
    if split_volume_parts(path):
        early_merged = job.get("_smart_merged_path")
        if early_merged:
            # _smart_entries 为判断布局已经提前合并，直接复用，避免二次拷贝。
            zpath = early_merged
            merged_for_progress = True
        elif not _split_direct_ok(path, job, pwd_arg):
            _job_update(job, stage="正在合并分卷")
            merged_for_progress = True
            zpath = materialize_split_archive(path, job, preferred_dir=dest)
        else:
            zpath = path
        if zpath != path:
            try:
                st = os.stat(os.fsencode(zpath))
                before_state[0][os.fsencode(zpath)] = (st.st_size, st.st_mtime_ns)
                existing_before.add(os.fsencode(zpath))
            except OSError:
                pass

    # 非 UTF-8 密码编码的 AES ZIP：自行派生密钥（须在代码页探测前）。
    # 传统 ZipCrypto ZIP 不含 AES 成员，仍走 7z 主路径（-p 已按原始字节传递）。
    if (password and pwd_encoding
            and pwd_encoding.lower() not in ("utf-8", "utf8", "auto")
            and is_zip(zpath) and _zip_has_aes_entries(zpath)):
        count, skipped = extract_zip_aes(
            job, zpath, dest, password, pwd_encoding, members, overwrite, codec,
            auto_rename, size_confirmed)
        _smart_finish(layout, job)
        result = {"dest": final_dest, "files": count, "skipped": skipped,
                  "method": "zipfile-aes", "passwordEncoding": pwd_encoding}
        if codec and codec.lower() not in ("utf-8", "utf8", "auto"):
            result["filenameEncoding"] = codec
        result = _extract_result_notes(result, before=before_state, dest=dest,
                                       auto_rename=auto_rename, skipped=skipped, count=count)
        _record_last_new_files(job, final_dest, before_state)
        return result

    # 旧式代码页修复路径：仅限 ZIP，且无密码（zipfile 无法解密）。
    auto_cp = False
    if not codec and not password and zip_needs_codepage(zpath, password):
        # 未选代码页但输出乱码时猜 GBK，并告知用户。
        codec, auto_cp = "gbk", True
    if codec and is_zip(zpath) and not password and codec.lower() not in ("utf-8", "utf8", "auto"):
        count, skipped = extract_zip_with_codec(job, zpath, dest, codec, members, overwrite,
                                                auto_rename, size_confirmed)
        _smart_finish(layout, job)
        result = {"dest": final_dest, "files": count, "skipped": skipped,
                  "method": "zipfile-codepage",
                  "filenameEncoding": codec}
        result = _extract_result_notes(result, before=before_state, dest=dest,
                                       auto_rename=auto_rename, skipped=skipped,
                                       count=count, auto_cp=auto_cp)
        _record_last_new_files(job, final_dest, before_state)
        return result

    # 分卷合并后须对完整归档判断/解压 tar 流，不能用首卷 .001（只是原始字节分片）。
    wrapper = tar_wrapper(zpath)
    if wrapper:
        # 直读分卷首卷时 zpath 就是 .001，其尾部是分片字节、ISIZE 无意义，
        # 传 split=True 让体积守卫跳过 gzip 尾快速否决，改用管道精确估值。
        tar_result = extract_tar_stream(job, zpath, dest, members, overwrite, threads,
                                        password, codec, existing_before, auto_rename,
                                        size_confirmed,
                                        split=bool(split_volume_parts(zpath)))
        _smart_finish(layout, job)
        tar_result["dest"] = final_dest
        _record_last_new_files(job, final_dest, before_state)
        return tar_result

    # -snl/-snh：链接成员原样记录而非解成真实文件，配合列表扫描拒绝链接。
    # -bsp1：向管道输出百分比进度（7-Zip 默认管道不输出），run7z 字节流解析后写 job["progress"]。
    args = ["x", "-snl", "-snh", "-bsp1", "-mmt=%d" % threads if threads else "-mmt=on", "-o%s" % dest]
    if password:
        args.append("-p%s" % pwd_arg)
    if auto_rename:
        args.append("-aou")  # 同名文件另存成「名字_1」，原文件不动
    elif not overwrite:
        args.append("-aos")  # 跳过磁盘上已存在的文件
    if forced_type:
        args.insert(1, "-t%s" % forced_type)  # 强制指定真实归档类型
    # 只用一个 --：其后第一个文件名是归档本身，成员过滤器跟在后面。
    # 解压前先按 -slt 列表估算总体积并检查成员安全性，同时拿到成员列表以统计冲突。
    _job_update(job, stage="正在检查压缩包")
    _total, entries = _archive_size_guard(zpath, job=job, password=pwd_arg, forced_type=forced_type,
                                          size_confirmed=size_confirmed, members=members)
    _check_free_space(dest, _total, job=job)
    # 归档内文件总数（不含目录），用于精确计算被跳过的同名文件数。
    archive_files = sum(1 for e in entries if not e.get("Folder")) if entries else None
    if members:
        # 按成员解压时只有选中的成员会被写入，总数应以选中数为准。
        archive_files = len(members)
        args.append("-spd")  # 按字面匹配勾选项，避免 ? 和 * 误选其它内层包。
    args += ["--", zpath]
    if members:
        args += member_filters(members, codec)
    # 进入解压阶段：进度改由 7-Zip 的 -bsp1 百分比驱动，阶段文字提示用户。
    # 合并过的分卷把解压映射到 20→100，直接解压（含直读分卷）用 0→100。
    _job_update(job, stage="正在解压", progress=20 if merged_for_progress else 0)
    rc, out = run7z(args, job=job,
                    progress_base=20 if merged_for_progress else 0,
                    progress_span=80 if merged_for_progress else 100)
    err = _inspect_7z_errors(out)
    # 加密文件数据损坏时 7-Zip 会同时打印 "Data Error" 与 "Wrong password?"：
    # 头文件已用密码解开、好文件也已解出，属数据坏。但真密码错（头不加密）也会
    # 打出完全相同的话术，只是**一个文件都解不出**。故用「本次是否写出好文件」
    # 区分：写出>0 = 部分损坏，保留好文件；写出==0 = 仍按密码错弹框。
    # 单顶层目录直接写入容器时，容器里往往有原包和其他文件，不能算作本次产出。
    written_now = 0
    if rc and err["data_error"]:
        written_now = (_count_new_files(dest, ({}, set())) if layout["staging"]
                       else _count_new_files(final_dest, target_before))
    # 必须同时满足「7-Zip 明确点名了损坏成员」+「本次确实写出了好文件」才算部分损坏。
    # 只有 "CRC Failed"（如 AES HMAC 失败）没有 "Data Error : 成员" 命名行时不算，
    # 避免单文件损坏包把 7-Zip 仍创建的空/坏文件误当「好文件」而静默放过。
    partial_corrupt = bool(rc and err["data_error"] and err["failed"]
                           and written_now > 0 and not err["no_space"])
    # 部分损坏已解出好文件：跳过整个报错分支，按「部分成功」正常收尾，
    # 绝不能落到下面的兜底 raise（否则清理逻辑会删掉已解出的好文件）。
    if rc != 0 and not partial_corrupt:
        if from_suffix and err["not_archive"] and not err["has_pw_hint"]:
            raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
        # 真密码错：含密码提示且没有好文件解出（头加密在打开阶段就失败、无写盘；
        # 头不加密则数据错误但 0 写出）——都要弹密码框，不要误报成数据损坏。
        elif err["has_pw_hint"]:
            raise PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
        # 纯数据损坏（无密码提示）且没解出东西。
        elif err["data_error"]:
            raise RuntimeError("解压失败：数据校验未通过，压缩包可能已损坏或被截断（%s）"
                               % os.path.basename(path))
        # 7-Zip 写盘失败：目标盘/临时盘写满时给出明确的空间提示，而不是笼统的退出码错误。
        if err["no_space"]:
            raise ExtractLimitExceeded(
                "解压失败：目标磁盘剩余空间不足（7-Zip 报告磁盘已满）。已中止，"
                "请先清理磁盘或更换输出目录后重试。")
        raise RuntimeError("解压失败（退出码 %d）。若因文件名乱码，请在列表中切换编码后重试；若因加密请填写密码。" % rc)
    # 带前缀的伪装 ZIP（如 .mp4 实为 ZIP）在 -aos（跳过同名）下，7-Zip 可能把全部成员
    # 误判为已存在而一个都不解出（Files: 0），改勾「自动重命名」(-aou) 则正常。
    # 归档列表确认有文件、磁盘却没解出时自动用 -aou 重试一次，免去用户手动勾选。
    out, auto_rename = _retry_aou_if_skipped(
        args, job, zpath, before_state, dest if layout["staging"] else final_dest,
        archive_files, overwrite, auto_rename, members, out)
    # 单顶层文件夹需要整套换名时，把暂存目录里的文件夹搬到最终名字。
    _smart_finish(layout, job)
    # 没写出文件时也返回 0，须按最终结果目录的实际变化核对，
    # 否则会把没解出任何东西的任务报成成功。
    # 部分损坏时坏文件没解出，不能让 _written_stats 把它们误报成「同名跳过」。
    # 传 archive_files=None 只统计实际写出数、不出跳过提示，损坏说明由下面给出。
    files_written, note = _written_stats(out, final_dest, target_before, overwrite, members,
                                         already, None if partial_corrupt else archive_files)
    renamed, used = repair_extracted_names(final_dest, codec, existing_target)
    result = {"dest": final_dest, "files": files_written, "method": "7zzs", "output": out[-4000:]}
    if not partial_corrupt and archive_files and files_written is not None and not members and not overwrite:
        result["skipped"] = max(0, archive_files - files_written)
    if partial_corrupt:
        failed_names = err["failed"]
        result["partial"] = True
        result["corrupted"] = failed_names
        count_text = ("%d 个文件" % err["count"]) if err["count"] else "部分文件"
        warn = "压缩包有 %s 数据损坏，已解压其余正常文件" % count_text
        if failed_names:
            warn += "；损坏文件：%s" % "、".join(failed_names[:20])
        # 走 note 参数汇入 _extract_result_notes，避免被它后面的统一装配覆盖。
        note = warn if not note else warn + "；" + note
    result = _extract_result_notes(result, note=note, before=before_state, dest=dest,
                                   auto_rename=auto_rename, renamed=renamed, used=used)
    _record_last_new_files(job, final_dest, before_state)
    return result

def _drop_partial(out, created=None):
    """删掉本任务写了一半的归档与分卷；created 中的用户既有文件绝不删除。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    created = created or set()
    targets = [base]
    try:
        for name in os.listdir(directory):
            if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
                targets.append(name)
    except OSError:
        pass
    for name in targets:
        if name in created:
            continue
        _unlink_quiet(os.path.join(directory, name))
