# —— 职责：压缩：输出名分配、格式能力、do_archive ——


_libzstd = None           # 已加载的 libzstd 函数集（仅 zstd 格式首次使用时初始化）
_LIBZSTD_FAILED = False   # 加载失败后不再重试，避免每次压缩都去 dlopen
_ZSTD_LIB_NAMES = (
    None,                                  # 当前进程（可能已静态链接 libzstd）
    "libzstd.so.1", "libzstd.so", "libzstd.dylib",
)

def _load_libzstd():
    """尝试加载 libzstd 并绑定所需符号；失败时返回 None 并记住失败。"""
    global _libzstd, _LIBZSTD_FAILED
    if _libzstd is not None or _LIBZSTD_FAILED:
        return _libzstd
    candidates = list(_ZSTD_LIB_NAMES)
    found = ctypes.util.find_library("zstd")
    if found and found not in candidates:
        candidates.append(found)
    for name in candidates:
        try:
            lib = ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL) if name else ctypes.CDLL(None)
            lib.ZSTD_createCCtx.restype = ctypes.c_void_p
            lib.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
            lib.ZSTD_CCtx_setParameter.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
            lib.ZSTD_CCtx_setParameter.restype = ctypes.c_size_t
            lib.ZSTD_CStreamInSize.restype = ctypes.c_size_t
            lib.ZSTD_CStreamOutSize.restype = ctypes.c_size_t
            lib.ZSTD_compressStream2.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                                ctypes.c_void_p, ctypes.c_int]
            lib.ZSTD_compressStream2.restype = ctypes.c_size_t
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
            lib.ZSTD_getErrorName.restype = ctypes.c_char_p
            _libzstd = lib
            return lib
        except Exception:
            continue
    _LIBZSTD_FAILED = True
    return None
def count_volumes(out):
    """为 `out` 生成的分卷数量（未分卷时为 0）。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    count = 0
    try:
        for name in os.listdir(directory):
            if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
                count += 1
    except OSError:
        return 0
    return count

def _first_volume(out):
    """分卷压缩时 7-Zip 实际写的是 out.001；返回真正会先被创建的那个路径。"""
    first = out + ".001"
    return first if os.path.exists(first) else out

# 进程内已占用的输出名（绝对路径）。所有任务都在本进程执行，内存集合足够。
_CLAIMED_OUTPUTS = set()

def _claim_output(out):
    """占用输出名，成功返回规范路径；已被占用返回 None。"""
    key = os.path.realpath(out)
    with OUTPUT_NAME_LOCK:
        if key in _CLAIMED_OUTPUTS:
            return None
        _CLAIMED_OUTPUTS.add(key)
        return key

def _release_claim(key):
    if key:
        with OUTPUT_NAME_LOCK:
            _CLAIMED_OUTPUTS.discard(key)

def _resolve_out_conflict(out, overwrite, auto_rename, job=None):
    """处理输出文件（含旧分卷）已存在的情况。

    未勾覆盖直接拒绝，绝不悄悄替换用户文件；勾了自动重命名则换名并返回说明。
    同时原子占用输出名，防止并发任务互覆盖。
    """
    if auto_rename:
        # 改名只针对主文件名，分卷后缀由 7-Zip 拼接。
        # 磁盘上已有同名（含分卷）或被并发任务占用都要顺延。
        candidate = out
        number = 0
        while True:
            marker = None
            if not os.path.exists(_first_volume(candidate)):
                marker = _claim_output(candidate)
            if marker is not None:
                if job is not None:
                    _job_update(job, _claim=marker)
                if candidate != out:
                    return candidate, "输出文件已存在，本次另存为 %s" % os.path.basename(candidate)
                return candidate, ""
            folder, name = os.path.split(out)
            stem, ext = os.path.splitext(name)
            number += 1
            candidate = os.path.join(folder, "%s_%d%s" % (stem, number, ext))
    if not os.path.exists(_first_volume(out)):
        marker = _claim_output(out)
        if marker is not None and job is not None:
            _job_update(job, _claim=marker)
            return out, ""
        # 名字被并发任务占用：当作已存在处理。
        if not overwrite:
            raise ValueError("输出文件正在被另一个任务写入: %s；请稍后重试" % os.path.basename(out))
    if overwrite:
        marker = _claim_output(out)
        # 名字被并发任务占用时 _claim_output 返回 None，不能再静默覆盖写入。
        if marker is None:
            raise ValueError("输出文件正在被另一个任务写入: %s；请稍后重试或开启自动重命名" %
                             os.path.basename(out))
        if job is not None:
            _job_update(job, _claim=marker)
        return out, ""
    raise ValueError("输出文件已存在: %s；如需替换请勾选「覆盖已有文件」，"
                     "或勾选「自动重命名」另存一份" % os.path.basename(out))

def archive_format_capabilities(fmt):
    """给前端置灰用的格式能力，与 do_archive 的实际分支保持一致。"""
    base = (fmt or '').strip().lower()
    zip_like = ('zip', 'jar', 'whl', 'apk', 'epub', 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp')
    volume_formats = ('7z', 'tar.gz', 'tgz', 'tar.bz2', 'tbz2', 'tar.xz', 'txz') + zip_like
    # 7-Zip 对 tar/gzip/bzip2/xz 的 -p 静默忽略（压出来仍是明文），
    # 仅 7z（-mhe=on 连名加密）与 ZIP（自研 AES）真加密。
    return {'volume': base in volume_formats,
            'archiveCodepage': base in zip_like,
            'password': base in ('7z', 'zip'),
            'passwordEncoding': base == 'zip'}

def _output_names(out):
    """输出归档本体与它当前的所有分卷名（同一目录下）。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    names = [base]
    try:
        for name in os.listdir(directory):
            if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
                names.append(name)
    except OSError:
        pass
    return directory, names

def _promote_output(temp, final):
    """把临时名归档及分卷换成正式名。

    a 命令只往已有归档追加、旧内容会残留，故先写临时名再整体替换，中途失败旧包完好；
    新包分卷更少时清掉多出的旧分卷。
    """
    directory = os.path.dirname(final) or "."
    tbase = os.path.basename(temp)
    fbase = os.path.basename(final)
    _, tnames = _output_names(temp)
    # 替换前先备份所有旧分卷；任一分卷替换失败就整体回滚，
    # 避免留下半新半旧的包（核对数据一致性比省几次 rename 更重要）。
    _, old_names = _output_names(final)
    backups = {}
    for name in old_names:
        src = os.path.join(directory, name)
        if not os.path.exists(src):
            continue
        fd, bak = tempfile.mkstemp(prefix=".YuZip-bak-", dir=directory)
        os.close(fd)
        os.replace(src, bak)
        backups[name] = bak
    kept = set()
    failed = []
    try:
        for name in tnames:
            rest = name[len(tbase):]
            src = os.path.join(directory, name)
            if not os.path.exists(src):
                continue
            try:
                os.replace(src, os.path.join(directory, fbase + rest))
                kept.add(fbase + rest)
            except OSError as e:
                failed.append("%s: %s" % (name, e))
        if failed:
            raise RuntimeError("归档已生成，但替换正式文件名失败（%s）；旧文件已保留，请检查目录权限后重试" %
                               "；".join(failed[:5]))
    except Exception:
        # 回滚：新文件删掉，旧文件从备份还原；任何失败都必须报错并保留 bak。
        rollback_errors = []
        for name in kept:
            try:
                os.unlink(os.path.join(directory, name))
            except OSError as e:
                rollback_errors.append("清理 %s 失败: %s" % (name, e))
        for name, bak in backups.items():
            try:
                os.replace(bak, os.path.join(directory, name))
            except OSError as e:
                rollback_errors.append("还原 %s 失败（备份仍在 %s）: %s" % (name, bak, e))
        if rollback_errors:
            raise RuntimeError("替换失败且回滚不完整（%s）；备份文件仍在，请人工检查" %
                               "；".join(rollback_errors[:5])) from None
        raise
    else:
        for bak in backups.values():
            _unlink_quiet(bak)
    return final

def archive_default_name(sources, fmt):
    """输出为目录时按首个源名生成的归档名，规则与前端默认名一致。"""
    first = sources[0] if sources else ""
    if first.endswith("/") or first.endswith(os.sep):
        stem = "archive"
    else:
        stem = re.sub(r"\.[^.]+$", "", os.path.basename(first)) or "archive"
    return "%s.%s" % (stem, fmt)

def do_archive(job, params):
    """任务入口：无论成功、失败还是取消，都释放输出名占用。"""
    try:
        return _do_archive_impl(job, params)
    finally:
        _release_claim(job.pop("_claim", None))

def _do_archive_impl(job, params):
    sources = params.get("sources") or []
    if not isinstance(sources, list) or not sources:
        raise ValueError("请至少选择一个文件或目录")
    sources = [safe_path(p, must_exist=True) for p in sources]
    uid = params.get("uid")
    for p in sources:
        if acl_denied(p, uid, "read"):
            raise ValueError("当前用户没有读取源文件的权限: %s" % p)
    fmt = params.get("fmt") or "7z"
    # fmt 会拼进输出文件名，只接受标识符式格式名，拦住路径跳转。
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$", fmt) or ".." in fmt:
        raise ValueError("无效的压缩格式: %s" % fmt)
    raw_out = params.get("output") or ""
    out = safe_path(raw_out)
    # 输出给的是目录时按源名自动补归档名，兼容以 / 结尾的输入。
    if raw_out.rstrip().endswith(("/", os.sep)) or os.path.isdir(out):
        out = safe_path(os.path.join(out, archive_default_name(sources, fmt)))
    if acl_denied(os.path.dirname(out) or out, uid, "write"):
        raise ValueError("当前用户没有写入输出目录的权限")
    # 输出冲突先改名再决定覆盖；须早于 _preexisting 记录，
    # 否则新名字会被当旧文件保护起来。
    auto_rename = bool(params.get("autoRename"))
    overwrite = bool(params.get("overwrite"))
    out, note = _resolve_out_conflict(out, overwrite, auto_rename, job)
    # 覆盖时先写临时名再整体替换，中途失败旧包完好。
    final_out = out
    if overwrite and not auto_rename:
        out = os.path.join(os.path.dirname(out) or ".",
                           ".YuZip-over-%s-%s" % (job["id"], os.path.basename(out)))
        # 记入 tempfiles：失败/取消时 worker 兜底删除；成功路径已被改名替换，清理是空操作。
        job.setdefault("tempfiles", []).append(out)
        _temp_journal_add(out)

    def _finish(result):
        """收尾：覆盖模式把临时归档换成正式名字，并把说明挂上。"""
        if out != final_out:
            _promote_output(out, final_out)
            _temp_journal_remove(out)
            result["output"] = final_out
        if note:
            result["note"] = note
        return result

    # 记录运行前已存在的输出/分卷，失败时不误删旧文件。
    job["_preexisting"] = set()
    try:
        base0 = os.path.basename(out)
        dir0 = os.path.dirname(out) or "."
        for name in os.listdir(dir0):
            if name == base0 or (name.startswith(base0 + ".") and name[len(base0) + 1:].isdigit()):
                job["_preexisting"].add(name)
    except OSError:
        pass
    out_dir = os.path.dirname(final_out)
    for p in sources:
        if p == final_out:
            raise ValueError("输出文件不能与源文件相同: %s" % p)
        if os.path.isdir(p) and (final_out == p or final_out.startswith(p + os.sep)):
            raise ValueError("输出文件不能放在待压缩目录内部，否则归档会包含自身")
    fmt = params.get("fmt") or "7z"
    # 非 zip 的自定义密码编码未实现，提前拦住说明原因。
    pwd_encoding_input = (params.get("passwordEncoding") or "").strip()
    if (pwd_encoding_input and pwd_encoding_input.lower() not in ("utf-8", "utf8", "auto")
            and fmt.strip().lower() != "zip"):
        raise ValueError("密码编码目前仅支持 ZIP 格式，请改用 ZIP 或将密码编码保持为 UTF-8")
    level = params.get("level")
    try:
        level = int(level) if level not in (None, "") else 6
    except (TypeError, ValueError):
        level = 6
    level = max(1, min(9, level))
    threads = parse_threads(params.get("threads"))
    volume = (params.get("volume") or "").strip()
    password = params.get("password") or ""
    # 密码编码仅自研 AES ZIP 写入器支持，-p 固定按 UTF-8。
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    if pwd_encoding.lower() in ("utf-8", "utf8", "auto"):
        pwd_encoding = ""
    parent = os.path.dirname(out)
    if parent:
        recheck_path(parent)
        os.makedirs(parent, exist_ok=True)

    common = ["-mx=%d" % level, "-mmt=%d" % threads if threads else "-mmt=on"]
    if password:
        common.append("-p%s" % password)
        if fmt == "7z":
            common.append("-mhe=on")
            # Linux CLI 总以 UTF-8 存归档名且无 -mcu 开关；界面用 0 表示不分卷。
    vol_args = ["-v%s" % volume] if volume and volume not in ("0", "0b", "0k", "0m", "0g") else []

    # 旧式代码页文件名：CLI 无可靠开关，ZIP 改用 zipfile 写原始字节。
    wanted_cp = (params.get("archiveCodepage") or params.get("codepage") or "").strip().lower()
    if wanted_cp in ("utf-8", "utf8", "auto"):
        wanted_cp = ""
    tar_map = {
        "tar.gz": "gzip", "tgz": "gzip", "tar.bz2": "bzip2", "tbz2": "bzip2",
        "tar.xz": "xz", "txz": "xz",
    }
    # 7-Zip 能解压但无法创建（没有可用的自由编码器）的格式。
    create_only = {
        "rar", "rar5", "lzh", "lha", "arj",
    }
    base_fmt = fmt.lower()
    # 7-Zip 对 tar/tar.gz/xz/zstd 等的 -p 静默忽略，压出来仍是明文；
    # 指定了密码就明确报错，别让用户误以为已加密。
    if password and base_fmt not in ("7z", "zip"):
        raise ValueError("当前格式（%s）不支持加密：7-Zip 会忽略密码并生成明文归档；"
                         "请改用 7z（连同文件名一起加密）或 zip" % base_fmt)
    if wanted_cp and wanted_cp not in ("auto", "gbk", "gb18030", "big5", "cp936", "cp950", "cp932", "cp949", "cp437", "cp850", "shift-jis", "shift_jis", "euc-kr"):
        raise ValueError("不支持的文件名编码: %s" % wanted_cp)
    zip_like = ("zip", "jar", "whl", "apk", "epub", "docx", "xlsx", "pptx", "odt", "ods", "odp")
    if wanted_cp and base_fmt in zip_like:
        if password:
            raise ValueError("传统编码 ZIP 由内置写入器生成，不支持加密；请改用 UTF-8 编码并设置密码")
        codec = {"cp936": "gbk", "cp950": "big5", "shift-jis": "cp932", "shift_jis": "cp932", "euc-kr": "cp949"}.get(wanted_cp, wanted_cp)
        return _finish(zip_archive_with_codec(job, sources, out, codec, level, volume))
    if wanted_cp and base_fmt != "zip":
        raise ValueError("非 UTF-8 文件名编码目前仅支持 ZIP 格式，请选择 ZIP 或改用 UTF-8")
    # -p 固定按 UTF-8 派生，GBK 密码只能走自研写入器（仅 ZIP）。
    if password and pwd_encoding and base_fmt != "zip":
        raise ValueError("密码编码目前仅支持 ZIP 格式（7-Zip 的密码固定按 UTF-8 处理）；"
                         "请改用 ZIP，或将「密码编码」保持为 UTF-8")
    if password and base_fmt == "zip":
        # ZIP 加密一律走自研 AES 写入器（7-Zip 的 zip+-p 报 E_INVALIDARG），
        # 自研写入器顺带解决密码编码问题。
        if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
            raise ValueError("加密 ZIP 暂不支持分卷；如需分卷请使用 7z 格式")
        return _finish(zip_archive_aes(job, sources, out, password, pwd_encoding or "utf-8", level))
    if base_fmt in create_only:
        raise ValueError("7-Zip 可解压 %s，但没有开源压缩器可创建该格式；请用 7z/zip/tar.* 代替。" % fmt)
    # xz/bz2/gz 是单流单文件格式，7-Zip 对目录或多个源会直接报退出码 2，
    # 界面上的报错读不出原因，这里提前给出可操作的提示。
    if base_fmt in ("xz", "bz2", "gz") and (len(sources) > 1 or os.path.isdir(sources[0])):
        raise ValueError("%s 只能压缩单个文件；目录或多个文件请改用 tar.%s" % (fmt, base_fmt))

    def _tar_stream_pipeline(srcs, p2cmd, out_path, fmt_name, method, label):
        """把 7-Zip 的 tar 流（-so）经管道送进压缩器写出 out_path。

        两段进程都登记在 job["procs"] 上，取消/超时会一起停掉；
        占位符在 finally 里清理，/dev/null 是设备节点、绝不能删。
        """
        stream_dir = tempfile.gettempdir()
        # -so 下首个非开关参数只是「归档名」，内容全部走 stdout，不会落盘；
        # 用 /dev/null 当占位，连一个空文件都不在临时目录里出现。
        dummy = stream_dummy()
        try:
            p1 = subprocess.Popen([SEVENZ, "a", "-ttar", "-so", "-y", "-bb0", dummy] + srcs,
                                  cwd=stream_dir, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            p2 = subprocess.Popen(p2cmd, stdin=p1.stdout, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True,
                                  errors="surrogateescape", bufsize=1)
            p1.stdout.close()
            _job_update(job, proc=p2)
            # 保留两端，这样取消操作也会停止 tar 生产者。
            _job_update(job, procs=[p1, p2])
            try:
                # parse_percent：压缩阶段也把 -bsp1 百分比写进 job["progress"]，
                # 同时让停滞超时随输出持续续期。
                all_log = _pump_pipeline(job, [p1, p2], stream=p2.stdout,
                                         log=job["log"], collect=True, parse_percent=True)
            except RuntimeError:
                _drop_partial(out_path, job.get("_preexisting"))
                raise
            if job.get("cancelled"):
                _drop_partial(out_path, job.get("_preexisting"))
                raise RuntimeError("任务已取消")
            if p2.returncode != 0 or p1.returncode != 0:
                _drop_partial(out_path, job.get("_preexisting"))
                raise RuntimeError("压缩失败（%s 管道退出码 %d/%d）"
                                   % (label, p1.returncode, p2.returncode))
            return _finish({"output": out_path, "format": fmt_name, "method": method,
                            "volumes": count_volumes(out_path),
                            "outputLog": "\n".join([l for l in all_log.split("\n")
                                                    if l.strip()][-100:])})
        finally:
            discard_stream_dummy(dummy)



    def _zstd_compress_stream(infile, outfile, level, threads, progress_cb=None):
        """用 libzstd 把 infile 流式压缩为 zstd 帧写入 outfile（不依赖外部 zstd 命令）。

        返回 (消费字节数, 输出字节数)。进度回调由调用方按字节数映射百分比；
        多线程由 libzstd 的 ZSTD_c_nbWorkers 完成，单线程库会忽略该参数。
        """
        lib = _load_libzstd()
        if lib is None:
            raise RuntimeError("系统既没有 libzstd 动态库也没有 zstd 命令，无法创建 zstd 归档")
        ctx = lib.ZSTD_createCCtx()
        if not ctx:
            raise RuntimeError("libzstd 无法创建压缩上下文")
        try:
            # ZSTD_CCtx_setParameter 返回的是错误码，0 表示成功。
            if lib.ZSTD_isError(lib.ZSTD_CCtx_setParameter(ctx, 100, level)):  # ZSTD_c_compressionLevel
                raise RuntimeError("libzstd 不接受压缩级别 %d" % level)
            if threads and lib.ZSTD_isError(lib.ZSTD_CCtx_setParameter(ctx, 400, threads)):  # ZSTD_c_nbWorkers
                log("libzstd 不支持多线程，回退单线程压缩")
            in_cap = lib.ZSTD_CStreamInSize()
            out_cap = lib.ZSTD_CStreamOutSize()
            inbuf = ctypes.create_string_buffer(in_cap)
            outbuf = ctypes.create_string_buffer(out_cap)

            class _InBuf(ctypes.Structure):
                _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

            class _OutBuf(ctypes.Structure):
                _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

            total_in = 0
            total_out = 0
            last_report = 0
            while True:
                chunk = infile.read(in_cap)
                eof = not chunk
                if eof:
                    inp = _InBuf(0, 0, 0)
                else:
                    ctypes.memmove(inbuf, chunk, len(chunk))
                    inp = _InBuf(ctypes.cast(inbuf, ctypes.c_void_p), len(chunk), 0)
                while True:
                    outp = _OutBuf(ctypes.cast(outbuf, ctypes.c_void_p), out_cap, 0)
                    directive = 2 if eof else 0  # ZSTD_e_end / ZSTD_e_continue
                    ret = lib.ZSTD_compressStream2(ctx, ctypes.byref(outp), ctypes.byref(inp), directive)
                    if lib.ZSTD_isError(ret):
                        raise RuntimeError("libzstd 压缩失败：%s" % lib.ZSTD_getErrorName(ret).decode("utf-8", "replace"))
                    if outp.pos:
                        outfile.write(outbuf.raw[:outp.pos])
                        total_out += outp.pos
                    if eof and ret == 0:
                        break
                    if not eof and inp.pos == inp.size:
                        break
                total_in += len(chunk)
                if progress_cb and total_in - last_report >= in_cap:
                    progress_cb(total_in)
                    last_report = total_in
                if eof:
                    break
            if progress_cb:
                progress_cb(total_in)
            return total_in, total_out
        finally:
            lib.ZSTD_freeCCtx(ctx)

    # 7-Zip CLI 无法创建 .zst（E_NOTIMPL）：优先用进程内 libzstd 流式压缩，
    # 彻底去掉对外部 zstd 二进制的硬依赖；仅在系统完全没有 libzstd 时退回 zstd 命令。
    if base_fmt in ("zst", "zstd", "tar.zst", "tzst"):
        level_z = max(1, min(19, level))
        multi = len(sources) > 1 or os.path.isdir(sources[0])
        if _load_libzstd() is not None and not volume:
            # tar.zst / tzst：先把多个源经 7zz 打成 tar 流（-so），再喂给 libzstd；
            # zst / zstd：只接受单文件，直接流式压缩该文件。
            stream_dir = tempfile.gettempdir()
            dummy = stream_dummy()
            try:
                if multi:
                    p1 = subprocess.Popen([SEVENZ, "a", "-ttar", "-so", "-y", "-bb0", dummy] + sources,
                                          cwd=stream_dir, stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    src_stream = p1.stdout
                else:
                    p1 = None
                    src_stream = open(sources[0], "rb")
                _job_update(job, procs=[p for p in (p1,) if p is not None])
                try:
                    with open(out, "wb") as dst:
                        total = os.path.getsize(sources[0]) if not multi else 0

                        def _progress(n):
                            # 进程内压缩是 Python 循环，无法靠子进程输出续期停滞超时；
                            # 在每个数据块上主动轮询取消，点停止能立刻中断。
                            if job.get("cancelled"):
                                raise RuntimeError("任务已取消")
                            if total:
                                _job_bump_progress(job, min(99, int(n / total * 99)))

                        _zstd_compress_stream(src_stream, dst, level_z, threads, _progress)
                    if p1 is not None:
                        p1.stdout.close()
                        rc = p1.wait(timeout=RUN7Z_TIMEOUT)
                        if job.get("cancelled"):
                            raise RuntimeError("任务已取消")
                        if rc != 0:
                            raise RuntimeError("tar 流生成失败（退出码 %d）" % rc)
                except (RuntimeError, subprocess.TimeoutExpired):
                    _drop_partial(out, job.get("_preexisting"))
                    raise
                finally:
                    _job_update(job, proc=None, procs=[])
                    if p1 is None:
                        src_stream.close()
            finally:
                discard_stream_dummy(dummy)
            return _finish({"output": out, "format": fmt, "method": "libzstd",
                            "volumes": 0, "outputLog": ""})
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise ValueError("系统既没有 libzstd 动态库也没有 zstd 命令，无法创建 %s；请改用 7z/zip/tar.gz" % fmt)
        zlevel = "-%d" % level_z
        zthreads = "-T%d" % threads if threads else "-T0"
        return _tar_stream_pipeline(
            sources, [zstd_bin, "-q", "-f", zlevel, zthreads, "-o", out],
            out, fmt, "tar-zstd-pipe", "tar.zst")
    if base_fmt in tar_map:
        # -mx 属压缩器阶段，放错位置会被静默忽略。
        # -bsp1：-si 流式压缩默认无进度，长任务静默会被停滞超时误杀。
        cmd2 = ([SEVENZ, "a", "-t%s" % tar_map[base_fmt], "-si", "-y", "-bsp1",
                 "-mx=%d" % level] + (["-mmt=%d" % threads] if threads else ["-mmt=on"])
                + vol_args + ["--", out])
        return _tar_stream_pipeline(sources, cmd2, out, fmt, "7zzs-tar-pipe", "tar")

    type_map = {"gz": "gzip", "bz2": "bzip2", "xz": "xz", "7z": "7z", "zip": "zip", "tar": "tar"}
    ztype = type_map.get(base_fmt, base_fmt)
    # -bsp1：非终端 stdout 下 7-Zip 默认不输出进度，长任务会长时间静默而被
    # 停滞超时误判；强制走 stdout 后 run7z 能持续续期并显示进度。
    args = ["a", "-t%s" % ztype, "-bsp1"] + common + vol_args + ["--", out] + sources
    try:
        rc, out_log = run7z(args, job=job)
    except Exception:
        _drop_partial(out, job.get("_preexisting"))
        raise
    if rc != 0:
        _drop_partial(out, job.get("_preexisting"))
        raise RuntimeError("压缩失败（退出码 %d）: %s" % (rc, out_log[-800:]))
    return _finish({"output": out, "format": fmt, "method": "7zzs",
                    "volumes": count_volumes(out), "outputLog": out_log[-4000:]})

# HTTP 处理器
