# —— 职责：压缩：输出名分配、格式能力、do_archive ——

import ctypes.util
import os
import re
import shutil
import subprocess
import tempfile
import time

from . import config as _yz_config


_libzstd = None
_LIBZSTD_FAILED = False   # 加载失败后冷却期内不重试，避免每次压缩都去 dlopen
_LIBZSTD_FAILED_AT = 0.0
_LIBZSTD_RETRY_SECONDS = 60.0
_ZSTD_LIB_NAMES = (
    None,                                  # 当前进程（可能已静态链接 libzstd）
    "libzstd.so.1", "libzstd.so", "libzstd.dylib",
)

def _load_libzstd():
    """尝试加载 libzstd 并绑定所需符号；失败进入冷却期，到期后重探。"""
    global _libzstd, _LIBZSTD_FAILED, _LIBZSTD_FAILED_AT
    if _libzstd is not None:
        return _libzstd
    if _LIBZSTD_FAILED and time.monotonic() - _LIBZSTD_FAILED_AT < _LIBZSTD_RETRY_SECONDS:
        return None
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
    _LIBZSTD_FAILED_AT = time.monotonic()
    return None
def _source_total_bytes(paths):
    """估算源文件总字节数（目录递归累加），用于流式压缩的进度百分比。"""
    total = 0
    for path in paths:
        try:
            if os.path.isdir(path):
                for root, _dirs, files in os.walk(path):
                    for name in files:
                        try:
                            total += os.path.getsize(os.path.join(root, name))
                        except OSError:
                            pass
            else:
                total += os.path.getsize(path)
        except OSError:
            pass
    return total


def _first_volume(out):
    """分卷压缩时 7-Zip 实际写 out.001；返回真正先创建的路径。"""
    first = out + ".001"
    return first if os.path.exists(first) else out

# 进程内已占用的输出名（绝对路径）；所有任务都在本进程执行，内存集合足够。
_CLAIMED_OUTPUTS = set()

def _claim_output(out):
    """占用输出名，成功返回规范路径；已被占用返回 None。"""
    key = os.path.realpath(out)
    with _yz_core.OUTPUT_NAME_LOCK:
        if key in _CLAIMED_OUTPUTS:
            return None
        _CLAIMED_OUTPUTS.add(key)
        return key

def _release_claim(key):
    if key:
        with _yz_core.OUTPUT_NAME_LOCK:
            _CLAIMED_OUTPUTS.discard(key)

def _resolve_out_conflict(out, overwrite, auto_rename, job=None):
    """输出（含旧分卷）已存在：未勾覆盖则拒绝；勾自动重命名则顺延并原子占用输出名。"""
    if auto_rename:
        # 改名只针对主文件名（分卷后缀由 7-Zip 拼接）；磁盘已有同名（含分卷）或被并发占用都要顺延。
        candidate = out
        number = 0
        while True:
            marker = None
            if not os.path.exists(_first_volume(candidate)):
                marker = _claim_output(candidate)
            if marker is not None:
                if job is not None:
                    _yz_core._job_update(job, _claim=marker)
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
            _yz_core._job_update(job, _claim=marker)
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
            _yz_core._job_update(job, _claim=marker)
        return out, ""
    raise ValueError("输出文件已存在: %s；如需替换请勾选「覆盖已有文件」，"
                     "或勾选「自动重命名」另存一份" % os.path.basename(out))

def archive_format_capabilities(fmt):
    """给前端置灰用的格式能力，与 do_archive 的实际分支保持一致。"""
    base = (fmt or '').strip().lower()
    volume_formats = ('7z', 'tar.gz', 'tgz', 'tar.bz2', 'tbz2', 'tar.xz', 'txz') + _yz_config.ZIP_LIKE_FORMATS
    # 7-Zip 对 tar/gz/xz 的 -p 无效；仅 7z 与 ZIP 真加密。
    return {'volume': base in volume_formats,
            'archiveCodepage': base in _yz_config.ZIP_LIKE_FORMATS,
            'password': base in ('7z', 'zip'),
            'passwordEncoding': base == 'zip'}

def _names_for_base(directory, base, entries=None):
    """在目录条目中挑出 `base` 本体及其分卷名；entries 可由调用方复用同一次 listdir。"""
    if entries is None:
        try:
            entries = os.listdir(directory)
        except OSError:
            entries = ()
    return [base] + [name for name in entries
                     if name.startswith(base + ".") and name[len(base) + 1:].isdigit()]


def _output_names(out):
    """输出归档本体与它当前的所有分卷名（同一目录下）。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    return directory, _names_for_base(directory, base)

def count_volumes(out):
    """为 `out` 生成的分卷数量（未分卷时为 0）。"""
    return max(0, len(_output_names(out)[1]) - 1)

def _promote_output(temp, final):
    """把临时名归档及分卷换成正式名；中途失败旧包完好，新包分卷更少时清掉多余旧分卷。"""
    directory = os.path.dirname(final) or "."
    tbase = os.path.basename(temp)
    fbase = os.path.basename(final)
    # 替换与回滚都在同一目录：只列一次目录，同时取临时名与正式名各自的卷表。
    try:
        entries = os.listdir(directory)
    except OSError:
        entries = ()
    tnames = _names_for_base(directory, tbase, entries)
    # 替换前先备份所有旧分卷，任一分卷失败即整体回滚：宁可多几次 rename，也不留下半新半旧的包。
    old_names = _names_for_base(directory, fbase, entries)
    backups = {}
    kept = set()
    failed = []
    try:
        for name in old_names:
            src = os.path.join(directory, name)
            if not os.path.exists(src):
                continue
            fd, bak = tempfile.mkstemp(prefix=".YuZip-bak-", dir=directory)
            os.close(fd)
            try:
                os.replace(src, bak)
            except Exception:
                _yz_vault._unlink_quiet(bak)
                raise
            backups[name] = bak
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
            _yz_vault._unlink_quiet(bak)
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
    _yz_core._job_update(job, stage="正在压缩", progress=0)
    try:
        return _do_archive_impl(job, params)
    finally:
        _yz_acl._release_space(job)
        _release_claim(job.pop("_claim", None))

def _do_archive_impl(job, params):
    sources = params.get("sources") or []
    if not isinstance(sources, list) or not sources:
        raise ValueError("请至少选择一个文件或目录")
    sources = [_yz_pathutil.safe_path(p, must_exist=True) for p in sources]
    uid = params.get("uid")
    with _yz_acl.fresh_scope():
        for p in sources:
            if _yz_acl.acl_denied(p, uid, "read"):
                raise ValueError("当前用户没有读取源文件的权限: %s" % p)
        fmt = params.get("fmt") or "7z"
        # fmt 会拼进输出文件名，只接受标识符式格式名，拦住路径跳转。
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$", fmt) or ".." in fmt:
            raise ValueError("无效的压缩格式: %s" % fmt)
        raw_out = params.get("output") or ""
        out = _yz_pathutil.safe_path(raw_out)
        # 输出给的是目录时按源名自动补归档名，兼容以 / 结尾的输入。
        if raw_out.rstrip().endswith(("/", os.sep)) or os.path.isdir(out):
            out = _yz_pathutil.safe_path(os.path.join(out, archive_default_name(sources, fmt)))
        if _yz_acl.acl_denied(os.path.dirname(out) or out, uid, "write"):
            raise ValueError("当前用户没有写入输出目录的权限")
    # 冲突改名须早于 _preexisting 记录，避免新名被当旧文件。
    auto_rename = bool(params.get("autoRename"))
    overwrite = bool(params.get("overwrite"))
    out, note = _resolve_out_conflict(out, overwrite, auto_rename, job)
    # 覆盖时先写临时名再整体替换，中途失败旧包完好。
    final_out = out
    if overwrite and not auto_rename:
        out = os.path.join(os.path.dirname(out) or ".",
                           ".YuZip-over-%s-%s" % (job["id"], os.path.basename(out)))
        # 记入 tempfiles：失败/取消时兜底删除；成功后改名即空操作。
        job.setdefault("tempfiles", []).append(out)
        _yz_vault._temp_journal_add(out)

    def _finish(result):
        """收尾：覆盖模式把临时归档换成正式名字，并把说明挂上。"""
        if out != final_out:
            _yz_core._job_update(job, stage="正在提交文件")
            _promote_output(out, final_out)
            _yz_vault._temp_journal_remove_many((out,))
            result["output"] = final_out
        if note:
            result["note"] = note
        return result

    # 记录运行前已存在的输出/分卷，失败时不误删旧文件。
    job["_preexisting"] = set()
    try:
        dir0, names0 = _output_names(out)
        existing0 = set(os.listdir(dir0))
        job["_preexisting"] = {name for name in names0 if name in existing0}
    except OSError:
        pass
    for p in sources:
        if p == final_out:
            raise ValueError("输出文件不能与源文件相同: %s" % p)
        if os.path.isdir(p) and (final_out == p or final_out.startswith(p + os.sep)):
            raise ValueError("输出文件不能放在待压缩目录内部，否则归档会包含自身")
    # 共用同盘预算。预留源文件大小的上界估计，不依赖客户端报告的数字。
    if job.get("_slot"):
        job["_writing"] = out
        estimate = 0
        for source in sources:
            if os.path.isfile(source):
                estimate += os.stat(source).st_size
                continue
            for directory, _, files in os.walk(source):
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                estimate += sum(os.lstat(os.path.join(directory, name)).st_size for name in files)
        job["_source_total"] = estimate
        _yz_acl._check_free_space(out, estimate, job=job)
    # 非 zip 的自定义密码编码未实现，提前拦住说明原因。
    pwd_encoding_input = (params.get("passwordEncoding") or "").strip()
    if (pwd_encoding_input and _yz_codec.is_legacy_encoding(pwd_encoding_input)
            and fmt.strip().lower() != "zip"):
        raise ValueError("密码编码目前仅支持 ZIP 格式，请改用 ZIP 或将密码编码保持为 UTF-8")
    level = params.get("level")
    try:
        level = int(level) if level not in (None, "") else 6
    except (TypeError, ValueError):
        level = 6
    level = max(1, min(9, level))
    threads = _yz_core.parse_threads(params.get("threads"))
    volume = (params.get("volume") or "").strip()
    password = params.get("password") or ""
    # 密码编码仅自研 AES ZIP 写入器支持，-p 固定按 UTF-8。
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    if not _yz_codec.is_legacy_encoding(pwd_encoding):
        pwd_encoding = ""
    parent = os.path.dirname(out)
    if parent:
        _yz_pathutil.recheck_path(parent)
        os.makedirs(parent, exist_ok=True)

    common = ["-mx=%d" % level, "-mmt=%d" % threads if threads else "-mmt=on"]
    pwd_stdin = _yz_settings.sevenz_password_stdin(password, pwd_encoding or "") if password else None
    if password:
        # 不带密码字符的裸 -p 让 7-Zip 从 stdin 读密码，避免密码进 argv。
        if pwd_stdin is None and fmt.lower() != "zip":
            raise ValueError("密码不支持包含换行符或回车，请修改密码后重试")
        common.append("-p")
        # 格式白名单允许大写（如 "7Z"），必须用 lower 后的 base 比较，
        # 否则大写 7Z 会漏掉 -mhe=on，密码只加密数据不加密文件名。
        if fmt.lower() == "7z":
            common.append("-mhe=on")
    # Linux CLI 总以 UTF-8 存归档名且无 -mcu 开关。
    vol_args = ["-v%s" % volume] if volume and volume not in ("0", "0b", "0k", "0m", "0g") else []

    # 旧式代码页文件名：CLI 无可靠开关，ZIP 改用自研 Rust 写入器写原始字节。
    wanted_cp = (params.get("archiveCodepage") or params.get("codepage") or "").strip().lower()
    if not _yz_codec.is_legacy_encoding(wanted_cp):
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
    # tar/gz/xz/zstd 不支持 -p 加密，指定密码即报错。
    if password and base_fmt not in ("7z", "zip"):
        raise ValueError("当前格式（%s）不支持加密：7-Zip 会忽略密码并生成明文归档；"
                         "请改用 7z（连同文件名一起加密）或 zip" % base_fmt)
    if wanted_cp and wanted_cp not in ("auto", "gbk", "gb18030", "big5", "cp936", "cp950", "cp932", "cp949", "cp437", "cp850", "shift-jis", "shift_jis", "euc-kr"):
        raise ValueError("不支持的文件名编码: %s" % wanted_cp)
    if wanted_cp and base_fmt in _yz_config.ZIP_LIKE_FORMATS:
        if password:
            raise ValueError("传统编码 ZIP 由内置写入器生成，不支持加密；请改用 UTF-8 编码并设置密码")
        codec = {"cp936": "gbk", "cp950": "big5", "shift-jis": "cp932", "shift_jis": "cp932", "euc-kr": "cp949"}.get(wanted_cp, wanted_cp)
        return _finish(_yz_zipwrite.zip_archive_with_codec(job, sources, out, codec, level, volume))
    if wanted_cp and base_fmt != "zip":
        raise ValueError("非 UTF-8 文件名编码目前仅支持 ZIP 格式，请选择 ZIP 或改用 UTF-8")
    # -p 固定按 UTF-8 派生，GBK 密码只能走自研写入器（仅 ZIP）。
    if password and pwd_encoding and base_fmt != "zip":
        raise ValueError("密码编码目前仅支持 ZIP 格式（7-Zip 的密码固定按 UTF-8 处理）；"
                         "请改用 ZIP，或将「密码编码」保持为 UTF-8")
    if password and base_fmt == "zip":
        # ZIP 加密走自研 AES 写入器（7z 的 zip -p 不可用）。
        if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
            raise ValueError("加密 ZIP 暂不支持分卷；如需分卷请使用 7z 格式")
        return _finish(_yz_zipwrite.zip_archive_aes(job, sources, out, password, pwd_encoding or "utf-8", level))
    if base_fmt in create_only:
        raise ValueError("7-Zip 可解压 %s，但没有开源压缩器可创建该格式；请用 7z/zip/tar.* 代替。" % fmt)
    # xz/bz2/gz 仅支持单流单文件，目录/多源提前提示。
    if base_fmt in ("xz", "bz2", "gz") and (len(sources) > 1 or os.path.isdir(sources[0])):
        raise ValueError("%s 只能压缩单个文件；目录或多个文件请改用 tar.%s" % (fmt, base_fmt))

    def _spawn_tar_stream(srcs, dummy):
        # -so 时首参仅为归档名，用 /dev/null 占位不落盘。
        return subprocess.Popen([_yz_config.SEVENZ, "a", "-ttar", "-so", "-y", "-bb0", dummy] + srcs,
                                cwd=tempfile.gettempdir(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def _tar_stream_pipeline(srcs, p2cmd, out_path, fmt_name, method, label):
        """把 7zz -so 的 tar 流经管道送进压缩器写出 out_path；两进程都登记到 job["procs"]。"""
        dummy = _yz_splitstream.stream_dummy()
        try:
            p1 = _spawn_tar_stream(srcs, dummy)
            # 必须二进制块读：text 流 read(n) 会攒满块或等到 EOF 才返回，导致进度积压到进程退出才显示。
            try:
                p2 = subprocess.Popen(p2cmd, stdin=p1.stdout, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, bufsize=0)
            except Exception:
                # p2 启动失败会让 p1 沦为孤儿：关掉其输入管道并终止回收，再抛出。
                try:
                    p1.stdout.close()
                except Exception:
                    pass
                try:
                    p1.terminate()
                except Exception:
                    pass
                try:
                    p1.wait(timeout=5)
                except Exception:
                    try:
                        p1.kill()
                    except Exception:
                        pass
                    try:
                        p1.wait(timeout=5)
                    except Exception:
                        pass
                raise
            p1.stdout.close()
            _yz_core._job_update(job, proc=p2)
            # 保留两端，这样取消操作也会停止 tar 生产者。
            _yz_core._job_update(job, procs=[p1, p2])
            try:
                # 压缩阶段 -bsp1 百分比写入 progress 并续期停滞超时。
                all_log = _yz_runner._pump_pipeline(job, [p1, p2], stream=p2.stdout,
                                         log=job["log"], collect=True, parse_percent=True)
            except RuntimeError:
                _yz_extract._drop_partial(out_path, job.get("_preexisting"))
                raise
            if job.get("cancelled"):
                _yz_extract._drop_partial(out_path, job.get("_preexisting"))
                raise RuntimeError("任务已取消")
            if p2.returncode != 0 or p1.returncode != 0:
                _yz_extract._drop_partial(out_path, job.get("_preexisting"))
                raise RuntimeError("压缩失败（%s 管道退出码 %d/%d）"
                                   % (label, p1.returncode, p2.returncode))
            return _finish({"output": out_path, "format": fmt_name, "method": method,
                            "volumes": count_volumes(out_path),
                            "outputLog": "\n".join([l for l in all_log.split("\n")
                                                    if l.strip()][-100:])})
        finally:
            _yz_splitstream.discard_stream_dummy(dummy)



    def _zstd_compress_stream(infile, outfile, level, threads, progress_cb=None):
        """用 libzstd 把 infile 流式压成 zstd 帧写入 outfile，返回 (消费字节, 输出字节)。"""
        lib = _load_libzstd()
        if lib is None:
            raise RuntimeError("系统既没有 libzstd 动态库也没有 zstd 命令，无法创建 zstd 归档")
        ctx = lib.ZSTD_createCCtx()
        if not ctx:
            raise RuntimeError("libzstd 无法创建压缩上下文")
        try:
            # ZSTD_CCtx_setParameter 返回的是错误码，0 表示成功。
            if lib.ZSTD_isError(lib.ZSTD_CCtx_setParameter(ctx, 100, level)):
                raise RuntimeError("libzstd 不接受压缩级别 %d" % level)
            if threads and lib.ZSTD_isError(lib.ZSTD_CCtx_setParameter(ctx, 400, threads)):
                _yz_http_helpers.log("libzstd 不支持多线程，回退单线程压缩")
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
                    directive = 2 if eof else 0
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

    def _zstd_via_lib(srcs, fmt_name, level_z, threads, multi):
        """进程内 libzstd 压缩：tar.zst 走 7zz tar 流，zst 单文件直压。"""
        # tar.zst 多源经 7zz -so 再喂 libzstd；zst 仅单文件。
        dummy = _yz_splitstream.stream_dummy()
        p1 = None
        src_stream = None
        try:
            if multi:
                p1 = _spawn_tar_stream(srcs, dummy)
                src_stream = p1.stdout
            else:
                src_stream = open(srcs[0], "rb")
            _yz_core._job_update(job, procs=[p for p in (p1,) if p is not None])
            try:
                with open(out, "wb") as dst:
                    # 多源 tar.zst 经 7zz tar 流转出，用所有源文件大小之和估算总输入量，
                    # 让进度条随 libzstd 已读字节推进；目录递归估算总字节，stat 失败按 0 处理。
                    total = job.get("_source_total") or _source_total_bytes(srcs)

                    def _progress(n):
                        # 进程内压缩逐块轮询取消，点停止立即中断。
                        if job.get("cancelled"):
                            raise RuntimeError("任务已取消")
                        if total:
                            _yz_core._job_bump_progress(job, min(99, int(n / total * 99)))

                    _zstd_compress_stream(src_stream, dst, level_z, threads, _progress)
                if p1 is not None:
                    rc = p1.wait(timeout=_yz_runner.RUN7Z_TIMEOUT)
                    if job.get("cancelled"):
                        raise RuntimeError("任务已取消")
                    if rc != 0:
                        raise RuntimeError("tar 流生成失败（退出码 %d）" % rc)
            except BaseException:
                _yz_extract._drop_partial(out, job.get("_preexisting"))
                raise
            finally:
                _yz_core._job_update(job, proc=None, procs=[])
                if p1 is not None:
                    _yz_core.stop_procs([p1], timeout=2, kill_wait=True)
                    if p1.stdout is not None:
                        p1.stdout.close()
                if src_stream is not None:
                    try:
                        src_stream.close()
                    except Exception:
                        pass
        finally:
            _yz_splitstream.discard_stream_dummy(dummy)
        return _finish({"output": out, "format": fmt_name, "method": "libzstd",
                        "volumes": 0, "outputLog": ""})

    def _zstd_via_command(srcs, fmt_name, level_z, threads, multi, zstd_bin):
        """无 libzstd 时退回外部 zstd 命令：单文件直压，多源走 7zz tar | zstd。"""
        zlevel = "-%d" % level_z
        zthreads = "-T%d" % threads if threads else "-T0"
        if not multi:
            # 单文件 zst/zstd 直接压该文件，不能再包一层 tar（否则解出的 tar 与后缀不符）。
            p = None
            try:
                p = subprocess.Popen([zstd_bin, "-q", "-f", zlevel, zthreads, "-o", out, "--", srcs[0]],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, bufsize=0)
                _yz_core._job_update(job, proc=p, procs=[p])
                try:
                    out_log = _yz_runner._pump_pipeline(job, [p], stream=p.stdout, log=job["log"],
                                                        collect=True, parse_percent=True)
                except RuntimeError:
                    _yz_extract._drop_partial(out, job.get("_preexisting"))
                    raise
                if job.get("cancelled"):
                    _yz_extract._drop_partial(out, job.get("_preexisting"))
                    raise RuntimeError("任务已取消")
                if p.returncode != 0:
                    _yz_extract._drop_partial(out, job.get("_preexisting"))
                    raise RuntimeError("压缩失败（zstd 退出码 %d）" % p.returncode)
                return _finish({"output": out, "format": fmt_name, "method": "zstd-cli",
                                "volumes": 0, "outputLog": out_log[-4000:]})
            finally:
                _yz_core._job_update(job, proc=None, procs=[])
                if p is not None:
                    _yz_core.stop_procs([p], timeout=2)
                    if p.stdout is not None:
                        try:
                            p.stdout.close()
                        except OSError:
                            pass
        return _tar_stream_pipeline(
            srcs, [zstd_bin, "-q", "-f", zlevel, zthreads, "-o", out],
            out, fmt_name, "tar-zstd-pipe", "tar.zst")

    # 优先进程内 libzstd 压 .zst；无 libzstd 才回退 zstd 命令。
    if base_fmt in ("zst", "zstd", "tar.zst", "tzst"):
        level_z = max(1, min(19, level))
        if volume:
            raise ValueError("zstd 格式暂不支持分卷；如需分卷请使用 7z 格式")
        is_tar_zst = base_fmt in ("tar.zst", "tzst")
        multiple_sources = len(sources) > 1 or os.path.isdir(sources[0])
        if not is_tar_zst and multiple_sources:
            raise ValueError("%s 只能压缩单个文件；目录或多个文件请改用 tar.zst" % fmt)
        # tar.zst/tzst 始终包一层 tar；zst/zstd 仅单文件直压。
        multi = is_tar_zst or multiple_sources
        if _load_libzstd() is not None:
            return _zstd_via_lib(sources, fmt, level_z, threads, multi)
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise ValueError("系统既没有 libzstd 动态库也没有 zstd 命令，无法创建 %s；请改用 7z/zip/tar.gz" % fmt)
        return _zstd_via_command(sources, fmt, level_z, threads, multi, zstd_bin)

    if base_fmt in tar_map:
        # -mx 属压缩器阶段；-bsp1 让 -si 流式压缩有进度。
        cmd2 = ([_yz_config.SEVENZ, "a", "-t%s" % tar_map[base_fmt], "-si", "-y", "-bsp1",
                 "-mx=%d" % level] + (["-mmt=%d" % threads] if threads else ["-mmt=on"])
                + vol_args + ["--", out])
        return _tar_stream_pipeline(sources, cmd2, out, fmt, "7zzs-tar-pipe", "tar")

    type_map = {"gz": "gzip", "bz2": "bzip2", "xz": "xz", "7z": "7z", "zip": "zip", "tar": "tar"}
    ztype = type_map.get(base_fmt, base_fmt)
    # 非终端下 7z 默认无进度，强制 -bsp1 避免被停滞超时误杀。
    args = ["a", "-t%s" % ztype, "-bsp1"] + common + vol_args + ["--", out] + sources
    try:
        rc, out_log = _yz_runner.run7z(args, job=job, stdin_data=pwd_stdin)
    except Exception:
        _yz_extract._drop_partial(out, job.get("_preexisting"))
        raise
    if rc != 0:
        _yz_extract._drop_partial(out, job.get("_preexisting"))
        raise RuntimeError("压缩失败（退出码 %d）: %s" % (rc, out_log[-800:]))
    return _finish({"output": out, "format": fmt, "method": "7zzs",
                    "volumes": count_volumes(out), "outputLog": out_log[-4000:]})
