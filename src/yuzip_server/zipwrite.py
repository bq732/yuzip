# —— 职责：ZIP 写入：准备条目并由 Rust 原生内核完成压缩/加密/ZIP64 ——

import ctypes
import os
import time

def _dos_datetime(ts):
    t = time.localtime(ts)
    if t.tm_year < 1980:
        return 0, 0x21  # 1980-01-01 00:00:00
    # DOS 日期年份上限 2107（7 位），超出会溢出到非法日期。
    year = min(t.tm_year, 2107)
    ddate = ((year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    dtime = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2)
    return dtime, ddate


def _zip_entries_from_sources(sources):
    """把待压缩路径展开为 (源路径, 成员名, 是否目录) 列表。"""
    entries = []
    for src in sources:
        if os.path.isdir(src):
            base = os.path.basename(os.path.normpath(src))
            for root, dirs, files in os.walk(src):
                dirs.sort()
                for name in list(dirs):
                    if os.path.islink(os.path.join(root, name)):
                        raise ValueError("压缩源目录不能包含符号链接：" + name)
                rel_root = os.path.relpath(root, src).replace(os.sep, "/")
                if rel_root == ".":
                    rel_root = ""
                # 目录记录用于保留空文件夹（ZIP 以结尾斜杠识别）。
                arc_dir = (base + ("/" + rel_root if rel_root else "") + "/") if base else (rel_root + "/" if rel_root else "")
                if arc_dir:
                    entries.append((root, arc_dir, True))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    if os.path.islink(full):
                        raise ValueError("压缩源目录不能包含符号链接：" + name)
                    rel = os.path.relpath(full, src).replace(os.sep, "/")
                    entries.append((full, (base + "/" + rel) if base else rel, False))
        else:
            entries.append((src, os.path.basename(src), False))
    return entries


_MAX32 = 0xFFFFFFFE
# 文件接近 4 GB 时提前用 ZIP64 本地头（deflate 最坏多约 0.03%）。
# 留 16 MiB 余量，避免写完压缩流才发现大小字段放不下。
_LOCAL_ZIP64_THRESHOLD = _MAX32 - 16 * 1024 * 1024


def _prepare_entries(sources):
    """展开源路径并计算文件总字节数。"""
    entries = _zip_entries_from_sources(sources)
    if not entries:
        raise ValueError("没有可压缩的文件")
    total_bytes = 0
    for full, _arc, is_dir in entries:
        if is_dir:
            continue
        try:
            total_bytes += os.path.getsize(full)
        except OSError:
            pass
    return entries, total_bytes


class _WriteEntry(ctypes.Structure):
    _fields_ = [
        ("path", ctypes.c_void_p),
        ("path_len", ctypes.c_size_t),
        ("name", ctypes.c_void_p),
        ("name_len", ctypes.c_size_t),
        ("is_dir", ctypes.c_int),
        ("dtime", ctypes.c_uint16),
        ("ddate", ctypes.c_uint16),
    ]


class _WriteOptions(ctypes.Structure):
    _fields_ = [
        ("level", ctypes.c_int),
        ("encrypt", ctypes.c_int),
        ("password", ctypes.c_void_p),
        ("password_len", ctypes.c_size_t),
        ("zip64_threshold", ctypes.c_uint64),
    ]


_WRITE_CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                   ctypes.c_uint64, ctypes.c_void_p)


def _native_zip_write(job, out, prepared, level, password=None, total_bytes=0):
    """调用 Rust 内核写 ZIP；prepared 为 (源路径, 成员名 bytes, 是否目录, dtime, ddate, 展示名)。"""
    lib = _yz_extract._require_native_lib()
    void_p = ctypes.c_void_p
    size_t = ctypes.c_size_t
    lib.yuzip_zip_write.argtypes = [
        void_p, size_t, void_p, size_t, void_p, _WRITE_CALLBACK, void_p, void_p, size_t,
    ]
    lib.yuzip_zip_write.restype = ctypes.c_int
    refs = []
    entries_arr = (_WriteEntry * len(prepared))()
    for i, (full, name, is_dir, dtime, ddate, _arc) in enumerate(prepared):
        raw_path = os.fsencode(full)
        pbuf = ctypes.create_string_buffer(raw_path)
        nbuf = ctypes.create_string_buffer(name, max(1, len(name)))
        refs.extend([pbuf, nbuf])
        entries_arr[i] = _WriteEntry(
            ctypes.cast(pbuf, void_p), len(raw_path),
            ctypes.cast(nbuf, void_p), len(name),
            1 if is_dir else 0, int(dtime), int(ddate))
    out_raw = os.fsencode(out)
    out_buf = ctypes.create_string_buffer(out_raw)
    refs.append(out_buf)
    pw_bytes = bytes(password or b"")
    if pw_bytes:
        pw_buf = ctypes.create_string_buffer(pw_bytes, len(pw_bytes))
        refs.append(pw_buf)
        opts = _WriteOptions(level, 1, ctypes.cast(pw_buf, void_p), len(pw_bytes),
                             int(_LOCAL_ZIP64_THRESHOLD))
    else:
        opts = _WriteOptions(level, 0, None, 0, int(_LOCAL_ZIP64_THRESHOLD))
    callback_error = []
    total = max(1, len(prepared))
    total_bytes = max(0, int(total_bytes or 0))
    done_bytes = [0]

    def on_event(event, index, value, _ctx):
        try:
            if job is not None and job.get("cancelled"):
                return 1
            if event == 0 and total_bytes:
                done_bytes[0] += int(value)
                _yz_core._job_bump_progress(
                    job, min(99, int(done_bytes[0] * 100 / total_bytes)))
            elif event == 1:
                idx = int(index)
                if total_bytes:
                    _yz_core._job_bump_progress(
                        job, min(99, int(done_bytes[0] * 100 / total_bytes)))
                else:
                    _yz_core._job_bump_progress(job, int((idx + 1) * 100 / total))
                _full, _name, is_dir, _dt, _dd, arc = prepared[idx]
                if not is_dir:
                    _yz_core._job_log(job, arc)
            return 0
        except BaseException as exc:
            callback_error.append(exc)
            return 2

    callback = _WRITE_CALLBACK(on_event)
    error_buf = ctypes.create_string_buffer(512)
    code = lib.yuzip_zip_write(
        ctypes.cast(out_buf, void_p), len(out_raw),
        ctypes.cast(entries_arr, void_p), len(prepared),
        ctypes.byref(opts), callback, None,
        ctypes.cast(error_buf, void_p), len(error_buf))
    if code != 0:
        if callback_error:
            raise callback_error[0]
        if code == 4:
            raise RuntimeError("任务已取消")
        raise RuntimeError(error_buf.value.decode("utf-8", "replace") or "ZIP 写入失败")


def _encode_entry_name(arc, codec):
    try:
        return arc.encode(codec)
    except UnicodeEncodeError:
        raise ValueError("文件名「%s」含有 %s 无法表示的字符（如 emoji），请改用 UTF-8 编码" % (arc, codec))


def _build_prepared(entries, encoder):
    prepared = []
    for full, arc, is_dir in entries:
        st = os.stat(full)
        dtime, ddate = _dos_datetime(st.st_mtime)
        prepared.append((full, encoder(arc), is_dir, dtime, ddate, arc))
    return prepared


def _precheck_zip_output(job, out, total_bytes):
    uid = job.get("uid") if job else None
    if _yz_acl.acl_denied(out, uid, "write"):
        raise ValueError("当前用户没有写入目标目录的权限")
    _yz_acl._check_free_space(out, total_bytes, job=job)
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)


def zip_archive_with_codec(job, sources, out, codec, level=6, volume=None):
    """用 Rust 原生内核写 ZIP；成员名按指定编码转成原始字节，不置 UTF-8 标志。"""
    try:
        "测试".encode(codec)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("无效的文件名编码: %s" % codec)
    if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
        raise ValueError("传统编码 ZIP 不支持分卷；如需分卷请选择 UTF-8 或 7z 格式")

    entries, total_bytes = _prepare_entries(sources)
    level = max(1, min(9, int(level or 6)))
    _precheck_zip_output(job, out, total_bytes)

    try:
        prepared = _build_prepared(entries, lambda arc: _encode_entry_name(arc, codec))
        _native_zip_write(job, out, prepared, level, total_bytes=total_bytes)
    except Exception:
        _yz_vault._cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "filenameEncoding": codec,
            "method": "raw-zip-headers(deflate)", "count": len(entries)}


def zip_archive_aes(job, sources, out, password, encoding="gbk", level=6):
    """用 Rust 原生内核写 WinZip AES-256 加密 ZIP，密码按指定编码派生密钥。"""
    try:
        pwbytes = password.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)

    entries, total_bytes = _prepare_entries(sources)
    level = max(1, min(9, int(level or 6)))
    _precheck_zip_output(job, out, total_bytes)

    try:
        prepared = _build_prepared(entries, lambda arc: arc.encode("utf-8"))
        _native_zip_write(job, out, prepared, level, password=pwbytes,
                          total_bytes=total_bytes)
    except Exception:
        _yz_vault._cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "method": "raw-zip-aes(deflate)",
            "passwordEncoding": encoding, "count": len(entries)}
