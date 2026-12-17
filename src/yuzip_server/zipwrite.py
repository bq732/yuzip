# —— 职责：ZIP 写入：自研编码器与 AES ZIP 写入 ——

import hashlib
import hmac
import os
import struct
import time
import zlib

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
    """把待压缩路径展开为 (源路径, 归档成员名, 是否目录) 列表；目录按稳定顺序遍历。"""
    entries = []
    for src in sources:
        if os.path.isdir(src):
            base = os.path.basename(os.path.normpath(src))
            for root, dirs, files in os.walk(src):
                dirs.sort()
                rel_root = os.path.relpath(root, src).replace(os.sep, "/")
                if rel_root == ".":
                    rel_root = ""
                # 目录记录用于保留空文件夹（ZIP 以结尾斜杠识别）。
                arc_dir = (base + ("/" + rel_root if rel_root else "") + "/") if base else (rel_root + "/" if rel_root else "")
                if arc_dir:
                    entries.append((root, arc_dir, True))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, src).replace(os.sep, "/")
                    entries.append((full, (base + "/" + rel) if base else rel, False))
        else:
            entries.append((src, os.path.basename(src), False))
    return entries

def _deflate_stream(job, full, level, emit):
    """流式 deflate 单个文件，emit 负责写出压缩块；返回 (crc, usize, csize)。"""
    co = zlib.compressobj(level, zlib.DEFLATED, -15)
    crc = usize = csize = 0
    with open(full, "rb") as sf:
        while True:
            chunk = sf.read(1024 * 1024)
            if not chunk:
                break
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            usize += len(chunk)
            crc = zlib.crc32(chunk, crc)
            data = co.compress(chunk)
            if data:
                emit(data)
                csize += len(data)
    tail = co.flush()
    if tail:
        emit(tail)
    return crc & 0xFFFFFFFF, usize, csize + len(tail)


_MAX32 = 0xFFFFFFFE
# 单个文件接近 4 GB 时提前用 ZIP64 本地头：deflate 最坏会多出约 0.03% 字节，
# 留 16 MiB 余量，避免写完压缩流才发现大小字段放不下。
_LOCAL_ZIP64_THRESHOLD = _MAX32 - 16 * 1024 * 1024


def _prepare_entries(sources):
    """展开源路径并计算文件总字节数，供两种写入口共用（ZIP64 下无 32 位限制）。"""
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


def _write_local_header(fh, name, flags, method, dtime, ddate, usize, extra=b"", zip64=False):
    """写本地文件头。zip64=True 时用 0x0001 扩展块存 64 位大小，返回回填位置。"""
    start = fh.tell()
    extra_full = extra
    z64_pos = None
    if zip64:
        extra_full = extra + struct.pack("<HHQQ", 0x0001, 16, usize, 0)
        z64_pos = start + 30 + len(name) + len(extra) + 4
        csize_field = usize_field = 0xFFFFFFFF
        version = 45
    else:
        csize_field = usize_field = 0
        version = 20
    fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", version, flags, method, dtime, ddate,
                         0, csize_field, usize_field, len(name), len(extra_full)) + name + extra_full)
    return {"offset": start, "zip64": zip64, "z64_pos": z64_pos}


def _finish_local_entry(fh, hdr, crc, csize, usize):
    """压缩流写完后回填本地头 CRC 与大小。"""
    end = fh.tell()
    if hdr["zip64"]:
        fh.seek(hdr["offset"] + 14)
        fh.write(struct.pack("<L", crc))
        fh.seek(hdr["z64_pos"])
        fh.write(struct.pack("<QQ", usize, csize))
    else:
        if csize > _MAX32 or usize > _MAX32:
            raise ValueError("文件在压缩过程中超过 4 GB，请重试")
        fh.seek(hdr["offset"] + 14)
        fh.write(struct.pack("<3L", crc, csize, usize))
    fh.seek(end)


def _write_eocd(fh, count, cd_size, cd_offset):
    """写中央目录结束记录；任一 32 位字段越界时追加 ZIP64 EOCD 与 locator。"""
    if count > 0xFFFF or cd_size > _MAX32 or cd_offset > _MAX32:
        z64_off = fh.tell()
        fh.write(struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0,
                             count, count, cd_size, cd_offset))
        fh.write(struct.pack("<4sLQL", b"PK\x06\x07", 0, z64_off, 1))
    eocd_count = 0xFFFF if count > 0xFFFF else count
    eocd_size = 0xFFFFFFFF if cd_size > _MAX32 else cd_size
    eocd_offset = 0xFFFFFFFF if cd_offset > _MAX32 else cd_offset
    fh.write(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, eocd_count, eocd_count,
                         eocd_size, eocd_offset, 0))


def _write_central_and_end(fh, central):
    """写中央目录与结束记录。central 项：(name, crc, csize, usize, offset, dtime, ddate, method, flags, extra, local_zip64)。"""
    cd_start = fh.tell()
    for name, crc, csize, usize, offset, dtime, ddate, method, flags, extra, local_zip64 in central:
        values = []
        usize_field, csize_field, offset_field = usize, csize, offset
        if usize > _MAX32:
            usize_field = 0xFFFFFFFF
            values.append(usize)
        if csize > _MAX32:
            csize_field = 0xFFFFFFFF
            values.append(csize)
        if offset > _MAX32:
            offset_field = 0xFFFFFFFF
            values.append(offset)
        if values:
            extra = (struct.pack("<HH", 0x0001, 8 * len(values))
                     + struct.pack("<" + "Q" * len(values), *values) + extra)
        need45 = bool(values) or local_zip64
        version = 45 if need45 else 20
        made_by = (3 << 8) | version
        ext_attr = ((0o40755 if method == 0 else 0o100644) & 0xFFFF) << 16
        fh.write(struct.pack("<4s6H3L5H2L", b"PK\x01\x02", made_by, version, flags, method,
                             dtime, ddate, crc, csize_field, usize_field, len(name), len(extra),
                             0, 0, 0, ext_attr, offset_field) + name + extra)
    cd_size = fh.tell() - cd_start
    _write_eocd(fh, len(central), cd_size, cd_start)


def zip_archive_with_codec(job, sources, out, codec, level=6, volume=None):
    """用 Python 直接写 ZIP 头，使成员名保持 GBK/Big5 等原始字节（UTF-8 标志位清零）。"""
    try:
        "测试".encode(codec)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("无效的文件名编码: %s" % codec)
    if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
        raise ValueError("传统编码 ZIP 不支持分卷；如需分卷请选择 UTF-8 或 7z 格式")

    entries, total_bytes = _prepare_entries(sources)
    total = max(1, len(entries))
    level = max(1, min(9, int(level or 6)))
    uid = job.get("uid") if job else None
    if _yz_acl.acl_denied(out, uid, "write"):
        raise ValueError("当前用户没有写入目标目录的权限")
    _yz_acl._check_free_space(out, total_bytes, job=job)

    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        _write_zip(fh_path=out, entries=entries, codec=codec, level=level, job=job,
                   total=total)
    except Exception:
        _yz_vault._cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "filenameEncoding": codec,
            "method": "raw-zip-headers(deflate)", "count": len(entries)}

def _write_zip(fh_path, entries, codec, level, job, total):
    with open(fh_path, "wb") as fh:
        central = []
        for i, (full, arc, is_dir) in enumerate(entries):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            try:
                name = arc.encode(codec)
            except UnicodeEncodeError:
                raise ValueError("文件名「%s」含有 %s 无法表示的字符（如 emoji），请改用 UTF-8 编码" % (arc, codec))
            st = os.stat(full)
            if is_dir:
                dtime, ddate = _dos_datetime(st.st_mtime)
                offset = fh.tell()
                _write_local_header(fh, name, 0, 0, dtime, ddate, 0)
                central.append((name, 0, 0, 0, offset, dtime, ddate, 0, 0, b"", False))
                _yz_core._job_progress(job, int((i + 1) * 100 / total))
                continue
            dtime, ddate = _dos_datetime(st.st_mtime)
            offset = fh.tell()
            # 本地文件头：deflate，不设置 UTF-8 标志，占位符稍后修补
            hdr = _write_local_header(fh, name, 0, 8, dtime, ddate, st.st_size,
                                      zip64=st.st_size > _LOCAL_ZIP64_THRESHOLD)
            crc, usize, csize = _deflate_stream(job, full, level, fh.write)
            _finish_local_entry(fh, hdr, crc, csize, usize)
            central.append((name, crc, csize, usize, offset, dtime, ddate, 8, 0, b"", hdr["zip64"]))
            _yz_core._job_progress(job, int((i + 1) * 100 / total))
            _yz_core._job_log(job, arc)

        _write_central_and_end(fh, central)

def zip_archive_aes(job, sources, out, password, encoding="gbk", level=6):
    """用 WinZip AES-256 写加密 ZIP，密码按指定编码派生密钥；7-Zip 的 -p 只按 UTF-8 派生，与老工具互操作只能自写：method=99 + 0x9901(strength=3)，每成员 salt16+verifier2+AES-CTR+HMAC-SHA1(10)。"""
    try:
        pwbytes = password.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)

    entries, total_bytes = _prepare_entries(sources)
    total = max(1, len(entries))
    level = max(1, min(9, int(level or 6)))
    uid = job.get("uid") if job else None
    if _yz_acl.acl_denied(out, uid, "write"):
        raise ValueError("当前用户没有写入目标目录的权限")
    _yz_acl._check_free_space(out, total_bytes, job=job)
    # WinZip AES-256：salt 16 字节，派生 66 字节 = key32 + mac32 + verifier2。
    aes_extra = struct.pack("<HHH2sBH", 0x9901, 7, 1, b"AE", 3, 8)
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        with open(out, "wb") as fh:
            central = []
            for i, (full, arc, is_dir) in enumerate(entries):
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                # 成员名按 UTF-8 存并置 0x800：加密包不需要乱码修复。
                name = arc.encode("utf-8")
                st = os.stat(full)
                dtime, ddate = _dos_datetime(st.st_mtime)
                if is_dir:
                    offset = fh.tell()
                    _write_local_header(fh, name, 0x800, 0, dtime, ddate, 0)
                    central.append((name, 0, 0, 0, offset, dtime, ddate, 0, 0x800, b"", False))
                    _yz_core._job_progress(job, int((i + 1) * 100 / total))
                    continue
                offset = fh.tell()
                salt = os.urandom(16)
                derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000, 66)
                key, mac, verifier = derived[:32], derived[32:64], derived[64:66]
                # 本地头 method=99；compress_size 先占位、写完回填，uncompressed_size 是真实大小。
                hdr = _write_local_header(fh, name, 0x801, 99, dtime, ddate, st.st_size,
                                          extra=aes_extra,
                                          zip64=st.st_size > _LOCAL_ZIP64_THRESHOLD)
                fh.write(salt + verifier)
                ctr = _yz_extract._AES_CTR(key)
                hm = hmac.new(mac, digestmod=hashlib.sha1)
                def _emit(data):
                    # HMAC 覆盖密文，与解压端一致；CTR 加密与解密是同一操作。
                    enc = ctr.decrypt(data)
                    hm.update(enc)
                    fh.write(enc)
                crc, usize, deflated = _deflate_stream(job, full, level, _emit)
                csize = len(salt) + len(verifier) + deflated
                fh.write(hm.digest()[:10])
                csize += 10
                _finish_local_entry(fh, hdr, crc, csize, usize)
                central.append((name, crc, csize, usize, offset, dtime, ddate, 99, 0x801,
                                aes_extra, hdr["zip64"]))
                _yz_core._job_progress(job, int((i + 1) * 100 / total))
                _yz_core._job_log(job, arc)

            _write_central_and_end(fh, central)
    except Exception:
        _yz_vault._cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "method": "raw-zip-aes(deflate)",
            "passwordEncoding": encoding, "count": len(entries)}
