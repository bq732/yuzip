# —— 职责：ZIP 写入：自研编码器与 AES ZIP 写入 ——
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

def zip_archive_with_codec(job, sources, out, codec, level=6, volume=None):
    """用 Python 直接写 ZIP 头，使成员名保持 GBK/Big5 等原始字节（UTF-8 标志位清零）。"""
    import struct
    import zlib

    try:
        "测试".encode(codec)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("无效的文件名编码: %s" % codec)
    if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
        raise ValueError("传统编码 ZIP 不支持分卷；如需分卷请选择 UTF-8 或 7z 格式")

    entries = _zip_entries_from_sources(sources)
    if not entries:
        raise ValueError("没有可压缩的文件")
    # 传统 ZIP 尾部 32 位大小/偏移，越界直接拒绝，不写 ZIP64。
    if len(entries) > 65535:
        raise ValueError("文件数量超过 65535 个，GBK 编码的 ZIP 无法记录；请改用 UTF-8 编码或 7z 格式")
    total_bytes = 0
    for full, _arc, is_dir in entries:
        if is_dir:
            continue
        try:
            total_bytes += os.path.getsize(full)
        except OSError:
            pass
        if total_bytes > 0xFFFFFFFE:
            raise ValueError("总大小超过 4 GB，GBK 编码的 ZIP 无法记录；请改用 UTF-8 编码或 7z 格式")
    total = max(1, len(entries))
    level = max(1, min(9, int(level or 6)))

    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        _write_zip(fh_path=out, entries=entries, codec=codec, level=level, job=job,
                   total=total)
    except Exception:
        _cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "filenameEncoding": codec,
            "method": "raw-zip-headers(deflate)", "count": len(entries)}

def _write_zip(fh_path, entries, codec, level, job, total):
    import struct
    import zlib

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
                fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, dtime, ddate,
                                     0, 0, 0, len(name), 0) + name)
                central.append((name, 0, 0, 0, offset, dtime, ddate, True))
                _job_progress(job, int((i + 1) * 100 / total))
                continue
            dtime, ddate = _dos_datetime(st.st_mtime)
            offset = fh.tell()
            # 本地文件头：deflate，不设置 UTF-8 标志，占位符稍后修补
            fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 8, dtime, ddate,
                                 0, 0, 0, len(name), 0) + name)
            co = zlib.compressobj(level, zlib.DEFLATED, -15)
            crc = 0
            csize = 0
            usize = 0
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
                        fh.write(data)
                        csize += len(data)
            tail = co.flush()
            fh.write(tail)
            csize += len(tail)
            crc &= 0xFFFFFFFF
            end = fh.tell()
            fh.seek(offset + 14)
            fh.write(struct.pack("<3L", crc, csize, usize))
            fh.seek(end)
            central.append((name, crc, csize, usize, offset, dtime, ddate, False))
            _job_progress(job, int((i + 1) * 100 / total))
            _job_log(job, arc)

        cd_start = fh.tell()
        for name, crc, csize, usize, offset, dtime, ddate, is_dir in central:
            method = 0 if is_dir else 8
                # 创建者设为 UNIX (3)，external_attr 才能携带真实 mode 位。
            made_by = (3 << 8) | 20
            ext_attr = ((0o40755 if is_dir else 0o100644) & 0xFFFF) << 16
            fh.write(struct.pack("<4s6H3L5H2L", b"PK\x01\x02", made_by, 20, 0, method,
                                 dtime, ddate, crc, csize, usize, len(name), 0, 0, 0, 0,
                                 ext_attr, offset) + name)
        cd_size = fh.tell() - cd_start
        fh.write(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(central), len(central),
                             cd_size, cd_start, 0))

def zip_archive_aes(job, sources, out, password, encoding="gbk", level=6):
    """用 WinZip AES-256 写加密 ZIP，密码按指定编码派生密钥。

    7-Zip 的 -p 只按 UTF-8 派生，与老工具互操作只能自写：
    method=99 + 0x9901(strength=3)，每成员 salt16+verifier2+AES-CTR+HMAC-SHA1(10)。
    """
    import struct
    import zlib

    try:
        pwbytes = password.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)

    entries = []
    for src in sources:
        if os.path.isdir(src):
            base = os.path.basename(os.path.normpath(src))
            for root, dirs, files in os.walk(src):
                dirs.sort()
                rel_root = os.path.relpath(root, src).replace(os.sep, "/")
                if rel_root == ".":
                    rel_root = ""
                arc_dir = (base + ("/" + rel_root if rel_root else "") + "/") if base else (rel_root + "/" if rel_root else "")
                if arc_dir:
                    entries.append((root, arc_dir, True))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, src).replace(os.sep, "/")
                    entries.append((full, (base + "/" + rel) if base else rel, False))
        else:
            entries.append((src, os.path.basename(src), False))
    if not entries:
        raise ValueError("没有可压缩的文件")
    # 与传统编码 ZIP 同样的 32 位头部限制，不写 ZIP64。
    if len(entries) > 65535:
        raise ValueError("文件数量超过 65535 个；请减少文件或改用 7z 格式")
    total_bytes = 0
    for full, _arc, is_dir in entries:
        if is_dir:
            continue
        try:
            total_bytes += os.path.getsize(full)
        except OSError:
            pass
        if total_bytes > 0xFFFFFFFE:
            raise ValueError("总大小超过 4 GB；请改用 7z 格式")
    total = max(1, len(entries))
    level = max(1, min(9, int(level or 6)))
    # WinZip AES-256：salt 16 字节，派生 66 字节 = key32 + mac32 + verifier2。
    aes_extra = struct.pack("<HHH2sBH", 0x9901, 7, 1, b"AE", 3, 8)
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        with open(out, "wb") as fh:
            central = []
            chunk_size = 1024 * 1024
            for i, (full, arc, is_dir) in enumerate(entries):
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                # 成员名按 UTF-8 存并置 0x800：加密包不需要乱码修复。
                name = arc.encode("utf-8")
                st = os.stat(full)
                dtime, ddate = _dos_datetime(st.st_mtime)
                if is_dir:
                    offset = fh.tell()
                    fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0x800, 0, dtime, ddate,
                                         0, 0, 0, len(name), 0) + name)
                    central.append((name, 0, 0, 0, offset, dtime, ddate, True, 0))
                    _job_progress(job, int((i + 1) * 100 / total))
                    continue
                offset = fh.tell()
                salt = os.urandom(16)
                derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000, 66)
                key, mac, verifier = derived[:32], derived[32:64], derived[64:66]
                # 本地头 method=99；compress_size 先占位，写完回填。
                # uncompressed_size 是真实大小。
                fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0x801, 99, dtime, ddate,
                                     0, 0, st.st_size, len(name), len(aes_extra))
                         + name + aes_extra + salt + verifier)
                co = zlib.compressobj(level, zlib.DEFLATED, -15)
                ctr = _AES_CTR(key)
                hm = hmac.new(mac, digestmod=hashlib.sha1)
                crc = 0
                usize = 0
                csize = len(salt) + len(verifier)
                with open(full, "rb") as sf:
                    while True:
                        chunk = sf.read(chunk_size)
                        if not chunk:
                            break
                        if job.get("cancelled"):
                            raise RuntimeError("任务已取消")
                        usize += len(chunk)
                        crc = zlib.crc32(chunk, crc)
                        data = co.compress(chunk)
                        if data:
                            # HMAC 覆盖密文，与解压端一致。
                            enc = ctr.decrypt(data)   # CTR 加密与解密是同一操作
                            hm.update(enc)
                            fh.write(enc)
                            csize += len(data)
                tail = co.flush()
                if tail:
                    enc = ctr.decrypt(tail)
                    hm.update(enc)
                    fh.write(enc)
                    csize += len(tail)
                fh.write(hm.digest()[:10])
                csize += 10
                crc &= 0xFFFFFFFF
                end = fh.tell()
                fh.seek(offset + 14)
                fh.write(struct.pack("<3L", crc, csize, st.st_size))
                fh.seek(end)
                central.append((name, crc, csize, st.st_size, offset, dtime, ddate, False, len(aes_extra)))
                _job_progress(job, int((i + 1) * 100 / total))
                _job_log(job, arc)

            cd_start = fh.tell()
            for name, crc, csize, usize, offset, dtime, ddate, is_dir, extra_len in central:
                method = 0 if is_dir else 99
                flag = 0x801 if not is_dir else 0x800   # bit0 加密，bit11 标记名称为 UTF-8
                made_by = (3 << 8) | 20
                ext_attr = ((0o40755 if is_dir else 0o100644) & 0xFFFF) << 16
                fh.write(struct.pack("<4s6H3L5H2L", b"PK\x01\x02", made_by, 20, flag, method,
                                     dtime, ddate, crc, csize, usize, len(name), extra_len, 0, 0, 0,
                                     ext_attr, offset) + name + (aes_extra if extra_len else b""))
            cd_size = fh.tell() - cd_start
            fh.write(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(central), len(central),
                                 cd_size, cd_start, 0))
    except Exception:
        _cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "method": "raw-zip-aes(deflate)",
            "passwordEncoding": encoding, "count": len(entries)}

