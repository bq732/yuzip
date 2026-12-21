# —— 职责：分卷与流：分卷读取、ZIP 流式打开、SFX 与前缀探测 ——

import bisect
import contextlib
import os
import re
import struct
import tempfile
import uuid
import zipfile

from . import config as _yz_config

def _cached_prefix_offset(path, cache, cache_max, compute):
    """按 (大小, mtime) 缓存前缀探测结果；并发同一路径只写一次。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _yz_config._CACHE_LOCK:
            found, hit = _yz_core._lru_get(cache, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    offset = compute(path)
    if key is not None:
        with _yz_config._CACHE_LOCK:
            found, hit = _yz_core._lru_get(cache, path)
            if found and hit[0] == key:
                return hit[1]
            _yz_core._lru_put(cache, path, (key, offset), cache_max)
    return offset


def zip_prefix_offset(path):
    """返回 ZIP 在文件中的起始偏移；按 (大小, mtime) 缓存。"""
    return _cached_prefix_offset(path, _yz_core._ZIP_PREFIX_CACHE, _yz_core._ZIP_PREFIX_CACHE_MAX,
                                 _zip_prefix_offset_uncached)


def _find_prefix_offset(path, signatures, limit):
    """在文件开头 limit 字节内分块滑动查找签名，返回最早命中偏移；未命中返回 -1。"""
    block = 1024 * 1024
    overlap = max(len(sig) for sig in signatures) - 1
    try:
        with open(path, "rb") as f:
            prev_tail = b""
            pos = 0
            while pos < limit:
                chunk = f.read(min(block, limit - pos))
                if not chunk:
                    break
                data = prev_tail + chunk
                base = pos - len(prev_tail)
                hits = [hit for hit in (data.find(sig) for sig in signatures) if hit >= 0]
                if hits:
                    return base + min(hits)
                prev_tail = data[-overlap:] if overlap else b""
                pos += len(chunk)
    except OSError:
        pass
    return -1


def _zip_prefix_ok(f, size, prefix, cd_off, cd_size):
    """确认 prefix 处是 ZIP 起始签名，且相对目录偏移落在文件内并指向目录项。"""
    if not 0 <= prefix < size or prefix + cd_off + cd_size > size:
        return False
    f.seek(prefix)
    if f.read(4) not in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return False
    if cd_size:
        f.seek(prefix + cd_off)
        return f.read(4) == b"PK\x01\x02"
    return True


def _zip_prefix_offset_uncached(path):
    """真正执行 ZIP 前缀探测（无缓存版本）。"""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            if size < 22:
                return -1
            # 第一优先：从 EOCD 反推 ZIP 起点，能精确定位长前缀或自解压包。
            # 窗口除 EOCD 与最长注释外，还要容纳其前的 ZIP64 结束记录和 locator。
            tail = min(size, 65557 + 1024)
            f.seek(size - tail)
            data = f.read()
            idx = data.rfind(b"PK\x05\x06")
            if idx >= 0 and idx + 22 <= len(data):
                eocd_abs = size - tail + idx
                cd_size, cd_off = struct.unpack_from("<II", data, idx + 12)
                candidates = []
                # ZIP64：EOCD 前紧邻 locator 时，用 ZIP64 结束记录里的 64 位值
                # 反推起点；目录偏移可能是 0xFFFFFFFF 哨兵，也可能计数溢出而
                # 目录字段仍是 32 位值，所以不能只看哨兵，也不能按 EOCD 算。
                loc = idx - 20
                if loc >= 0 and data[loc:loc + 4] == b"PK\x06\x07":
                    z = data.rfind(b"PK\x06\x06", 0, loc)
                    while z >= 0:
                        z_len = struct.unpack_from("<Q", data, z + 4)[0]
                        if z_len >= 44 and z + 12 + z_len == loc:
                            break
                        z = data.rfind(b"PK\x06\x06", 0, z)
                    if z >= 0:
                        z_abs = size - tail + z
                        z_cd_size, z_cd_off = struct.unpack_from("<QQ", data, z + 40)
                        z_off = struct.unpack_from("<Q", data, loc + 8)[0]
                        # 目录通常紧邻 ZIP64 结束记录；locator 的相对偏移可独立反推。
                        candidates += [(z_abs - z_cd_size - z_cd_off, z_cd_off, z_cd_size),
                                       (z_abs - z_off, z_cd_off, z_cd_size)]
                if cd_size != 0xFFFFFFFF and cd_off != 0xFFFFFFFF:
                    candidates.append((eocd_abs - cd_size - cd_off, cd_off, cd_size))
                for prefix, c_off, c_size in candidates:
                    if _zip_prefix_ok(f, size, prefix, c_off, c_size):
                        return prefix
            # 回退：ISO BMFF 伪装头把 ZIP 藏在 ftyp/free box 后、
            # EOCD 反推失败时从头部有界扫描 PK 本地头；先确认尾部确有 EOCD。
            f.seek(0)
            head = f.read(64)
            if len(head) >= 12 and head[4:8] == b"ftyp" and b"PK\x05\x06" in data:
                return _find_prefix_offset(
                    path, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
                    min(size, _yz_jobs.MP4_ZIP_SCAN_LIMIT))
        return -1
    except Exception:
        return -1

def _zip_uses_entire_stream(stream, prefix=0):
    # EOCD 必须精确结束在末卷，且中央目录偏移从 ZIP 起点起算。拼接的第二个完整 ZIP
    # 也有合法 EOCD，但它的目录偏移不包括前一个 ZIP 的长度。
    start = max(0, stream.total - 65557)
    stream.seek(start)
    tail = stream.read()
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        return False
    disk, cd_disk, here, count, size, offset, comment = struct.unpack_from("<4H2IH", tail, pos + 4)
    if disk or cd_disk or here != count or not count or pos + 22 + comment != len(tail):
        return False
    end = start + pos
    if count == 0xffff or size == 0xffffffff or offset == 0xffffffff:
        # ZIP64 locator 与扩展结束记录同样必须连续，不接受跨磁盘或带前缀的坏记录。
        if end < 76:
            return False
        stream.seek(end - 20)
        sig, disk, record, disks = struct.unpack("<4sIQI", stream.read(20))
        record_abs = prefix + record
        if (sig != b"PK\x06\x07" or disk or disks != 1
                or record_abs < prefix or record_abs > end - 76):
            return False
        stream.seek(record_abs)
        sig, length, disk, cd_disk, here, count, size, offset = struct.unpack(
            "<4sQ4xII4Q", stream.read(56))
        if (sig != b"PK\x06\x06" or record_abs + 12 + length != end - 20
                or disk or cd_disk or not count or here != count):
            return False
        end = record_abs
    if size < 46 * count or offset + size + prefix != end:
        return False
    stream.seek(prefix + offset)
    return stream.read(4) == b"PK\x01\x02"


def verified_volume_span(paths):
    """只核对隔离暂存的数字分卷。解压成功不能证明末尾所有卷都属于该归档。"""
    return bool(paths and paths[0].endswith(".001") and verified_archive_span(paths))


def verified_archive_span(paths, prefix=0):
    """校验 ZIP 或 7z 的头尾边界，支持单文件和已排序的分卷，以及已知前缀后的隐写归档。"""
    try:
        with contextlib.closing(SplitReader(paths)) as stream:
            if not all(stream.sizes) or prefix < 0 or prefix >= stream.total:
                return False
            stream.seek(prefix)
            head = stream.read(32)
            if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
                return _zip_uses_entire_stream(stream, prefix)
            if len(head) == 32 and head.startswith(b"7z\xbc\xaf\x27\x1c"):
                crc, offset, size = struct.unpack_from("<IQQ", head, 8)
                return (_yz_extract._native_crc32(head[12:]) == crc and size > 0
                        and prefix + 32 + offset + size == stream.total)
    except (OSError, ValueError, struct.error):
        return False
    return False


def split_volume_parts(path):
    """返回 .001/.002… 分卷的有序路径；非数字分卷返回 None，缺号抛错。"""
    if not re.search(r"\.\d{3}$", path):
        return None
    base = path[:-4]
    directory = os.path.dirname(path) or "."
    stem = os.path.basename(base)
    try:
        names = os.listdir(directory)
    except OSError:
        return None
    parts = {}
    pattern = re.compile(r"^" + re.escape(stem) + r"\.(\d{3})$")
    for name in names:
        m = pattern.match(name)
        if m:
            parts[int(m.group(1))] = os.path.join(directory, name)
    if not parts:
        return None
    if len(parts) == 1 and 1 in parts:
        raise ValueError("分卷不完整：只找到第 001 卷，请把其余分卷放在同一目录后重试")
    expected = list(range(1, max(parts) + 1))
    missing = [n for n in expected if n not in parts]
    if missing:
        raise ValueError(
            "分卷不完整：缺少第 %s 卷（请确认所有分卷都在同一目录）。"
            % ("、".join("%03d" % n for n in missing[:10]),))
    return [parts[n] for n in expected]

class SplitReader:
    """把 .001/.002… 分卷当成一个连续可读文件对象，供 zipfile 直接读。"""

    def __init__(self, parts):
        self.parts = parts
        self.sizes = [os.path.getsize(p) for p in parts]
        # 各卷结束位置（累计和），二分定位避免每读一块就线性扫一遍全部分卷。
        self.ends = []
        off = 0
        for size in self.sizes:
            off += size
            self.ends.append(off)
        self.total = off
        self.pos = 0
        self._idx = -1
        self._fh = None

    def _locate(self, pos):
        idx = bisect.bisect_right(self.ends, pos)
        if idx >= len(self.parts):
            raise ValueError("读取越过分卷末尾")
        return idx, pos - (self.ends[idx - 1] if idx else 0)

    def _fh_at(self, idx):
        if idx != self._idx or self._fh is None:
            if self._fh is not None:
                try:
                    self._fh.close()
                except OSError:
                    pass
            self._fh = open(self.parts[idx], "rb")
            self._idx = idx
        return self._fh

    def readable(self):
        return True

    def writable(self):
        return False

    def seekable(self):
        return True

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.total - self.pos
        if n <= 0 or self.pos >= self.total:
            return b""
        n = min(n, self.total - self.pos)
        out = bytearray()
        while n > 0:
            idx, local = self._locate(self.pos)
            fh = self._fh_at(idx)
            fh.seek(local)
            chunk = fh.read(n)
            if not chunk:
                break
            out += chunk
            self.pos += len(chunk)
            n -= len(chunk)
        return bytes(out)

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        if whence == 0:
            pos = offset
        elif whence == 1:
            pos = self.pos + offset
        elif whence == 2:
            pos = self.total + offset
        else:
            raise ValueError("不支持的 seek 模式")
        if pos < 0:
            raise ValueError("seek 到负偏移")
        self.pos = pos
        return self.pos

    def close(self):
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
            self._idx = -1


@contextlib.contextmanager
def _zip_source(path):
    """把分卷/单文件统一成可 seek 的文件对象（分卷用 SplitReader）。"""
    parts = split_volume_parts(path)
    if parts:
        reader = SplitReader(parts)
        try:
            yield reader
        finally:
            reader.close()
    else:
        with open(path, "rb") as f:
            yield f


@contextlib.contextmanager
def zip_open_stream(path):
    """打开 ZIP 并给出底层可 seek 文件对象；全项目唯一构造 zipfile.ZipFile 的地方。"""
    with _zip_source(path) as src:
        with zipfile.ZipFile(src) as zf:
            yield zf, src


@contextlib.contextmanager
def zip_open(path):
    """只要 ZipFile 对象时的便捷封装（绝大多数调用点用它）。"""
    with zip_open_stream(path) as (zf, _src):
        yield zf


def stream_dummy():
    """tar 流式压缩里 -so 的占位归档名：优先 /dev/null，绝不落盘。"""
    if os.path.exists(os.devnull):
        return os.devnull
    return os.path.join(tempfile.gettempdir(), ".YuZip-stream-%s.tar" % uuid.uuid4().hex)

def discard_stream_dummy(dummy):
    """清理 -so 占位名：/dev/null 绝不能删。"""
    if not dummy or os.path.realpath(dummy) == os.path.realpath(os.devnull):
        return
    _yz_vault._unlink_quiet(dummy)


def materialize_split_archive(path, job, preferred_dir=None):
    """把数字分卷按序拼成临时归档；优先放解压目标盘，其次分卷目录，最后系统临时目录。"""
    parts = split_volume_parts(path)
    if not parts:
        return path
    # 合并阶段按已拷贝字节写 progress（0→20%）；解压阶段 20→100。
    try:
        total_bytes = sum(os.path.getsize(p) for p in parts)
    except OSError:
        total_bytes = 0
    merged_bytes = 0
    last_pct = -1
    ext = os.path.splitext(path[:-4])[1] or ""
    first_dir = os.path.dirname(parts[0]) or "."
    # 去重复候选：目标盘 > 分卷目录 > 系统临时目录（None）。
    candidates = []
    for d in (preferred_dir, first_dir):
        if d and os.path.isdir(d) and d not in candidates:
            candidates.append(d)
    candidates.append(None)  # None = 系统临时目录
    tmp = None
    last_err = None
    for directory in candidates:
        reserve = None
        keep_held = False
        try:
            parent = directory if directory is not None else tempfile.gettempdir()
            fd, tmp = tempfile.mkstemp(prefix="YuZip-split-", suffix=ext, dir=parent)
            os.close(fd)
            reserve = {"_slot": "merge", "_writing": tmp, "log": []}
            try:
                _yz_acl._check_free_space(tmp, total_bytes, job=reserve)
            except _yz_extract.ExtractLimitExceeded as exc:
                raise OSError(str(exc)) from exc
            with open(tmp, "wb") as dst:
                for part in parts:
                    with open(part, "rb") as src:
                        while True:
                            if job.get("cancelled"):
                                raise RuntimeError("任务已取消")
                            chunk = src.read(1024 * 1024)
                            if not chunk:
                                break
                            dst.write(chunk)
                            merged_bytes += len(chunk)
                            if total_bytes:
                                pct = int(min(20, merged_bytes * 20 / total_bytes))
                                # 进度按百分比变化写，避免 GB 级分卷上频繁加锁与刷日志。
                                if pct != last_pct:
                                    last_pct = pct
                                    _yz_core._job_progress(job, pct)
            _yz_core._job_append(job, "tempfiles", tmp)
            # 临时归档可能落在用户解压目录，崩溃时 job["tempfiles"] 随进程消失、
            # 故登记 journal，启动清扫按 mtime 兜底清理。
            _yz_vault._temp_journal_add(tmp)
            _yz_http_helpers.log("合并 %d 个分卷到临时归档（位于 %s）" % (len(parts), parent))
            keep_held = True
            return tmp
        except OSError as exc:
            last_err = exc
            if tmp is not None:
                _yz_vault._unlink_quiet(tmp)
                tmp = None
            # 该候选只读/无权限/空间不足，换下一个候选再试。
            continue
        except Exception:
            # 取消或其他写失败：删除本次半成的临时文件再抛出。
            if tmp is not None:
                _yz_vault._unlink_quiet(tmp)
            raise
        finally:
            if reserve:
                _yz_acl._release_space(reserve)
            if keep_held:
                # 合并后的临时归档在删除前继续占用磁盘预算，避免各分支的空间检查漏算它。
                _yz_acl._hold_space(tmp, total_bytes or merged_bytes)
    raise _yz_extract.ExtractLimitExceeded(
        "合并分卷失败：目标目录、分卷所在目录和系统临时目录空间都不足或不可写（系统提示 %s）。"
        "请先清理磁盘或更换输出目录后重试。" % (last_err or "无法创建临时文件")) from None

def _looks_like_split_failure(path, out):
    """判断 7-Zip 的失败输出是否像「找不到后续分卷」。"""
    if not split_volume_parts(path):
        return False
    lowered = (out or "").lower()
    return any(s in lowered for s in (
        "cannot open the file as", "can not open file as", "unexpected end of archive",
        "is not archive", "no such file", "can not open", "cannot open",
    ))



# 带 EXE 启动段的自解压 RAR：标志常在 0x40000 附近，做一次有界扫描。
RAR_SIGNATURES = (b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00")
RAR_PREFIX_SCAN_LIMIT = 4 * 1024 * 1024


def rar_prefix_offset(path):
    """返回 EXE 前缀之后 RAR 标志的偏移；开头就是 RAR 返回 0。"""
    return _cached_prefix_offset(path, _yz_core._RAR_PREFIX_CACHE, _yz_core._RAR_PREFIX_CACHE_MAX,
                                 _rar_prefix_offset_uncached)

def _rar_prefix_offset_uncached(path):
    """真正执行 RAR 前缀扫描（无缓存版本）。"""
    try:
        size = os.path.getsize(path)
        # 只读前 4 MiB 分块滑动查找，避免大文件整个读进内存。
        return _find_prefix_offset(path, RAR_SIGNATURES, min(size, RAR_PREFIX_SCAN_LIMIT))
    except OSError:
        return -1

# 7-Zip 的 ZIP 处理器只接受不超过 8 MiB 的归档起始偏移（实测 8 MiB 可读、+1 字节失败）。
# 更大的媒体前缀改用通配扫描模式（-t*:s{上限}b），上限留出一段余量覆盖已定位的起点。
ZIP_NATIVE_PREFIX_LIMIT = 8 * 1024 * 1024
ZIP_PREFIX_SCAN_MARGIN = 1024 * 1024


def sfx_archive_path(path, job):
    """统一处理 7z/ZIP/RAR 自解压包：返回 7-Zip 可识别的归档路径和类型，不复制整包。"""
    fmt = _yz_format.detect_format(path)
    if fmt == "7z" and _yz_format._head_bytes(path, len(_yz_format.SEVENZ_SIGNATURE)) != _yz_format.SEVENZ_SIGNATURE:
        # 显式选择内层 7z，避免 PE 资源被列作成员。扫描上限与探测保持一致。
        return path, "7z:s%d" % _yz_format.SEVENZ_PREFIX_LIMIT
    if fmt == "zip":
        offset = zip_prefix_offset(path)
        if offset > ZIP_NATIVE_PREFIX_LIMIT:
            # -tzip 直接打开会报 Is not archive；媒体前缀超过 8 MiB 时用通配模式扫描。
            try:
                size = os.path.getsize(path)
            except OSError:
                size = offset + ZIP_PREFIX_SCAN_MARGIN
            return path, "*:s%db" % min(size, offset + ZIP_PREFIX_SCAN_MARGIN)
        if offset > 0:
            return path, "zip"
        return path, ""
    if fmt in ("rar", "rar5"):
        offset = rar_prefix_offset(path)
        if offset > 0:
            # 直读原包 + 强制类型，不生成临时副本。
            return path, fmt
        return path, ""
    return path, ""

def detect_mislabeled(path):
    """扩展名与真实格式不符时返回可展示的提示；带前缀的有效 ZIP 不算不符。"""
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    archive_exts = {
        "zip", "7z", "rar", "rar5", "tar", "gz", "tgz", "bz2", "tbz2", "tbz",
        "xz", "txz", "zst", "tzst", "lzma", "lz", "arj", "cab", "iso", "wim",
        "ar", "deb", "rpm", "cpio", "jar", "apk", "xpi", "whl", "epub",
    }
    if ext not in archive_exts:
        return ""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except Exception:
        return ""
    # 已确认的归档可能带媒体等前缀。
    if _yz_format.detect_format(path):
        return ""
    # 偏移 4 处的 ftyp = ISO BMFF（MP4/M4V/MOV/HEIC）。不是归档。
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12].decode("ascii", "replace").strip()
        label = {"isom": "MP4 视频", "mp41": "MP4 视频", "mp42": "MP4 视频",
                 "qt  ": "MOV 视频", "heic": "HEIC 图片"}.get(brand, "视频/媒体文件")
        return "这个文件其实是 %s（扩展名是 .%s，但内容是 %s 格式），不是压缩包，无法解压。" % (
            label, ext, brand or "MP4")
    magic_labels = [
        (b"\x89PNG\r\n\x1a\n", "PNG 图片"),
        (b"\xff\xd8\xff", "JPEG 图片"),
        (b"%PDF", "PDF 文档"),
    ]
    for sig, label in magic_labels:
        if head.startswith(sig) and label:
            return "这个文件其实是 %s（扩展名是 .%s），不是压缩包，无法解压。" % (label, ext)
    return ""
