# —— 职责：分卷与流：分卷读取、ZIP 流式打开、SFX 与前缀探测 ——
def zip_prefix_offset(path):
    """返回 ZIP 在文件中的起始偏移；按 (大小, mtime) 缓存，避免同一文件反复读尾部。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _CACHE_LOCK:
            found, hit = _lru_get(_ZIP_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    offset = _zip_prefix_offset_uncached(path)
    if key is not None:
        with _CACHE_LOCK:
            found, hit = _lru_get(_ZIP_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
            _lru_put(_ZIP_PREFIX_CACHE, path, (key, offset), _ZIP_PREFIX_CACHE_MAX)
    return offset

def _zip_prefix_offset_uncached(path):
    """真正执行 ZIP 前缀探测（无缓存版本）。"""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            if size < 22:
                return -1
            # 第一优先：从 EOCD 反推 ZIP 起点，能精确定位长前缀或自解压包。
            tail = min(size, 65557)  # 64 KiB + EOCD 大小
            f.seek(size - tail)
            data = f.read()
            idx = data.rfind(b"PK\x05\x06")
            if idx >= 0 and idx + 22 <= len(data):
                eocd_abs = size - tail + idx
                cd_size, cd_off = struct.unpack_from("<II", data, idx + 12)
                if cd_size != 0xFFFFFFFF and cd_off != 0xFFFFFFFF:  # ZIP64 另走回退
                    prefix = eocd_abs - cd_size - cd_off
                    if 0 <= prefix < size:
                        f.seek(prefix)
                        if f.read(4) in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                            return prefix
            # 回退：MP4/MOV/HEIC 等 ISO BMFF 头伪装（如 .mp4 实为 ZIP）。
            # 这类文件把 ZIP 藏在伪造的 ftyp/free box 之后，EOCD 的偏移
            # 也可能被改写，EOCD 反推会失败；此时从头部有界扫描 PK 本地头。
            # 先确认尾部确有 EOCD，避免普通 MP4 里的偶然 PK 字节被误判成 ZIP。
            f.seek(0)
            head = f.read(64)
            if len(head) >= 12 and head[4:8] == b"ftyp" and b"PK\x05\x06" in data:
                # 从头重新扫描：上面读 head 已把指针推到偏移 64，
                # 不重置会错过紧随 ftyp/free 之后的 PK 本地头。
                f.seek(0)
                limit = min(size, MP4_ZIP_SCAN_LIMIT)
                block = 1024 * 1024
                overlap = 3
                prev_tail = b""
                pos = 0
                while pos < limit:
                    chunk = f.read(min(block, limit - pos))
                    if not chunk:
                        break
                    data2 = prev_tail + chunk
                    base = pos - len(prev_tail)
                    hit = data2.find(b"PK\x03\x04")
                    if hit < 0:
                        hit = data2.find(b"PK\x05\x06")
                    if hit < 0:
                        hit = data2.find(b"PK\x07\x08")
                    if hit >= 0:
                        return base + hit
                    prev_tail = data2[-overlap:]
                    pos += len(chunk)
        return -1
    except Exception:
        return -1

def split_volume_parts(path):
    """返回 .001/.002… 分卷的有序路径；非数字分卷返回 None，缺号抛错。"""
    if not re.search(r"\.\d{3}$", path):
        return None
    base = path[:-4]                      # 去掉末尾的 .001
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
    """把 .001/.002… 数字分卷当成一个连续可读的文件对象，供 zipfile 直接读。

    只保留一个打开的分卷句柄，seek 时按各卷长度换算偏移，不产生任何磁盘中转。
    """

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
    """把「分卷 / 单文件」统一成一个可 seek 的文件对象。

    数字分卷用 SplitReader 顺序读（ZipFile 只需要 seek/read/tell），
    普通文件直接打开——两者对 zipfile 而言完全等价，因此上层不必分支。
    分卷不合并也能读（中央目录可能在末卷），Python 侧不再拼 GB 级临时包。
    """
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
    """打开 ZIP，同时给出底层可 seek 的文件对象。

    分卷与单文件在这里已经归一，是全项目**唯一**构造 zipfile.ZipFile 的地方；
    AES 自行解析局部头需要底层文件对象，所以它返回 (zf, src)。
    """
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
    """清理 -so 占位名：/dev/null 是设备节点，绝不能删（root 下会真删掉）。"""
    if not dummy or os.path.realpath(dummy) == os.path.realpath(os.devnull):
        return
    _unlink_quiet(dummy)


def materialize_split_archive(path, job, preferred_dir=None):
    """把数字分卷按序拼成临时归档，绕开 7-Zip 的续卷查找；临时文件由任务结束时清理。

    临时归档可达数 GiB，必须放到有足够空间的位置。优先用 preferred_dir
    （解压目标盘所在目录）：目标盘既然容得下解压结果，就必然容得下压缩的分卷
    归档。其次是分卷所在目录，最后才回退系统临时目录（NAS 上常是容量很小的
    tmpfs）。任一候选只读/无权限/空间不足都自动换下一个，全部失败才报错。
    """
    parts = split_volume_parts(path)
    if not parts:
        return path
    # 合并阶段也报告进度：按已拷贝字节 / 全部分卷总字节写 job["progress"]（0→20%）。
    # 解压阶段从 20% 起，run7z 的百分比映射覆盖 20-100。
    try:
        total_bytes = sum(os.path.getsize(p) for p in parts)
    except OSError:
        total_bytes = 0
    merged_bytes = 0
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
        try:
            parent = directory if directory is not None else tempfile.gettempdir()
            fd, tmp = tempfile.mkstemp(prefix="YuZip-split-", suffix=ext, dir=parent)
            os.close(fd)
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
                                _job_progress(job, int(min(20, merged_bytes * 20 / total_bytes)))
            _job_append(job, "tempfiles", tmp)
            # 临时归档可能落在用户解压目录（preferred_dir=dest），进程崩溃时
            # job["tempfiles"] 随进程消失，启动清扫只扫系统临时目录 + journal。
            # 登记到 journal，确保崩溃遗留也能在下次启动按 mtime 清理。
            _temp_journal_add(tmp)
            log("合并 %d 个分卷到临时归档（位于 %s）" % (len(parts), parent))
            return tmp
        except OSError as exc:
            last_err = exc
            if tmp is not None:
                _unlink_quiet(tmp)
                tmp = None
            # 该候选只读/无权限/空间不足，换下一个候选再试。
            continue
        except Exception:
            # 取消或其他写失败：删除本次半成的临时文件再抛出。
            if tmp is not None:
                _unlink_quiet(tmp)
            raise
    raise ExtractLimitExceeded(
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
    """返回 EXE 前缀之后 RAR 标志的偏移；文件开头就是 RAR 时返回 0。按 (大小, mtime) 缓存。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _CACHE_LOCK:
            found, hit = _lru_get(_RAR_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    offset = _rar_prefix_offset_uncached(path)
    if key is not None:
        with _CACHE_LOCK:
            # 双重检查：并发探测同一路径时只写一次，避免淘汰互相覆盖。
            found, hit = _lru_get(_RAR_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
            _lru_put(_RAR_PREFIX_CACHE, path, (key, offset), _RAR_PREFIX_CACHE_MAX)
    return offset

def _rar_prefix_offset_uncached(path):
    """真正执行 RAR 前缀扫描（无缓存版本）。"""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(min(size, 64))
            if head.startswith(RAR_SIGNATURES):
                return 0
            # 回到文件开头重扫，保证偏移从 0 算起。
            f.seek(0)
            # 只读前 4 MiB 分块滑动查找，避免大文件整个读进内存。
            limit = min(size, RAR_PREFIX_SCAN_LIMIT)
            block = 1024 * 1024
            overlap = max(len(sig) for sig in RAR_SIGNATURES) - 1
            prev_tail = b""
            pos = 0
            while pos < limit:
                chunk = f.read(min(block, limit - pos))
                if not chunk:
                    break
                data = prev_tail + chunk
                base = pos - len(prev_tail)
                # 4.x 与 5.x 签名长度不同，取所有签名里最靠前的命中，
                # 否则可能定位到一个靠后的假偏移。
                hits = [base + data.find(sig) for sig in RAR_SIGNATURES if data.find(sig) >= 0]
                if hits:
                    return min(hits)
                prev_tail = data[-overlap:]
                pos += len(chunk)
    except OSError:
        pass
    return -1

def sfx_archive_path(path, job):
    """统一处理 7z / ZIP / RAR 自解压包：返回 7-Zip 能直接识别的归档路径和类型。

    带前缀的伪装包（自解压头、伪装成 MP4 等）直接读原文件：7-Zip 会自行补偿
    归档内部偏移，配合强制类型 -t zip/-t rar/-t rar5 即可识别，无需复制整包剥前缀。
    探测只用于确认格式，强制类型经 forced_type 传到列表守卫与解压命令。
    """
    fmt = detect_format(path)
    if fmt == "7z" and _head_bytes(path, len(SEVENZ_SIGNATURE)) != SEVENZ_SIGNATURE:
        # 显式选择内层 7z，避免 PE 资源被列作成员。扫描上限与探测保持一致。
        return path, "7z:s%d" % SEVENZ_PREFIX_LIMIT
    if fmt == "zip":
        if zip_prefix_offset(path) > 0:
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
    if detect_format(path):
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

