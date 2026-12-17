# —— 职责：格式探测：tar/gzip/7z/zip 头部识别与回退 ——

import os
import struct
import zlib

from . import config as _yz_config

def _head_bytes(path, n=512):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""

def _tar_octal(raw):
    """解析 tar 头里的八进制字段（NUL/空格结尾），无效返回 None。"""
    raw = raw.split(b"\0", 1)[0].strip()
    if not raw:
        return 0
    try:
        return int(raw, 8)
    except ValueError:
        return None

def is_tar_header(header):
    """判断 512 字节是否为有效 tar 头（v7 无魔数，靠校验和与字段格式确认）。"""
    if len(header) < 512:
        return False
    if header[257:262] == b"ustar":
        return True
    stored = _tar_octal(header[148:156])
    size = _tar_octal(header[124:136])
    if stored is None or size is None or size < 0:
        return False
    name = header[0:100].split(b"\0", 1)[0]
    if not name or any(b < 0x20 for b in name):
        return False
    # typeflag：'\0' 与 '0'~'7' 为普通项，GNU/PAX 扩展头也合法。
    if header[156] not in (0, 48, 49, 50, 51, 52, 53, 54, 55, 76, 75, 120, 103):
        return False
    # tar 校验和：校验和字段按空格算，无符号/带符号求和都要比。
    with_space = header[:148] + b" " * 8 + header[156:]
    unsigned = sum(with_space)
    signed = sum(b - 256 if b >= 128 else b for b in with_space)
    return stored == unsigned or stored == signed

def is_gzip_tar(path):
    """gzip/bzip2/xz 流解压后是 tar 时为 True；只解前 512 字节。"""
    # 必须读满 6 字节，xz 魔数就是 6 字节。
    head = _head_bytes(path, 6)
    if head[:2] == b"\x1f\x8b":
        import gzip
        opener = gzip.open
    elif head[:3] == b"BZh":
        import bz2
        opener = bz2.open
    elif head[:6] == b"\xfd7zXZ\x00":
        import lzma
        opener = lzma.open
    else:
        return ""
    try:
        with opener(path, "rb") as f:
            inner = f.read(512)
    except Exception:
        return ""
    return "tar" if is_tar_header(inner) else ""

def detect_format(path):
    """按魔数（不看扩展名）返回规范化格式标签，未知返回空串；结果按 (大小, mtime) 缓存。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _yz_config._CACHE_LOCK:
            found, hit = _yz_core._lru_get(_yz_core._FORMAT_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    fmt = _detect_format_uncached(path)
    if key is not None:
        with _yz_config._CACHE_LOCK:
            # 双重检查：并发探测同一路径时只写一次，避免淘汰互相覆盖。
            found, hit = _yz_core._lru_get(_yz_core._FORMAT_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
            _yz_core._lru_put(_yz_core._FORMAT_CACHE, path, (key, fmt), _yz_core._FORMAT_CACHE_MAX)
    return fmt

# 魔数认不出时的后缀兜底；复合后缀在前（.tar.gz 先于 .gz）。
SUFFIX_FORMATS = (
    (".tar.gz", "tar.gz"), (".tar.bz2", "tar.bz2"), (".tar.xz", "tar.xz"),
    (".tar.zst", "tar.zst"), (".tgz", "tar.gz"), (".tbz2", "tar.bz2"),
    (".txz", "tar.xz"), (".tzst", "tar.zst"),
    (".zip", "zip"), (".jar", "zip"), (".apk", "zip"), (".docx", "zip"),
    (".xlsx", "zip"), (".pptx", "zip"), (".odt", "zip"), (".ods", "zip"),
    (".odp", "zip"), (".epub", "zip"), (".whl", "zip"),
    (".7z", "7z"), (".rar", "rar"), (".tar", "tar"),
    (".gz", "gzip"), (".bz2", "bzip2"), (".xz", "xz"),
    (".zst", "zstd"), (".zstd", "zstd"), (".cab", "cab"), (".iso", "iso"),
    (".arj", "arj"), (".lzh", "lzh"), (".lha", "lzh"), (".lzma", "lzma"),
    (".wim", "wim"), (".deb", "deb"), (".rpm", "rpm"), (".cpio", "cpio"),
    (".xar", "xar"), (".chm", "chm"), (".hfs", "hfs"), (".dmg", "dmg"),
)

def _strip_volume_suffix(path):
    """name.7z.001 → name.7z：只剥 3 位数字分卷尾缀（避免误伤 .mp4），首卷魔数读不满时靠内层真后缀兜底识别。"""
    if len(path) >= 4 and path[-4] == "." and path[-3:].isdigit():
        return path[:-4]
    return path

def format_from_suffix(path):
    """魔数识别失败时按扩展名推断压缩包类型，认不出返回空串；分卷按剥掉尾缀后的内层后缀判断（.7z.001 → 7z）。"""
    lower = _strip_volume_suffix(path.lower())
    for suffix, fmt in SUFFIX_FORMATS:
        if lower.endswith(suffix):
            return fmt
    return ""

def detect_with_fallback(path):
    """返回 (格式, 是否由后缀推断)：魔数优先，失败时按后缀兜底，都没有则格式为空。"""
    fmt = detect_format(path)
    if fmt:
        return fmt, False
    suffix_fmt = format_from_suffix(path)
    if suffix_fmt:
        return suffix_fmt, True
    return "", False

def sevenz_type_for(fmt):
    """把内部格式标签换成 7-Zip 的 -t 参数值；复合 tar 流取其外层压缩器。"""
    return {
        "tar.gz": "gzip", "tar.bz2": "bzip2", "tar.xz": "xz", "tar.zst": "zstd",
        "gzip": "gzip", "bzip2": "bzip2", "xz": "xz", "zstd": "zstd",
        "zip": "zip", "7z": "7z", "rar": "rar", "rar5": "rar",
        "tar": "tar", "cab": "cab", "iso": "iso",
        "arj": "arj", "lzh": "lzh", "lzma": "lzma", "wim": "wim",
        "deb": "deb", "rpm": "rpm", "cpio": "cpio", "xar": "xar",
        "chm": "chm", "hfs": "hfs", "dmg": "dmg",
    }.get(fmt, "")

SEVENZ_SIGNATURE = b"7z\xbc\xaf\x27\x1c"
SEVENZ_PREFIX_LIMIT = 16 * 1024 * 1024

def _has_prefixed_7z(path):
    """分块查找自解压头后的 7z。校验 Start Header CRC，跳过外壳代码里的签名常量。"""
    try:
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            remaining = min(size, SEVENZ_PREFIX_LIMIT + 32)
            tail = b""
            while remaining:
                chunk = f.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                data = tail + chunk
                start = data.find(SEVENZ_SIGNATURE)
                while 0 <= start <= len(data) - 32:
                    crc, offset, length = struct.unpack_from("<IQQ", data, start + 8)
                    end = f.tell() - len(data) + start + 32
                    if (data[start + 6] == 0 and end + offset + length <= size
                            and crc == zlib.crc32(data[start + 12:start + 32])):
                        return True
                    start = data.find(SEVENZ_SIGNATURE, start + 1)
                tail = data[-31:]
    except OSError:
        pass
    return False

def _detect_format_uncached(path):
    """真正执行魔数嗅探（无缓存）：先做 O(1) 头部判断，带前缀的自解压/伪装包才落到读尾部或扫描前缀，避免每个文件都付这份代价。"""
    head = _head_bytes(path, 512)
    if not head:
        return ""
    if head.startswith(SEVENZ_SIGNATURE):
        return "7z"
    # 开头就是 RAR 标志的普通包，头部即可区分 4.x / 5.x。
    if head.startswith((b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00")):
        return "rar5" if head.startswith(b"Rar!\x1a\x07\x01") else "rar"
    # 开头是 PK 本地头的普通 ZIP 直接认定，无需反推 EOCD。
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if is_tar_header(head):
        return "tar"
    if head[:2] == b"\x1f\x8b":
        return "tar.gz" if is_gzip_tar(path) == "tar" else "gzip"
    if head[:3] == b"BZh":
        return "tar.bz2" if is_gzip_tar(path) == "tar" else "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "tar.xz" if is_gzip_tar(path) == "tar" else "xz"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if head.startswith(b"MSCF"):
        return "cab"
    # 头部魔数认不出：先认 ZIP 与光盘镜像，再扫描 EXE 外壳后的 7z/RAR，避免命中镜像里的文件；ZIP 前面拼多长的前缀仍是 ZIP（见 zip_prefix_offset）。
    if _yz_splitstream.zip_prefix_offset(path) >= 0:
        return "zip"
    try:
        with open(path, "rb") as f:
            f.seek(32769)
            if f.read(5) == b"CD001":
                return "iso"
    except Exception:
        pass
    if _has_prefixed_7z(path):
        return "7z"
    rar_offset = _yz_splitstream.rar_prefix_offset(path)
    if rar_offset >= 0:
        with open(path, "rb") as f:
            f.seek(rar_offset)
            sig = f.read(8)
        return "rar5" if sig.startswith(b"Rar!\x1a\x07\x01") else "rar"
    return ""

def is_zip(path):
    """当文件根据魔数或已知的容器后缀判定为 ZIP 时为 True。"""
    return detect_with_fallback(path)[0] == "zip"

TAR_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz")
TAR_STREAMS = {"gz": "gzip", "bz2": "bzip2", "xz": "xz", "zst": "zstd", "zstd": "zstd"}

def tar_wrapper(path):
    """path 是 tar.gz 等单流文件时返回内层压缩器名：需展开两层才能列出/解压。"""
    fmt = detect_format(path)
    if fmt in ("tar.gz", "tar.bz2", "tar.xz"):
        return sevenz_type_for(fmt)
    lower = path.lower()
    # zstd 的内层 tar 仍需靠后缀判断；其他已确认类型不受误导后缀影响。
    if fmt == "zstd":
        return "zstd" if lower.endswith((".tar.zst", ".tzst")) else None
    if fmt or not lower.endswith(TAR_SUFFIXES):
        return None
    if lower.endswith((".tgz",)):
        return "gzip"
    if lower.endswith((".tbz2",)):
        return "bzip2"
    if lower.endswith((".txz",)):
        return "xz"
    tail = lower.rsplit(".", 1)[-1]
    return TAR_STREAMS.get(tail)

