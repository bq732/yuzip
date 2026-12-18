"""真实格式检测 / 无后缀 / SFX 前缀 ZIP（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# 真实格式检测 / 无后缀文件
# 无后缀靠魔数嗅探真实格式，列出/解压仍可用。
for _src, _dst in (('a.7z', 'BARE7Z'), ('a.zip', 'BAREZIP'),
                   ('a.tar.gz', 'BARETARGZ'), ('a.zip', 'weird.bin')):
    shutil.copyfile(ROOT + '/' + _src, ROOT + '/' + _dst)
check("detect 7z by magic", lambda: server.detect_format(ROOT + '/BARE7Z') == "7z")
check("detect zip by magic", lambda: server.detect_format(ROOT + '/BAREZIP') == "zip")
check("detect tar.gz by magic", lambda: server.detect_format(ROOT + '/BARETARGZ') == "tar.gz")
check("detect renamed zip", lambda: server.detect_format(ROOT + '/weird.bin') == "zip")
check("bare 7z lists", lambda: server.do_list(job(), {"path": ROOT + '/BARE7Z'})["count"] > 0)
def _bare_targz():
    r = server.do_list(job(), {"path": ROOT + '/BARETARGZ'})
    # 没有魔数检测时只会得到一个 a.tar 条目。
    return any(e["Path"].endswith("a.txt") for e in r["entries"]) and r["format"] == "tar.gz"
check("bare tar.gz expands to members", _bare_targz)
def _bare_extract():
    d = fresh_dir(ROOT + '/out_bare')
    r = server.do_extract(job(), {"path": ROOT + '/BAREZIP', "dest": d})
    assert r["dest"] == os.path.realpath(d + '/src'), '应直接用顶层文件夹 src: %r' % r["dest"]
    return os.path.exists(r["dest"] + '/a.txt')
check("bare zip extracts", _bare_extract)


# SFX / 带前缀的 ZIP
# 大前缀（如 MP4）后的 ZIP：7-Zip 认不出，前缀扫描须能列出并解压。
def _make_sfx_zip():
    with open(ROOT + "/a.zip", "rb") as f:
        zdata = f.read()
    prefix = b"\x00\x00\x00\x18ftypisom" + b"X" * (1024 * 1024) # 1 MiB 伪 MP4 头
    p = write_file(ROOT + "/sfx.zip", prefix + zdata, 'wb')
    return p, len(prefix)

SFX_PATH, SFX_PREFIX = _make_sfx_zip()
check("sfx zip prefix detected", lambda: server.zip_prefix_offset(SFX_PATH) == SFX_PREFIX)
check("sfx zip not mislabeled", lambda: server.detect_mislabeled(SFX_PATH) == "")
check("sfx zip lists", lambda: sorted(e["Path"] for e in server.do_list(job(), {"path": SFX_PATH})["entries"]) == sorted(["src", "src/a.txt", "src/sub", "src/sub/b.txt", "src/sub/pic.bin", "src/中文 名称.txt"]))
def _sfx_extract():
    d = fresh_dir(ROOT + "/out_sfx")
    r = server.do_extract(job(), {"path": SFX_PATH, "dest": d})
    assert r["dest"] == os.path.realpath(d + "/src"), '应直接用顶层文件夹 src: %r' % r["dest"]
    return sorted(os.listdir(r["dest"])) == ["a.txt", "sub", "中文 名称.txt"]
check("sfx zip extracts", _sfx_extract)


# 伪 ftyp/free box 后藏真 ZIP；EOCD 反推可能失效，靠「ftyp + 头部 PK」回退识别。
import struct as _struct
def _make_mp4_disguised_zip(break_eocd=False):
    with open(ROOT + "/a.zip", "rb") as f:
        zdata = bytearray(f.read())
    if break_eocd:
        # 把 cd_size/cd_off 设为 ZIP64 哨兵强制 EOCD 反推失败，单独验证回退分支。
        eocd = zdata.rfind(b"PK\x05\x06")
        _struct.pack_into("<II", zdata, eocd + 12, 0xFFFFFFFF, 0xFFFFFFFF)
    # 32 字节 ftyp box + 8 字节 free 头（声明 60 字节却直接接 ZIP，是伪装破绽）。
    prefix = (_struct.pack(">I", 32) + b"ftypisom" + _struct.pack(">I", 0x200)
              + b"isomiso2avc1mp41" + _struct.pack(">I", 60) + b"free")
    name = "disguised_broken.mp4" if break_eocd else "disguised.mp4"
    p = write_file(ROOT + "/" + name, bytes(prefix) + bytes(zdata), 'wb')
    return p, len(prefix)

DISGUISED_PATH, DISGUISED_PREFIX = _make_mp4_disguised_zip()
BROKEN_PATH, BROKEN_PREFIX = _make_mp4_disguised_zip(True)
check("mp4-disguised zip offset", lambda: server.zip_prefix_offset(DISGUISED_PATH) == DISGUISED_PREFIX)
check("mp4-disguised zip detected", lambda: server.detect_format(DISGUISED_PATH) == "zip")
check("mp4-disguised zip lists", lambda: sorted(e["Path"] for e in server.do_list(job(), {"path": DISGUISED_PATH})["entries"]) == sorted(["src", "src/a.txt", "src/sub", "src/sub/b.txt", "src/sub/pic.bin", "src/中文 名称.txt"]))
def _disguised_extract():
    d = fresh_dir(ROOT + "/out_disguised")
    r = server.do_extract(job(), {"path": DISGUISED_PATH, "dest": d})
    assert r["dest"] == os.path.realpath(d + "/src"), '应直接用顶层文件夹 src: %r' % r["dest"]
    return sorted(os.listdir(r["dest"])) == ["a.txt", "sub", "中文 名称.txt"]
check("mp4-disguised zip extracts", _disguised_extract)
# 回退分支：EOCD 反推失效时仍靠 ftyp + 头部 PK 识别为 ZIP。
def _broken_eocd_offset():
    got = server.zip_prefix_offset(BROKEN_PATH)
    assert got == BROKEN_PREFIX, '回退应定位到偏移 %d，实际 %d' % (BROKEN_PREFIX, got)
    return got
check("mp4-disguised broken-eocd offset", _broken_eocd_offset)
check("mp4-disguised broken-eocd detected", lambda: server.detect_format(BROKEN_PATH) == "zip")
# 真 MP4（无 ZIP EOCD）不得误判为压缩包。
def _plain_mp4():
    head = (_struct.pack(">I", 32) + b"ftypisom" + _struct.pack(">I", 0x200)
            + b"isomiso2avc1mp41" + b"\x00" * 4096)
    p = write_file(ROOT + "/plain.mp4", head, 'wb')
    assert server.zip_prefix_offset(p) == -1, '真 MP4 不应识别出 ZIP 前缀'
    assert server.detect_format(p) == '', '真 MP4 不应被识别为压缩包'
    return '真 MP4 不误判为 ZIP'
check("plain mp4 not detected as zip", _plain_mp4)


# 大前缀 + ZIP64 结束记录：真实隐写包常在几百 MB 媒体数据后追加 ZIP64 归档。
# EOCD 的目录偏移可能是 ZIP64 哨兵，也可能仅条目计数溢出，目录偏移仍为 32 位值；
# 旧逻辑要么直接跳 ZIP64，要么把 EOCD 当作目录末尾反推，结果错开 ZIP64 记录长度。
def _zip64_blobs():
    import io as _io, zipfile as _zipfile
    limit = _zipfile.ZIP_FILECOUNT_LIMIT
    _zipfile.ZIP_FILECOUNT_LIMIT = 0  # 小归档也写出 ZIP64 EOCD 与 locator
    try:
        buf = _io.BytesIO()
        with _zipfile.ZipFile(buf, "w", _zipfile.ZIP_STORED) as z:
            z.writestr("src/a.txt", b"zip64 prefix payload")
        classic = buf.getvalue()
    finally:
        _zipfile.ZIP_FILECOUNT_LIMIT = limit
    sentinel = bytearray(classic)
    e = sentinel.rfind(b"PK\x05\x06")
    _struct.pack_into("<II", sentinel, e + 12, 0xFFFFFFFF, 0xFFFFFFFF)
    return classic, bytes(sentinel)

def _make_prefixed_zip64():
    classic, sentinel = _zip64_blobs()
    # 前缀超过 MP4 头部回退扫描上限（16 MiB），迫使走 EOCD 反推。
    prefix = (_struct.pack(">I", 32) + b"ftypisom" + _struct.pack(">I", 0x200)
              + b"isomiso2avc1mp41" + _struct.pack(">I", 8) + b"free")
    prefix += b"V" * (server.MP4_ZIP_SCAN_LIMIT + 4096 - len(prefix))
    p = write_file(ROOT + "/prefixed_zip64.mp4", prefix + classic, "wb")
    q = write_file(ROOT + "/prefixed_zip64_sentinel.mp4", prefix + sentinel, "wb")
    return p, q, len(prefix)

Z64_PATH, Z64_SENTINEL_PATH, Z64_PREFIX = _make_prefixed_zip64()
check("prefixed zip64 offset", lambda: server.zip_prefix_offset(Z64_PATH) == Z64_PREFIX)
check("prefixed zip64 sentinel offset", lambda: server.zip_prefix_offset(Z64_SENTINEL_PATH) == Z64_PREFIX)
check("prefixed zip64 detected", lambda: server.detect_format(Z64_PATH) == "zip")
check("prefixed zip64 sentinel detected", lambda: server.detect_format(Z64_SENTINEL_PATH) == "zip")
check("prefixed zip64 lists", lambda: any(
    e["Path"].endswith("a.txt") for e in server.do_list(job(), {"path": Z64_SENTINEL_PATH})["entries"]))
def _prefixed_zip64_extract():
    d = fresh_dir(ROOT + "/out_prefixed_zip64")
    r = server.do_extract(job(), {"path": Z64_SENTINEL_PATH, "dest": d})
    assert r["dest"] == os.path.realpath(d + "/src"), '应直接用顶层文件夹 src: %r' % r["dest"]
    return open(r["dest"] + "/a.txt", "rb").read() == b"zip64 prefix payload"
check("prefixed zip64 extracts", _prefixed_zip64_extract)
