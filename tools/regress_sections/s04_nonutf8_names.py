"""非 UTF-8 文件名（7z / tar）（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# 非 UTF-8 文件名处理（7z / tar）
# 中文 Windows 包名是 GBK 字节，7-Zip 以原始字节/代理转义传出：7z 用 base64 内嵌，tar 手工构造（固定 512 字节块）。
import base64 as _b64

LEGACY_7Z_B64 = (
    "N3q8ryccAAQC7cknbQAAAAAAAAAgAAAAAAAAAPSMS78BAARoZWxsbwAAAIEzB64P4OxyY2LTejR4"
    "Zaj6VcxzqN/ldRyFArIRLz7VkSQsEpARbOyo4zN1L3uMnpB7gbDDR4ml3csqvBzh27T+B4AHouWz"
    "rZIGP5VDqtfonYMcmS2pI7+Dcf0oFVaAywAAFwYJAQlkAAcLAQABIwMBAQVdABAAAAx2CgFNIjJkAAA="
)
L7Z = write_file(ROOT + "/gbk7.7z", _b64.b64decode(LEGACY_7Z_B64), 'wb')

def _tar_header(name_bytes, size, mode=0o644):
    h = bytearray(512)
    h[0:len(name_bytes)] = name_bytes
    h[100:108] = ("%07o\0" % mode).encode()
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = ("%011o\0" % size).encode()
    h[136:148] = b"00000000000\0"
    h[148:156] = b"        " # 校验和稍后填
    h[156:157] = b"0" # 普通文件
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    checksum = sum(h)
    h[148:156] = ("%06o\0 " % checksum).encode()
    return bytes(h)

def _mk_legacy_tar(path):
    payload = b"legacy\n"
    write_file(path, _tar_header("d/中文文件.txt".encode("gbk"), len(payload)) +
               payload + b"\0" * ((-len(payload)) % 512) + b"\0" * 1024, 'wb')

LTAR = ROOT + "/gbk7.tar"
_mk_legacy_tar(LTAR)

def _legacy_bytes_roundtrip():
    raw = b"d/\xd6\xd0\xce\xc4\xce\xc4\xbc\xfe.txt"
    escaped = server.pua_escape(raw.decode("utf-8", "surrogateescape"))
    assert server.name_to_bytes(escaped) == raw, server.name_to_bytes(escaped).hex()
    return escaped.encode("unicode_escape")
check("raw byte name roundtrip (C4BC is valid UTF-8 trap)", _legacy_bytes_roundtrip)

def _legacy_guess():
    d = server.do_list(job(), {"path": L7Z})
    assert d["guessedCodepage"] == "gbk", (d["guessedCodepage"], d["codepage"])
    bad = [e for e in d["entries"] if e["Garbled"]]
    assert bad, d["entries"]
    assert bad[0]["FixedPath"].endswith("中文文件.txt"), bad[0]["FixedPath"]
    return bad[0]["FixedPath"]
check("list non-UTF-8 7z guesses GBK and repairs", _legacy_guess)

def _legacy_extract_full():
    dest = fresh_dir(ROOT + "/legacy_full")
    r = server.do_extract(job(), {"path": L7Z, "dest": dest})
    assert os.path.isfile(os.path.join(os.fsencode(dest), b"d", "中文文件.txt".encode("utf-8"))), \
        list(os.walk(os.fsencode(dest)))
    assert r.get("renamed") == 1, r
    return r["filenameEncoding"]
check("full extract renames non-UTF-8 7z member", _legacy_extract_full)

def _legacy_extract_member():
    d = server.do_list(job(), {"path": L7Z})
    key = [e["Path"] for e in d["entries"] if not e["Attributes"].startswith("D")][0]
    dest = fresh_dir(ROOT + "/legacy_member")
    r = server.do_extract(job(), {"path": L7Z, "dest": dest, "members": [key],
                                  "codepage": d["codepage"]})
    assert os.path.isfile(os.path.join(os.fsencode(dest), b"d", "中文文件.txt".encode("utf-8"))), \
        list(os.walk(os.fsencode(dest)))
    return r.get("renamed")
check("member extract matches raw bytes and renames", _legacy_extract_member)

def _legacy_tar_full():
    dest = fresh_dir(ROOT + "/legacy_tar")
    r = server.do_extract(job(), {"path": LTAR, "dest": dest})
    assert os.path.isfile(os.path.join(os.fsencode(dest), b"d", "中文文件.txt".encode("utf-8"))), \
        list(os.walk(os.fsencode(dest)))
    return r.get("renamed")
check("full extract renames non-UTF-8 tar member", _legacy_tar_full)

def _clean_utf8_untouched():
    d = server.do_list(job(), {"path": ROOT + "/a.7z"})
    assert not any(e["Garbled"] for e in d["entries"]), d["entries"]
    assert not d["suggestCodepage"], d["guessedCodepage"]
    return d["count"]
check("clean UTF-8 archive needs no repair", _clean_utf8_untouched)

def _legacy_zip_cp437_names():
    """旧式 ZIP 成员名是原始 GBK 字节、无 UTF-8 标志；zipfile.writestr 写不出，须手工写本地头+数据+中央目录测 PUA 路径。"""
    import struct as _struct
    import binascii as _binascii
    path = ROOT + "/gbk_plain.zip"
    raw = "中文目录/中文文件.txt".encode("gbk")
    payload = b"hello"
    crc = _binascii.crc32(payload)
    # 本地文件头：版本 20、标志 0（无 UTF-8）、方法 0（存储）、名字为原始 GBK 字节。
    local = (_struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0,
                          crc, len(payload), len(payload), len(raw), 0)
             + raw + payload)
    # 中央目录头 + 结束记录。
    central = (_struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0,
                            crc, len(payload), len(payload), len(raw), 0, 0, 0, 0, 0, 0) + raw)
    end = _struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1,
                       len(central), len(local), 0)
    write_file(path, local + central + end, 'wb')
    d = server.do_list(job(), {"path": path})
    assert d["guessedCodepage"] == "gbk", (d["guessedCodepage"], d["entries"])
    assert d["codepage"] == "gbk", d["codepage"]
    e = d["entries"][0]
    assert e["Garbled"] is True, e
    assert e["FixedPath"] == "中文目录/中文文件.txt", e["FixedPath"]
    # 显式选 gbk 时同样修复（与自动猜测共用 fix_name）。
    e2 = server.do_list(job(), {"path": path, "codepage": "gbk"})["entries"][0]
    assert e2["FixedPath"] == "中文目录/中文文件.txt", e2["FixedPath"]
    return e["FixedPath"]
check("plain cp437 zip names guess GBK and repair", _legacy_zip_cp437_names)

def _wrong_codepage_extract():
    # 选错代码页仍能解压：成员过滤按原始字节；须验证解出的就是这个成员且内容正确。
    d = server.do_list(job(), {"path": L7Z, "codepage": "big5"})
    files_entries = [e for e in d["entries"] if not e["Attributes"].startswith("D")]
    assert len(files_entries) == 1, d["entries"]
    key = files_entries[0]["Path"]
    dest = fresh_dir(ROOT + "/legacy_wrongcp")
    r = server.do_extract(job(), {"path": L7Z, "dest": dest, "members": [key], "codepage": "big5"})
    files = [os.path.join(r, f) for r, _ds, fs in os.walk(os.fsencode(dest)) for f in fs]
    assert len(files) == 1, files
    # 解出的唯一文件必须是 d/中文文件.txt 的真实明文（hello）。
    with open(files[0], 'rb') as fh:
        assert fh.read() == b'hello', '选错成员或解出内容错误'
    assert positive(r.get('files', 0), '解压文件数') == 1
    return os.path.basename(files[0]).decode("utf-8", "replace")
check("wrong code page still extracts selected member", _wrong_codepage_extract)

# 审计修复回归（文件夹大小、残留清理）
def _folder_size_aggregation():
    # 文件夹 Size 须含所有后代，且不能吞同级文件夹文件（二分边界）。
    listing = (
        "Header\n----------\n\n"
        "Path = a/\nSize = 0\nAttributes = D\n\n"
        "Path = a/one.txt\nSize = 100\nAttributes = A\n\n"
        "Path = b/\nSize = 0\nAttributes = D\n\n"
        "Path = b/two.txt\nSize = 250\nAttributes = A\n\n"
    )
    es = server.parse_7z_listing(listing)
    by_path = {e["Path"]: e for e in es}
    assert by_path["a/"]["Size"] == 100, by_path["a/"]
    assert by_path["b/"]["Size"] == 250, by_path["b/"]
    return (by_path["a/"]["Size"], by_path["b/"]["Size"])
check("folder sizes aggregate without cross-folder bleed", _folder_size_aggregation)

def _drop_partial_preserves_existing():
    # 压缩失败不能删除用户之前就存在的分卷。
    out = ROOT + "/keep.7z"
    write_files([(os.path.join(ROOT, n), "original")
                 for n in ("keep.7z", "keep.7z.1", "keep.7z.2")])
    created = {"keep.7z", "keep.7z.1"} # 运行前快照
    write_file(os.path.join(ROOT, "keep.7z.3"), "new") # 本次新增
    server._drop_partial(out, created)
    assert os.path.isfile(ROOT + "/keep.7z"), "原有主文件被删除"
    assert os.path.isfile(ROOT + "/keep.7z.1"), "原有分卷被删除"
    assert not os.path.exists(ROOT + "/keep.7z.3"), "新分卷未被清理"
    return "preserved"
check("partial cleanup keeps pre-existing volumes", _drop_partial_preserves_existing)
