"""app/server.py 功能回归（无需 fnOS）：YUZIP_7Z=/path/to/7zz YUZIP_TMP=/tmp/YuZip-test python3 tools/tests-regress.py；zstd 优先 libzstd。

夹具与工具在 regresslib.py，用例按节拆分在 regress_sections/，这里只按顺序导入执行并汇总结果。
"""
import os
import sys

# 本地回归不带网关 token：默认打开开发 ACL 旁路，生产/网关测试仍会显式模拟拒绝。
if not os.environ.get("TRIM_API_TOKEN"):
    os.environ.setdefault("YUZIP_DEV_NO_ACL", "1")

from regresslib import *
from regresslib import ok, fail, skipped

import regress_sections.s01_create_list_extract
import regress_sections.s02_format_sfx
import regress_sections.s03_vault
import regress_sections.s04_nonutf8_names
import regress_sections.s05_audit_split
import regress_sections.s06_aes_zip
import regress_sections.s07_format_probe
import regress_sections.s08_rename_overwrite
import regress_sections.s09_perf_cache
import regress_sections.s10_acl
import regress_sections.s11_internal_caches
import regress_sections.s12_acl_browse
import regress_sections.s13_format_ui
import regress_sections.s14_suffix_sweep_slots
import regress_sections.s15_dev_uid
import regress_sections.s16_tar_guards_limits
import regress_sections.s17_encrypted_corrupt

def _test_crc_failed_partial_corrupt():
    """7-Zip 26.x 普通 ZIP 数据损坏打印 CRC Failed : big.bin，须删坏文件并保留好文件。
    （WinZip AES ZIP 由自研 Rust 内核处理，损坏时整任务报错，见 s06 AES 损坏用例。）"""
    import zipfile
    plain = server._inspect_7z_errors("ERROR: CRC Failed : big.bin\n\nSub items Errors: 1\n")
    assert plain["data_error"] and plain["failed"] == ["big.bin"] and not plain["wrong_password"], plain
    enc = server._inspect_7z_errors(
        "ERROR: CRC Failed in encrypted file. Wrong password? : big.bin\n\nSub items Errors: 1\n")
    assert enc["data_error"] and enc["failed"] == ["big.bin"] and not enc["wrong_password"], enc
    wrong = server._inspect_7z_errors("ERROR: Wrong password : root/a.txt\n\nSub items Errors: 1\n")
    assert wrong["wrong_password"] and not wrong["data_error"] and wrong["failed"] == [], wrong

    base = fresh_dir(ROOT + "/crc_base")
    src = os.path.join(base, "src", "root")
    os.makedirs(src, exist_ok=True)
    write_file(os.path.join(src, "a.txt"), "GOOD")
    write_file(os.path.join(src, "big.bin"), bytes((i * 37 + 11) % 251 for i in range(8192)) * 2, 'wb')
    arc = os.path.join(base, "crc.zip")
    subprocess.run([server.SEVENZ, "a", "-tzip", "-mx=0",
                    arc, "src/root"], cwd=base, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with zipfile.ZipFile(arc) as zf:
        infos = zf.infolist()
        target = next(zi for zi in infos if zi.filename.endswith("big.bin"))
    with open(arc, "r+b") as fh:
        fh.seek(target.header_offset + 26)
        nlen = int.from_bytes(fh.read(2), "little")
        elen = int.from_bytes(fh.read(2), "little")
        pos = target.header_offset + 30 + nlen + elen + target.compress_size // 2
        fh.seek(pos)
        b = fh.read(1)
        fh.seek(pos)
        fh.write(bytes([b[0] ^ 0xff]))
    dest = fresh_dir(ROOT + "/crc_out")
    os.makedirs(dest, exist_ok=True)
    write_file(os.path.join(dest, "sibling.txt"), "KEEP")
    result = server.do_extract(job(), {"path": arc, "dest": dest})
    assert result.get("partial") is True, result
    assert [os.path.basename(n) for n in result.get("corrupted") or []] == ["big.bin"], result
    assert "big.bin" in (result.get("note") or ""), result
    real_dest = result["dest"]
    names = [os.path.join(r, name) for r, _d, fs in os.walk(real_dest) for name in fs]
    a_paths = [p for p in names if os.path.basename(p) == "a.txt"]
    assert len(a_paths) == 1 and open(a_paths[0], "rb").read() == b"GOOD", names
    assert not any(os.path.basename(p) == "big.bin" for p in names), names
    assert open(os.path.join(dest, "sibling.txt")).read() == "KEEP"
    assert result.get("files") == 1, result
    return "CRC Failed big.bin removed, a.txt kept, sibling untouched"


check("CRC Failed zip keeps good files and drops corrupt member", _test_crc_failed_partial_corrupt)



def _test_rar_partial_corrupt():
    """真实 RAR 分卷：数据损坏保留好文件，缺失密码仍按待密码处理；无 rar 工具时跳过。"""
    rar = os.environ.get("YUZIP_RAR") or shutil.which("rar")
    if not rar:
        return "skip: no rar command"
    import random
    base = fresh_dir(ROOT + "/rar_crc_base")
    src = os.path.join(base, "src", "root")
    os.makedirs(src, exist_ok=True)
    write_file(os.path.join(src, "a.txt"), "GOOD")
    write_file(os.path.join(src, "big.bin"),
               random.Random(1).randbytes(300000), 'wb')
    arc = os.path.join(base, "crc.rar")
    subprocess.run([rar, "a", "-m0", "-v256k", "-psecret", "-idq", arc, "src"],
                   cwd=base, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    parts = sorted(os.path.join(base, n) for n in os.listdir(base)
                   if n.startswith("crc.part") and n.endswith(".rar"))
    assert len(parts) >= 2, parts
    with open(parts[0], "r+b") as fh:
        pos = min(90000, os.path.getsize(parts[0]) // 2)
        fh.seek(pos)
        b = fh.read(1)
        fh.seek(pos)
        fh.write(bytes([b[0] ^ 0xff]))
    dest = fresh_dir(ROOT + "/rar_crc_out")
    os.makedirs(dest, exist_ok=True)
    write_file(os.path.join(dest, "sibling.txt"), "KEEP")
    result = server.do_extract(job(), {"path": parts[0], "dest": dest, "password": "secret"})
    assert result.get("partial") is True, result
    assert [os.path.basename(n) for n in result.get("corrupted") or []] == ["big.bin"], result
    names = [os.path.join(r, name) for r, _d, fs in os.walk(result["dest"]) for name in fs]
    a_paths = [p for p in names if os.path.basename(p) == "a.txt"]
    assert len(a_paths) == 1 and open(a_paths[0], "rb").read() == b"GOOD", names
    assert not any(os.path.basename(p) == "big.bin" for p in names), names
    assert open(os.path.join(dest, "sibling.txt")).read() == "KEEP"
    no_pwd_dest = fresh_dir(ROOT + "/rar_crc_nopwd")
    os.makedirs(no_pwd_dest, exist_ok=True)
    try:
        server.do_extract(job(), {"path": parts[0], "dest": no_pwd_dest})
        raise AssertionError("无密码 RAR 应要求密码")
    except server.PasswordRequired:
        pass
    return "RAR split CRC member dropped, good file kept, missing password still prompted"


check("RAR split CRC partial corrupt and password", _test_rar_partial_corrupt)


print("\n%d pass, %d fail, %d skip" % (len(ok), len(fail), len(skipped)))
for n, e in fail:
    print(" -", n, e)
for n, r in skipped:
    print(" s", n, r)
sys.exit(1 if fail else 0)
