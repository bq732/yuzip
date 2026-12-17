"""验证分卷合并优先使用目标盘（preferred_dir），避免只读分卷目录+小 tmpfs 导致的空间不足误报。"""
import os, sys, tempfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, os.pardir, "src"))
os.environ["YUZIP_DEV_NO_ACL"] = "1"
# 运行数据须在 import server 前隔离，否则写入真实库/日志。
_var = tempfile.mkdtemp(prefix="yuzip-test-var-")
import atexit as _atexit, shutil as _shutil
_atexit.register(_shutil.rmtree, _var, True)
os.environ["TRIM_PKGVAR"] = _var
os.environ["YUZIP_TEMP_JOURNAL"] = os.path.join(_var, "tempfiles.journal")
os.environ["YUZIP_VAULT"] = os.path.join(_var, "passwords.json")
os.environ["YUZIP_PARALLEL_FILE"] = os.path.join(_var, "parallel.json")
import server

PASS = []
def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print("PASS", name)
    else:
        raise AssertionError("%s: %s" % (name, detail))

root = tempfile.mkdtemp(prefix="yuzip-split-test-")
try:
    vol_dir = os.path.join(root, "vols")
    dest_dir = os.path.join(root, "dest")
    os.makedirs(vol_dir)
    os.makedirs(dest_dir)
    # 造 .001/.002 分卷（魔数+数据）。
    part1 = os.path.join(vol_dir, "data.zip.001")
    part2 = os.path.join(vol_dir, "data.zip.002")
    with open(part1, "wb") as f:
        f.write(b"PK\x03\x04" + b"A" * 1024)
    with open(part2, "wb") as f:
        f.write(b"B" * 2048)
    expected = b"PK\x03\x04" + b"A" * 1024 + b"B" * 2048

    # 小 tmpfs 难模拟，改为直接验证合并落在 dest_dir。

    job = {"cancelled": False, "tempfiles": [], "log": []}
    merged = server.materialize_split_archive(part1, job, preferred_dir=dest_dir)
    check("merged path under preferred_dir(dest)",
          os.path.dirname(merged) == dest_dir, merged)
    with open(merged, "rb") as f:
        data = f.read()
    check("merged content correct", data == expected, len(data))
    check("merged registered for cleanup", merged in job["tempfiles"], job["tempfiles"])

    # 无 preferred_dir 回退分卷目录。
    job2 = {"cancelled": False, "tempfiles": [], "log": []}
    merged2 = server.materialize_split_archive(part1, job2)
    check("no preferred -> vol dir", os.path.dirname(merged2) == vol_dir, merged2)

    # preferred_dir 不存在则跳过。
    job3 = {"cancelled": False, "tempfiles": [], "log": []}
    merged3 = server.materialize_split_archive(part1, job3, preferred_dir=os.path.join(root, "missing"))
    check("missing preferred skipped", os.path.dirname(merged3) == vol_dir, merged3)

    # 取消时不残留半成文件。
    job4 = {"cancelled": True, "tempfiles": [], "log": []}
    try:
        server.materialize_split_archive(part1, job4, preferred_dir=dest_dir)
        check("cancel raised", False, "no exception")
    except RuntimeError as e:
        check("cancel raised", "取消" in str(e), str(e))
    leftover = [p for p in job4["tempfiles"] if os.path.exists(p)]
    check("cancel leaves no tempfile", not leftover, leftover)

finally:
    shutil.rmtree(root, ignore_errors=True)

print("\n%d checks passed" % len(PASS))
