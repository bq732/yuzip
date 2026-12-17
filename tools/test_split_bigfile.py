"""分卷大文件解压回归（Bug A 合并临时文件误当产物 / Bug B tar 流用首卷）；需 YUZIP_7Z。"""
import os, sys, tempfile, shutil, collections, subprocess, gzip, re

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

SEVENZ = os.environ.get("YUZIP_7Z") or next(
    (p for p in (shutil.which(n) for n in ("7zz", "7zzs", "7z", "7za")) if p),
    "/tmp/7zmac/7zz")
if not os.path.exists(SEVENZ):
    sys.exit("set YUZIP_7Z to a 7-Zip executable (7zz)")
server.SEVENZ = SEVENZ
ROOT = os.environ.get("YUZIP_TMP", "/tmp/e2e2")
_real = os.path.realpath(ROOT)
_names = {re.escape(os.path.basename(_real)), re.escape(os.path.basename(os.path.dirname(_real))) or "tmp"}
_alt = "|".join(sorted(_names))
server.VOL_RE = re.compile(r"^/(private/)?(" + _alt + r")(/|$)")
server.VOL_ROOT_RE = re.compile(r"^/(private/)?(" + _alt + r")$")

PASS = []
def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print("PASS", name)
    else:
        raise AssertionError("%s: %s" % (name, detail))

def job():
    return {"id": "t" + os.urandom(3).hex(), "cancelled": False,
            "log": collections.deque(maxlen=300), "progress": 0,
            "proc": None, "procs": [], "tempfiles": []}

def run7z(*args):
    return subprocess.run([SEVENZ] + list(args), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)

def slice_into_volumes(src, dst_base, chunk=30000):
    """把文件原始字节切成 .001/.002… 分卷（等价于 RAR/7z 的裸分卷切片）。"""
    with open(src, "rb") as f:
        data = f.read()
    n = 0
    for off in range(0, len(data), chunk):
        n += 1
        with open("%s.%03d" % (dst_base, n), "wb") as f:
            f.write(data[off:off + chunk])
    return n

os.makedirs(ROOT, exist_ok=True)
root = tempfile.mkdtemp(prefix="yuzip-split-big-", dir=ROOT)
try:
    src = os.path.join(root, "src")
    os.makedirs(os.path.join(src, "sub"))
    payload = os.urandom(200000)
    with open(os.path.join(src, "sub", "payload.bin"), "wb") as f:
        f.write(payload)
    with open(os.path.join(src, "hello.txt"), "w") as f:
        f.write("hello split\n")

    # Bug A: 7z 数字分卷产物不含合并临时文件
    r = run7z("a", "-t7z", "-v30k", os.path.join(root, "split.7z"),
              os.path.join(src, "*"))
    check("create 7z split volumes", r.returncode == 0, r.stdout.decode("utf-8", "replace"))
    vol1 = os.path.join(root, "split.7z.001")
    check("split vol 001 exists", os.path.exists(vol1))

    j = job()
    dest_a = os.path.join(root, "dest_a")
    result = server.do_extract(j, {"path": vol1, "dest": dest_a})
    # 智能布局产物目录以 result["dest"] 为准。
    final_a = result.get("dest") or dest_a
    # 真实产物仅 2 个，合并临时文件不计。
    check("Bug A: files count excludes merge temp", result.get("files") == 2,
          "files=%r note=%r" % (result.get("files"), result.get("note")))
    check("Bug A: extracted content intact",
          open(os.path.join(final_a, "sub", "payload.bin"), "rb").read() == payload)
    # 7z 首卷可被直读：不合并、不生成 GB 级临时包。
    leftovers = [p for p in j["tempfiles"] if os.path.basename(p).startswith("YuZip-split-")]
    check("Bug A: 7z split read directly (no merge temp)", len(leftovers) == 0, j["tempfiles"])
    # 列表为空时断言恒真，须扫磁盘确认无残留。
    on_disk = [n for n in os.listdir(root) if n.startswith("YuZip-split-")]
    check("Bug A: no temp leftover on disk", not on_disk, on_disk)

    # Bug B: tar.gz 裸分卷走完整合并归档
    tar_path = os.path.join(root, "bundle.tar")
    tgz_path = os.path.join(root, "bundle.tar.gz")
    r = run7z("a", "-ttar", tar_path, os.path.join(src, "*"))
    check("create tar", r.returncode == 0, r.stdout.decode("utf-8", "replace"))
    with open(tar_path, "rb") as fi, gzip.open(tgz_path, "wb") as fo:
        shutil.copyfileobj(fi, fo)
    nvol = slice_into_volumes(tgz_path, tgz_path)
    check("tar.gz split into multiple volumes", nvol >= 2, nvol)

    j2 = job()
    dest_b = os.path.join(root, "dest_b")
    result2 = server.do_extract(j2, {"path": tgz_path + ".001", "dest": dest_b})
    # 产物目录以 result["dest"] 为准。
    final_b = result2.get("dest") or dest_b
    out_b = os.path.join(final_b, "sub", "payload.bin")
    check("Bug B: tar.gz split extracted payload intact",
          os.path.exists(out_b) and open(out_b, "rb").read() == payload,
          "note=%r files=%r" % (result2.get("note"), result2.get("files")))
    for p in j2["tempfiles"]:
        server._unlink_quiet(p)

finally:
    shutil.rmtree(root, ignore_errors=True)

print("\n%d checks passed" % len(PASS))
