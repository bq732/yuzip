"""解压基准：生成大 ZIP / tar.gz / 7z / 加密 ZIP / 海量小文件 ZIP，逐项记录耗时、Python 与子进程 CPU、峰值 RSS 和块读写。

用法（无需 fnOS）：YUZIP_7Z=/path/to/7zz python3 tools/bench-extract.py [--size-mb 64]
"""
import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, os.pardir, "src")
ROOT = os.environ.get("YUZIP_TMP") or tempfile.mkdtemp(prefix="yuzip-bench-", dir="/tmp")
_VAR_DIR = os.path.join(ROOT, "_var")
os.environ.setdefault("TRIM_PKGVAR", _VAR_DIR)
os.environ.setdefault("YUZIP_TEMP_JOURNAL", os.path.join(_VAR_DIR, "tempfiles.journal"))
os.environ.setdefault("YUZIP_VAULT", os.path.join(_VAR_DIR, "passwords.json"))
os.environ.setdefault("YUZIP_PARALLEL_FILE", os.path.join(_VAR_DIR, "parallel.json"))
# 本地基准不走 fnOS 网关 ACL。
os.environ.setdefault("YUZIP_DEV_NO_ACL", "1")
sys.path.insert(0, SRC)
import server as server  # noqa: E402


def _find_7z():
    return os.environ.get("YUZIP_7Z") or next(
        (p for p in (shutil.which(n) for n in ("7zz", "7zzs", "7z", "7za")) if p),
        "/tmp/7zmac/7zz")


def _setup_vol(real):
    names = {re.escape(os.path.basename(real)),
             re.escape(os.path.basename(os.path.dirname(real))) or "tmp"}
    alt = "|".join(sorted(names))
    server.VOL_RE = re.compile(r"^/(private/)?(" + alt + r")(/|$)")
    server.VOL_ROOT_RE = re.compile(r"^/(private/)?(" + alt + r")$")
    server.SEVENZ = _find_7z()


def _job():
    return {"id": "bench", "cancelled": False, "log": collections.deque(maxlen=300),
            "progress": 0, "proc": None, "procs": [], "tempfiles": []}


def _make_samples(size_mb):
    src = os.path.join(ROOT, "src")
    os.makedirs(src, exist_ok=True)
    block = os.urandom(1 << 20)  # 1 MiB 随机数据，避免触发高压缩比守卫
    big = os.path.join(src, "big.bin")
    with open(big, "wb") as f:
        for _ in range(size_mb):
            f.write(block)
    samples = {}

    def archive(name, fmt, sources, extra=None):
        out = os.path.join(ROOT, name)
        params = {"fmt": fmt, "sources": [sources], "output": out, "overwrite": True}
        if extra:
            params.update(extra)
        server.do_archive(_job(), params)
        return {"path": out, "params": {"overwrite": True}}

    samples["zip-big"] = archive("big.zip", "zip", big)
    samples["targz-big"] = archive("big.tar.gz", "tar.gz", big)
    samples["7z-big"] = archive("big.7z", "7z", big)

    aes_src = os.path.join(src, "aes.bin")
    with open(aes_src, "wb") as f:
        for _ in range(max(1, size_mb // 8)):
            f.write(block)
    aes_out = os.path.join(ROOT, "aes.zip")
    server.zip_archive_aes(_job(), [aes_src], aes_out, "bench-pw", encoding="utf-8")
    samples["zip-aes"] = {"path": aes_out,
                          "params": {"overwrite": True, "password": "bench-pw",
                                     "passwordEncoding": "utf-8"}}

    small = os.path.join(src, "small")
    os.makedirs(small, exist_ok=True)
    data = b"x" * 2048
    for i in range(2000):
        with open(os.path.join(small, "f%04d.txt" % i), "wb") as f:
            f.write(data)
    samples["zip-many"] = archive("many.zip", "zip", small)
    return samples


def main():
    import time
    import resource
    own, child = resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN
    ap = argparse.ArgumentParser()
    ap.add_argument("--size-mb", type=int, default=64, help="大文件样本大小（MiB）")
    ap.add_argument("--one", nargs=3, metavar=("NAME", "ARCHIVE", "DEST"),
                    help=argparse.SUPPRESS)
    ap.add_argument("--params", default="{}", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.one:
        params = json.loads(args.params)
        _setup_vol(os.path.realpath(ROOT))
        before = [resource.getrusage(who) for who in (own, child)]
        _t0 = time.perf_counter()
        server.do_extract(_job(), dict(params, path=args.one[1], dest=args.one[2]))
        duration = time.perf_counter() - _t0
        after = [resource.getrusage(who) for who in (own, child)]
        cpu = [round(sum(a[:2]) - sum(b[:2]), 3) for a, b in zip(after, before)]
        scale = 1024 if sys.platform == "darwin" else 1
        io = {k: sum(getattr(a, k) - getattr(b, k) for a, b in zip(after, before))
              for k in ("ru_inblock", "ru_oublock")}
        print(json.dumps({"seconds": round(duration, 3), "cpu": cpu[0],
                          "child_cpu": cpu[1], "rss_kb": after[0].ru_maxrss // scale,
                          "child_rss_kb": after[1].ru_maxrss // scale, **io}))
        return

    if not os.path.exists(ROOT):
        os.makedirs(ROOT, exist_ok=True)
    _setup_vol(os.path.realpath(ROOT))
    samples = _make_samples(args.size_mb)
    results = {}
    print("%-12s %9s %9s %10s %10s %10s %15s" % ("sample", "seconds", "py_cpu", "py_peak", "child_cpu", "child_peak", "in/out blocks"))
    for name in ("zip-big", "targz-big", "7z-big", "zip-aes", "zip-many"):
        path, params = samples[name]["path"], samples[name]["params"]
        dest = os.path.join(ROOT, "out-" + name)
        shutil.rmtree(dest, ignore_errors=True)
        env = dict(os.environ, YUZIP_BENCH_ROOT=ROOT)
        r = subprocess.run([sys.executable, os.path.abspath(__file__),
                            "--one", name, path, dest, "--params", json.dumps(params)],
                           capture_output=True, text=True, env=env)
        if r.returncode != 0:
            print("%-12s FAILED: %s" % (name, (r.stderr or r.stdout).strip().splitlines()[-1:]))
            continue
        stats = json.loads(r.stdout.strip().splitlines()[-1])
        results[name] = stats
        print("%-12s %9.3f %9.3f %8.1f MB %10.3f %8.1f MB %8d/%d" % (name, stats["seconds"], stats["cpu"],
                                              stats["rss_kb"] / 1024, stats["child_cpu"], stats["child_rss_kb"] / 1024,
                                              stats["ru_inblock"], stats["ru_oublock"]))
    return results


if __name__ == "__main__":
    main()
