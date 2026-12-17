"""解压基准：生成大 ZIP / tar.gz / 7z / 加密 ZIP / 海量小文件 ZIP，逐项记录耗时、CPU 与峰值 RSS（子进程 ru_maxrss）。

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
import testlib
ROOT = testlib.make_root("yuzip-bench-", ("YUZIP_TMP",))
_VAR_DIR = os.path.join(ROOT, "_var")
os.environ.setdefault("TRIM_PKGVAR", _VAR_DIR)
os.environ.setdefault("YUZIP_TEMP_JOURNAL", os.path.join(_VAR_DIR, "tempfiles.journal"))
os.environ.setdefault("YUZIP_VAULT", os.path.join(_VAR_DIR, "passwords.json"))
os.environ.setdefault("YUZIP_PARALLEL_FILE", os.path.join(_VAR_DIR, "parallel.json"))
# 本地基准不走 fnOS 网关 ACL。
os.environ.setdefault("YUZIP_DEV_NO_ACL", "1")
sys.path.insert(0, SRC)
import server as server  # noqa: E402


def _setup_vol(real):
    testlib.allow_test_root(server, real)
    testlib.require_7z(server)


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
    global _t0
    import time
    _t0 = time.perf_counter()
    ap = argparse.ArgumentParser()
    ap.add_argument("--size-mb", type=int, default=64, help="大文件样本大小（MiB）")
    ap.add_argument("--baseline", help="与基线 JSON 比较，任一用例耗时超过基线×(1+阈值) 则非零退出")
    ap.add_argument("--save-baseline", help="把本次耗时写入基线 JSON（如 baseline.json）")
    ap.add_argument("--max-regress", type=float, default=0.5,
                    help="允许的耗时回退比例（默认 0.5 即 1.5 倍）")
    ap.add_argument("--one", nargs=3, metavar=("NAME", "ARCHIVE", "DEST"),
                    help=argparse.SUPPRESS)
    ap.add_argument("--params", default="{}", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.one:
        params = json.loads(args.params)
        _setup_vol(os.path.realpath(ROOT))
        server.do_extract(_job(), dict(params, path=args.one[1], dest=args.one[2]))
        import resource
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform == "darwin":
            rss_kb = rss // 1024
        else:
            rss_kb = rss
        print(json.dumps({"seconds": round(time.perf_counter() - _t0, 3),
                          "cpu": round(sum(resource.getrusage(resource.RUSAGE_SELF)[:2]), 3),
                          "rss_kb": rss_kb}))
        return

    if not os.path.exists(ROOT):
        os.makedirs(ROOT, exist_ok=True)
    _setup_vol(os.path.realpath(ROOT))
    samples = _make_samples(args.size_mb)
    results = {}
    failed = []
    print("%-12s %9s %9s %10s" % ("sample", "seconds", "cpu", "peak_rss"))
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
            failed.append(name)
            continue
        stats = json.loads(r.stdout.strip().splitlines()[-1])
        results[name] = stats
        print("%-12s %9.3f %9.3f %8.1f MB" % (name, stats["seconds"], stats["cpu"],
                                              stats["rss_kb"] / 1024))
    status = 0
    if failed:
        print("failed samples: %s" % ", ".join(failed), file=sys.stderr)
        status = 1
    if args.save_baseline:
        with open(args.save_baseline, "w", encoding="utf-8") as fh:
            json.dump({k: {"seconds": v["seconds"]} for k, v in results.items()}, fh,
                      indent=2, sort_keys=True)
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as fh:
            base = json.load(fh)
        for name, cur in results.items():
            if name not in base:
                continue
            limit = base[name]["seconds"] * (1 + args.max_regress)
            if cur["seconds"] > limit:
                print("REGRESSION %-12s %.3fs > %.3fs (baseline %.3fs)"
                      % (name, cur["seconds"], limit, base[name]["seconds"]), file=sys.stderr)
                status = 1
    return status


if __name__ == "__main__":
    sys.exit(main() or 0)
