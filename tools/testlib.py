#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""测试公共环境：7z 定位、运行数据隔离、临时根目录与测试 ACL 根。"""
import atexit
import os
import re
import shutil
import sys
import tempfile


def find_7z(default="/tmp/7zmac/7zz"):
    """优先 YUZIP_7Z，其次 PATH 常见 7-Zip 名，最后回退历史默认路径。"""
    return os.environ.get("YUZIP_7Z") or next(
        (p for p in (shutil.which(n) for n in ("7zz", "7zzs", "7z", "7za")) if p),
        default)


def require_7z(server=None, default="/tmp/7zmac/7zz"):
    """定位 7z 并绑定到 server.SEVENZ；找不到时退出。"""
    path = find_7z(default)
    if not os.path.exists(path):
        sys.exit("set YUZIP_7Z to a 7-Zip executable")
    if server is not None:
        server.SEVENZ = path
    return path


def make_root(prefix, env_names=()):
    """优先使用环境变量指定根目录（不清理）；否则建临时根并注册退出清理。"""
    for name in env_names:
        value = os.environ.get(name)
        if value:
            # 环境变量指定的是父目录，测试只用专用子目录，避免清理时误删已有文件。
            base = os.path.realpath(value)
            os.makedirs(base, exist_ok=True)
            return os.path.join(base, "yuzip-test-root")
    root = tempfile.mkdtemp(prefix=prefix, dir="/tmp")
    root = os.path.realpath(root)
    atexit.register(shutil.rmtree, root, True)
    return root


def isolate(var_dir, src_dir=None):
    """在 import server 前调用：把密码库/日志/并行设置隔离到 var_dir。"""
    os.environ["TRIM_PKGVAR"] = var_dir
    os.environ["YUZIP_TEMP_JOURNAL"] = os.path.join(var_dir, "tempfiles.journal")
    os.environ["YUZIP_VAULT"] = os.path.join(var_dir, "passwords.json")
    os.environ["YUZIP_PARALLEL_FILE"] = os.path.join(var_dir, "parallel.json")
    if src_dir and src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    return var_dir


def test_var(prefix="yuzip-test-var-"):
    """独立的临时变量目录，退出时清理。"""
    var = tempfile.mkdtemp(prefix=prefix)
    atexit.register(shutil.rmtree, var, True)
    return var


def fresh_dir(path, root=None):
    """清空测试目录；拒绝删除 /、$HOME 或测试根之外的路径。"""
    real = os.path.realpath(path)
    base = os.path.realpath(root) if root else real
    dangerous = real in ("/", os.path.expanduser("~"), os.path.dirname(base))
    if dangerous or not (real == base or real.startswith(base + os.sep)):
        raise AssertionError("refuse to remove non-test path: %s" % path)
    shutil.rmtree(path, ignore_errors=True)
    return path


def allow_test_root(server, root):
    """放宽 server 的 VOL 根限制：接受测试根目录及其父目录。"""
    real = os.path.realpath(root)
    parent = os.path.dirname(real)
    paths = {real, parent}
    if real.startswith("/private/"):
        paths.update(p[8:] for p in (real, parent))
    alt = "|".join(re.escape(p) for p in sorted(paths, key=len, reverse=True))
    server.VOL_RE = re.compile(r"^(?:" + alt + r")(/|$)")
    server.VOL_ROOT_RE = re.compile(r"^(?:" + alt + r")$")
    return real
