#!/usr/bin/env python3
"""裁剪运行时为纯标准库最小集；保留全部标准库（白名单易漏、二进制/libpython 裁不动）。用法: python3 trim_python.py <src> <dst>。"""
import os
import shutil
import subprocess
import sys


# 删除的目录名。
DROP_DIRS = {
    "site-packages", "ensurepip", "idlelib", "tkinter", "turtledemo",
    "lib2to3", "pydoc_data", "test",
}
# 删除的文件前缀。
DROP_FILE_PREFIXES = (
    "turtle.py", "turtledemo", "_tkinter",
)


def clear_xattrs(path):
    """递归清 macOS 扩展属性；非 macOS 跳过。"""
    if sys.platform != "darwin":
        return
    try:
        subprocess.run(["xattr", "-cr", path], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def copy_tree_without_symlinks(src, dst):
    """递归复制目录，遇到符号链接则解引用为实体文件/目录。"""
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.islink(s):
            # fnpack 不支持符号链接，解引用。
            target = os.path.realpath(s)
            if os.path.isdir(target):
                copy_tree_without_symlinks(target, d)
            else:
                shutil.copy2(target, d)
        elif os.path.isdir(s):
            shutil.copytree(s, d, symlinks=False)
        else:
            shutil.copy2(s, d)


def trim(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)

    # 1) python 主程序（真实文件名，非软链）。
    bin_src = os.path.join(src, "bin")
    py = os.path.join(bin_src, "python3.12")
    if not os.path.isfile(py):
        raise SystemExit("python3.12 not found in %s" % bin_src)
    os.makedirs(os.path.join(dst, "bin"))
    shutil.copy2(py, os.path.join(dst, "bin", "python3.12"))

    # 2) libpython 动态库（真实文件名）。
    lib_src = os.path.join(src, "lib")
    libpy = os.path.join(lib_src, "libpython3.12.so.1.0")
    if not os.path.isfile(libpy):
        raise SystemExit("libpython3.12.so.1.0 not found in %s" % lib_src)
    os.makedirs(os.path.join(dst, "lib"))
    shutil.copy2(libpy, os.path.join(dst, "lib", "libpython3.12.so.1.0"))

    # 3) 标准库解引用后剔除无关内容。
    stdlib_src = os.path.join(lib_src, "python3.12")
    stdlib_dst = os.path.join(dst, "lib", "python3.12")
    copy_tree_without_symlinks(stdlib_src, stdlib_dst)
    for name in list(os.listdir(stdlib_dst)):
        p = os.path.join(stdlib_dst, name)
        if os.path.isdir(p) and name in DROP_DIRS:
            shutil.rmtree(p)
        elif os.path.isfile(p) and name.startswith(DROP_FILE_PREFIXES):
            os.unlink(p)
        elif name.startswith("config-") and os.path.isdir(p):
            shutil.rmtree(p)
    # lib-dynload 按前缀过滤（之前漏过这里的 .so）。
    dynload = os.path.join(stdlib_dst, "lib-dynload")
    if os.path.isdir(dynload):
        for name in os.listdir(dynload):
            if name.startswith(DROP_FILE_PREFIXES):
                os.unlink(os.path.join(dynload, name))
    # 清理字节码缓存。
    for root, dirs, files in os.walk(stdlib_dst, topdown=False):
        for d in dirs:
            if d == "__pycache__":
                shutil.rmtree(os.path.join(root, d))
        for f in files:
            if f.endswith(".pyc"):
                os.unlink(os.path.join(root, f))

    # 4) 清 macOS 扩展属性。
    clear_xattrs(dst)

    total = sum(os.path.getsize(os.path.join(r, f))
                for r, _, fs in os.walk(dst) for f in fs)
    print("trimmed runtime: %s (%.1f MB)" % (dst, total / 1024 / 1024),
          file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: trim_python.py <src-runtime> <dst-runtime>")
    trim(sys.argv[1], sys.argv[2])
