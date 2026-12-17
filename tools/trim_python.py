#!/usr/bin/env python3
"""裁剪运行时为最小标准库集；删除本服务不用的大块标准库与测试数据，保留 CPython 运行必需项。

用法: python3 trim_python.py <src> <dst>。
"""
import os
import shutil
import subprocess
import sys


# 删除的目录名。
DROP_DIRS = {
    "site-packages", "ensurepip", "idlelib", "tkinter", "turtledemo",
    "lib2to3", "pydoc_data", "test",
    # 依赖闭包与宿主导入观测均不使用的标准库（刻意保留 _sysconfigdata__*、
    # _pylong.py、asyncio/unittest/xml 等运行时或闭包必需模块）。
    "wsgiref", "zoneinfo", "curses", "dbm", "sqlite3", "tomllib", "__phello__",
}
# 删除的文件前缀。
DROP_FILE_PREFIXES = (
    "turtle.py", "turtledemo", "_tkinter", "_dbm.", "_crypt.",
)
# 删除的精确文件（纯标准库中本服务与宿主导入均不需要的模块/数据）。
DROP_FILES = {
    "pickletools.py", "_pyio.py", "mailbox.py", "optparse.py", "configparser.py",
    "imaplib.py", "smtplib.py", "nntplib.py", "ftplib.py", "cgi.py", "aifc.py",
    "trace.py", "pstats.py", "stringprep.py", "modulefinder.py", "telnetlib.py",
    "profile.py", "wave.py", "compileall.py", "sunau.py", "fileinput.py",
    "_markupbase.py", "poplib.py", "LICENSE.txt", "timeit.py", "symtable.py",
    "cgitb.py", "tabnanny.py", "pyclbr.py", "filecmp.py", "graphlib.py",
    "mailcap.py", "pipes.py", "shelve.py", "zipapp.py", "sndhdr.py", "uu.py",
    "netrc.py", "cProfile.py", "sched.py", "pty.py", "getpass.py", "xdrlib.py",
    "chunk.py", "imghdr.py", "colorsys.py", "crypt.py", "nturl2path.py",
    "this.py", "antigravity.py", "sre_constants.py", "sre_compile.py",
    "sre_parse.py", "__hello__.py",
}


def clear_xattrs(path):
    """递归清 macOS 扩展属性；非 macOS 跳过。"""
    if sys.platform != "darwin":
        return
    try:
        subprocess.run(["xattr", "-cr", path], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def _skip(name, is_dir):
    if is_dir:
        return name in DROP_DIRS or name == "__pycache__" or name.startswith("config-")
    return (name in DROP_FILES or name.startswith(DROP_FILE_PREFIXES)
            or name.endswith(".pyc"))


def copy_tree_without_symlinks(src, dst):
    """递归复制并过滤无关内容；遇到符号链接则解引用为实体文件/目录。"""
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        s = os.path.join(src, name)
        target = os.path.realpath(s) if os.path.islink(s) else s
        if _skip(name, os.path.isdir(target)):
            continue
        d = os.path.join(dst, name)
        if os.path.isdir(target):
            copy_tree_without_symlinks(target, d)
        else:
            shutil.copy2(target, d)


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
