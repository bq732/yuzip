#!/usr/bin/env python3
"""裁剪运行时为最小标准库集；删除本服务不用的大块标准库与测试数据，保留 CPython 运行必需项。

用法: python3 trim_python.py <src> <dst>。

python3.<minor> 相关文件名从解压目录自动探测，不随 Python 版本写死。
"""
import os
import re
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


_PY_BIN_RE = re.compile(r"python3\.\d+")
_LIBPY_RE = re.compile(r"libpython3\.\d+\.so[.0-9]*")


def _find_one(directory, regex, description, want_dir=False):
    """返回目录里唯一一个匹配 regex 的实体项；找不到或多个都明确报错。"""
    if not os.path.isdir(directory):
        raise SystemExit("directory not found: %s" % directory)
    found = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        # 软链（python3 -> python3.12、libpython3.12.so -> ...so.1.0）不是独立候选。
        if os.path.islink(path) or not regex.fullmatch(name):
            continue
        if (os.path.isdir(path) if want_dir else os.path.isfile(path)):
            found.append(name)
    if len(found) != 1:
        raise SystemExit(
            "expected exactly one %s in %s, found %d: %s"
            % (description, directory, len(found), ", ".join(found) or "<none>")
        )
    return found[0]


def detect_python(src):
    """探测解压目录里的 Python 版本，返回 (主程序, 动态库, 标准库目录) 文件名。"""
    bin_src = os.path.join(src, "bin")
    lib_src = os.path.join(src, "lib")
    py_name = _find_one(bin_src, _PY_BIN_RE, "python3.<minor> executable")
    libpy_name = _find_one(lib_src, _LIBPY_RE, "libpython3.<minor>.so*")
    stdlib_name = _find_one(lib_src, _PY_BIN_RE, "python3.<minor> stdlib dir", want_dir=True)

    # 三处必须属于同一版本，防止混用不同 Python 运行时。
    def minor_of(name, prefix):
        return name[len(prefix):].split(".so", 1)[0]

    versions = {
        minor_of(py_name, "python3."),
        minor_of(libpy_name, "libpython3."),
        minor_of(stdlib_name, "python3."),
    }
    if len(versions) != 1:
        raise SystemExit("inconsistent Python versions: %s / %s / %s"
                         % (py_name, libpy_name, stdlib_name))
    return py_name, libpy_name, stdlib_name


def trim(src, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)

    # 版本从 src 探测，避免把 3.12 写死。
    py_name, libpy_name, stdlib_name = detect_python(src)

    # 1) python 主程序（真实文件名，非软链）。
    bin_src = os.path.join(src, "bin")
    py = os.path.join(bin_src, py_name)
    os.makedirs(os.path.join(dst, "bin"))
    shutil.copy2(py, os.path.join(dst, "bin", py_name))

    # 2) libpython 动态库（真实文件名）。
    lib_src = os.path.join(src, "lib")
    libpy = os.path.join(lib_src, libpy_name)
    os.makedirs(os.path.join(dst, "lib"))
    shutil.copy2(libpy, os.path.join(dst, "lib", libpy_name))

    # 3) 标准库解引用后剔除无关内容。
    stdlib_src = os.path.join(lib_src, stdlib_name)
    stdlib_dst = os.path.join(dst, "lib", stdlib_name)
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
