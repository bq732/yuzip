"""trim_python.py 功能测试：临时目录造最小运行时，验证裁剪契约；CI 可直跑。"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, os.pardir)
sys.path.insert(0, HERE)
import trim_python  # noqa: E402

PASS = []


def check(name, cond, detail=""):
    if not cond:
        raise AssertionError("%s: %s" % (name, detail))
    PASS.append(name)
    print("PASS", name)


def write(path, content=""):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def make_runtime(base):
    """造 src-runtime/ 布局，返回其路径。"""
    src = os.path.join(base, "src-runtime")
    bin_dir = os.path.join(src, "bin")
    lib = os.path.join(src, "lib")
    stdlib = os.path.join(lib, "python3.12")
    os.makedirs(bin_dir)
    os.makedirs(stdlib)
    write(os.path.join(bin_dir, "python3.12"), "PY")
    write(os.path.join(lib, "libpython3.12.so.1.0"), "LIBPY")

    # 标准库（保留）
    write(os.path.join(stdlib, "os.py"), "os module")
    os.makedirs(os.path.join(stdlib, "pkg"))
    write(os.path.join(stdlib, "pkg", "__init__.py"), "")

    # 应删除的目录/前缀/config-*
    for d in ("site-packages", "ensurepip", "test"):
        os.makedirs(os.path.join(stdlib, d))
        write(os.path.join(stdlib, d, "junk.txt"), "x")
    write(os.path.join(stdlib, "turtle.py"), "x")
    # 最小化额外候选：应删目录/模块与大块测试数据
    for d in ("wsgiref", "zoneinfo", "curses", "dbm", "sqlite3", "tomllib", "__phello__"):
        os.makedirs(os.path.join(stdlib, d))
        write(os.path.join(stdlib, d, "__init__.py"), "x")
    for f in ("optparse.py", "mailbox.py", "pickletools.py", "LICENSE.txt"):
        write(os.path.join(stdlib, f), "x")
    # 刻意保留：CPython 与项目依赖的运行库
    for f in ("_sysconfigdata__linux_x86_64-linux-gnu.py", "_pylong.py"):
        write(os.path.join(stdlib, f), "x")
    os.makedirs(os.path.join(stdlib, "asyncio"))
    write(os.path.join(stdlib, "asyncio", "__init__.py"), "x")
    cfg = os.path.join(stdlib, "config-3.12-x86_64-linux-gnu")
    os.makedirs(cfg)
    write(os.path.join(cfg, "Makefile"), "x")

    # 字节码缓存（清空）
    for d in ("__pycache__", os.path.join("pkg", "__pycache__")):
        os.makedirs(os.path.join(stdlib, d))
        write(os.path.join(stdlib, d, "x.cpython-312.pyc"), "x")

    # 符号链接（解引用）
    os.symlink(os.path.join(stdlib, "os.py"), os.path.join(stdlib, "os_link.py"))
    os.symlink(os.path.join(stdlib, "pkg"), os.path.join(stdlib, "dir_link"))

    # lib-dynload：_tkinter 删，普通扩展留
    dynload = os.path.join(stdlib, "lib-dynload")
    os.makedirs(dynload)
    write(os.path.join(dynload, "_tkinter.cpython-312.so"), "x")
    write(os.path.join(dynload, "_json.cpython-312.so"), "x")
    write(os.path.join(dynload, "_dbm.cpython-312-x86_64-linux-gnu.so"), "x")
    write(os.path.join(dynload, "_crypt.cpython-312-x86_64-linux-gnu.so"), "x")
    return src


def main():
    base = tempfile.mkdtemp(prefix="yuzip-trim-test-")
    try:
        src = make_runtime(base)
        dst = os.path.join(base, "dst-runtime")
        trim_python.trim(src, dst)

        # 主程序与 libpython 须原样保留（fnpack 用真实文件名）。
        check("保留 python3.12", os.path.isfile(os.path.join(dst, "bin", "python3.12")))
        check("保留 libpython", os.path.isfile(
            os.path.join(dst, "lib", "libpython3.12.so.1.0")))

        stdlib = os.path.join(dst, "lib", "python3.12")
        check("保留普通标准库", os.path.isfile(os.path.join(stdlib, "os.py")))
        check("保留嵌套标准库", os.path.isfile(os.path.join(stdlib, "pkg", "__init__.py")))

        # 软链目标变实体文件/目录。
        link_file = os.path.join(stdlib, "os_link.py")
        check("文件符号链接解引用", os.path.isfile(link_file) and not os.path.islink(link_file))
        link_dir = os.path.join(stdlib, "dir_link")
        check("目录符号链接解引用", os.path.isdir(link_dir) and not os.path.islink(link_dir))

        # 无关大块与 config-* 删除。
        for d in ("site-packages", "ensurepip", "test",
                  "config-3.12-x86_64-linux-gnu"):
            check("删除目录 " + d, not os.path.exists(os.path.join(stdlib, d)))
        check("删除 turtle.py", not os.path.exists(os.path.join(stdlib, "turtle.py")))
        for d in ("wsgiref", "zoneinfo", "curses", "dbm", "sqlite3", "tomllib",
                  "__phello__"):
            check("删除目录 " + d, not os.path.exists(os.path.join(stdlib, d)))
        for name in ("optparse.py", "mailbox.py", "pickletools.py", "LICENSE.txt"):
            check("删除文件 " + name, not os.path.exists(os.path.join(stdlib, name)))
        for name in ("_sysconfigdata__linux_x86_64-linux-gnu.py", "_pylong.py",
                     "os.py", os.path.join("asyncio", "__init__.py")):
            check("保留 " + name, os.path.exists(os.path.join(stdlib, name)))

        # 字节码递归清空。
        junk = []
        for root, dirs, files in os.walk(stdlib):
            junk += [os.path.join(root, d) for d in dirs if d == "__pycache__"]
            junk += [os.path.join(root, f) for f in files if f.endswith(".pyc")]
        check("清空 __pycache__ 与 .pyc", not junk, junk)

        # lib-dynload 前缀过滤。
        dynload = os.path.join(stdlib, "lib-dynload")
        check("删除 lib-dynload 的 _tkinter", not os.path.exists(
            os.path.join(dynload, "_tkinter.cpython-312.so")))
        check("保留 lib-dynload 的普通扩展", os.path.isfile(
            os.path.join(dynload, "_json.cpython-312.so")))
        for name in ("_dbm.cpython-312-x86_64-linux-gnu.so",
                     "_crypt.cpython-312-x86_64-linux-gnu.so"):
            check("删除 lib-dynload 的 " + name,
                  not os.path.exists(os.path.join(dynload, name)))

        # 缺关键文件须报错，防构建拿到不完整运行时却静默成功。
        for missing, label in (("bin/python3.12", "缺 python3.12"),
                               ("lib/libpython3.12.so.1.0", "缺 libpython")):
            broken = os.path.join(base, "broken-" + label)
            shutil.copytree(src, broken)
            os.unlink(os.path.join(broken, missing))
            try:
                trim_python.trim(broken, os.path.join(base, "broken-out"))
            except SystemExit:
                check(label + " 报错", True)
            else:
                raise AssertionError(label + " 未报错")

        # 目标已存在先清空重建（build.sh 重复构建不叠加旧文件）。
        trim_python.trim(src, dst)
        check("重复裁剪幂等", os.path.isfile(os.path.join(stdlib, "os.py")))
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print("\n%d checks passed" % len(PASS))


if __name__ == "__main__":
    main()
