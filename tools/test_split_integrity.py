"""拆包完整性测试：保证 server.py 门面与 yuzip_server/ 模块包的契约成立。

背景：后端拆为 19 个职责模块 + 公共 config，由 yuzip_server/__init__.py 按固定
顺序导入并注入兄弟模块别名；server.py 保留旧的 ``import server`` 用法并把
模块级重绑转发给真正拥有符号的模块。本测试防止以下回归：
  - 模块丢失 / 清单与目录不一致 / 顶层定义重复或遗漏；
  - 包导入后关键符号缺失、模块级重绑无法穿透；
  - app.js 分片重新拼接后与运行时文件不一致。
全部基于当前源码自身对比，不依赖任何外部备份文件，可在 CI 直接运行。
"""
import ast
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, os.pardir)
SRC = os.path.join(ROOT, "src")
import testlib
_var = testlib.isolate(testlib.test_var("yuzip-integrity-"), SRC)

PASS = []


def check(name, cond, detail=""):
    if not cond:
        raise AssertionError("%s: %s" % (name, detail))
    PASS.append(name)
    print("PASS", name)


def top_defs(src):
    """返回顶层定义签名到 AST dump 的字典。"""
    out = {}
    for node in ast.parse(src).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out[(type(node).__name__, node.name)] = ast.dump(node)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    out[("Assign", t.id)] = ast.dump(node)
    return out


EXPECTED_MODULES = sorted((
    "__init__.py", "config.py",
    "core.py", "http_helpers.py", "pathutil.py", "codec.py", "acl.py",
    "vault.py", "settings.py", "runner.py", "zipwrite.py", "format.py",
    "listing.py", "jobs.py", "splitstream.py", "extract.py", "nested.py",
    "archive.py", "http_server.py", "batch.py", "commit.py", "downloads.py", "download_sources.py",
))


def main():
    server_path = os.path.join(SRC, "server.py")
    pkg_dir = os.path.join(SRC, "yuzip_server")
    disk = sorted(n for n in os.listdir(pkg_dir) if n.endswith(".py"))
    check("模块清单与目录一致", disk == EXPECTED_MODULES, (disk, EXPECTED_MODULES))

    # 1) 模块存在、语法合法、顶层定义不重复。
    seen = {}
    for name in EXPECTED_MODULES:
        p = os.path.join(pkg_dir, name)
        check("模块存在：" + name, os.path.isfile(p))
        mod_src = open(p, encoding="utf-8").read()
        try:
            ast.parse(mod_src)
        except SyntaxError as exc:
            raise AssertionError("模块语法错误 %s: %s" % (name, exc))
        if name == "__init__.py":
            continue
        for key in top_defs(mod_src):
            check("定义不重复：" + key[1], key not in seen, (key, seen.get(key), name))
            seen[key] = name

    # 2) 包导入后关键符号齐全，模块级重绑能穿透到符号归属模块。
    import importlib.util
    import sys
    spec = importlib.util.spec_from_file_location("server_integrity", server_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    critical = ("SEVENZ", "VOL_RE", "VAULT_FILE", "_VAULT_KEY", "check_acl",
                "cpu_count", "available_mb", "EXTRACT_MAX_BYTES", "submit_job",
                "do_archive", "do_extract", "Handler", "main")
    for key in critical:
        check("关键符号存在：" + key, hasattr(mod, key))
    import yuzip_server.config as cfg
    orig = mod.SEVENZ
    try:
        mod.SEVENZ = "/sentinel/7zz"
        # 重绑必须落到真正拥有 SEVENZ 的 config 模块，run7z 才看得到新值。
        check("模块级重绑穿透", cfg.SEVENZ == "/sentinel/7zz")
        check("函数可见新值", mod.run7z.__globals__["_yz_config"] is cfg)
    finally:
        mod.SEVENZ = orig

    # 3) app.js 分片拼接与运行时逐字节一致。
    mod_dir = os.path.join(SRC, "app_modules")
    import build_appjs
    rebuilt, js_names = build_appjs.build()
    check("app.js 分片非空", len(js_names) > 0, js_names)
    current = open(os.path.join(SRC, "app.js"), encoding="utf-8").read()
    check("app.js 拼接一致", rebuilt == current)
    for n in js_names:
        head = open(os.path.join(mod_dir, n), encoding="utf-8").read()[:len("// —— 职责：")]
        check("分片职责注释：" + n, head == "// —— 职责：")

    # 3.1) ZIP_LIKE 清单：后端 config 是权威，前端降级清单须与之逐项一致。
    cfg_src = open(os.path.join(SRC, "yuzip_server", "config.py"), encoding="utf-8").read()
    m_cfg = re.search(r"ZIP_LIKE_FORMATS\s*=\s*\(([^)]*)\)", cfg_src)
    check("后端 ZIP_LIKE_FORMATS 可解析", bool(m_cfg))
    backend_zip = tuple(re.findall(r"['\"]([^'\"]+)['\"]", m_cfg.group(1))) if m_cfg else ()
    fe_src = open(os.path.join(mod_dir, "06a-config.js"), encoding="utf-8").read()
    m_fe = re.search(r"FALLBACK_ZIP_LIKE\s*=\s*\[([^\]]*)\]", fe_src)
    check("前端 FALLBACK_ZIP_LIKE 可解析", bool(m_fe))
    frontend_zip = tuple(re.findall(r"['\"]([^'\"]+)['\"]", m_fe.group(1))) if m_fe else ()
    check("ZIP_LIKE 清单前后端一致", backend_zip == frontend_zip, (backend_zip, frontend_zip))

    # 4) build.sh 须安装 yuzip_server/。
    build = open(os.path.join(ROOT, "build.sh"), encoding="utf-8").read()
    check("build.sh 安装 yuzip_server", "src/yuzip_server/*.py" in build)
    check("build.sh 安装 app.js", "src/app.js" in build and "www/app.js" in build)

    print("\n%d checks passed" % len(PASS))


if __name__ == "__main__":
    main()
