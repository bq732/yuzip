"""拆包完整性：server.py 用 exec 按固定顺序合并 15 分片进同一 globals()，防丢失/顺序变/符号缺/重复定义/app.js 不一致。"""
import ast
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, os.pardir)
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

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


def fragments_in_order(server_src):
    for node in ast.parse(server_src).body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "_FRAGMENTS":
                    return [e.value for e in node.value.elts]
    raise AssertionError("server.py 未定义 _FRAGMENTS")


def main():
    server_path = os.path.join(SRC, "server.py")
    server_src = open(server_path, encoding="utf-8").read()
    frags = fragments_in_order(server_src)
    check("分片数量为 15", len(frags) == 15, frags)

    # 1) 分片存在、语法合法、定义不重复。
    head_defs = top_defs(server_src)
    seen = {}
    for name in frags:
        p = os.path.join(SRC, "yuzip_server", os.path.basename(name))
        check("分片存在：" + name, os.path.isfile(p))
        frag_src = open(p, encoding="utf-8").read()
        try:
            ast.parse(frag_src)
        except SyntaxError as exc:
            raise AssertionError("分片语法错误 %s: %s" % (name, exc))
        for key in top_defs(frag_src):
            check("定义不重复：" + key[1], key not in seen and key not in head_defs, key)
            seen[key] = name

    # 2) 合并后关键符号齐全，模块级重绑能穿透。
    import importlib.util
    spec = importlib.util.spec_from_file_location("server_integrity", server_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    critical = ("SEVENZ", "VOL_RE", "VAULT_FILE", "_VAULT_KEY", "check_acl",
                "cpu_count", "available_mb", "EXTRACT_MAX_BYTES", "submit_job",
                "do_archive", "do_extract", "Handler", "main")
    for key in critical:
        check("关键符号存在：" + key, hasattr(mod, key))
    orig = mod.SEVENZ
    try:
        mod.SEVENZ = "/sentinel/7zz"
        # 只查 __dict__ 测不到函数可见性；run7z 全局读 SEVENZ 才是要点。
        check("模块级重绑穿透", mod.run7z.__globals__["SEVENZ"] == "/sentinel/7zz")
    finally:
        mod.SEVENZ = orig

    # 3) app.js 分片拼接与运行时逐字节一致。
    mod_dir = os.path.join(SRC, "app_modules")
    js_names = sorted(n for n in os.listdir(mod_dir) if n.endswith(".js"))
    check("app.js 分片数量为 13", len(js_names) == 13, js_names)
    chunks = [open(os.path.join(mod_dir, n), encoding="utf-8").read() for n in js_names]
    rebuilt = "\n".join(chunks)
    current = open(os.path.join(SRC, "app.js"), encoding="utf-8").read()
    check("app.js 拼接一致", rebuilt == current)
    for n in js_names:
        head = open(os.path.join(mod_dir, n), encoding="utf-8").read()[:len("// —— 职责：")]
        check("分片职责注释：" + n, head == "// —— 职责：")

    # 4) build.sh 须安装 yuzip_server/。
    build = open(os.path.join(ROOT, "build.sh"), encoding="utf-8").read()
    check("build.sh 安装 yuzip_server", "src/yuzip_server/*.py" in build)
    check("build.sh 安装 app.js", "src/app.js" in build and "www/app.js" in build)

    print("\n%d checks passed" % len(PASS))


if __name__ == "__main__":
    main()
