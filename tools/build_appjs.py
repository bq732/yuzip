#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按文件名顺序拼接 app_modules/ 分片为 src/app.js；单入口+共享可变状态故不拆 import，勿直接改生成文件。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, os.pardir, "src")
MODULES = os.path.join(SRC, "app_modules")
OUT = os.path.join(SRC, "app.js")


def build():
    names = sorted(n for n in os.listdir(MODULES) if n.endswith(".js"))
    if not names:
        raise SystemExit("app_modules/ 没有分片文件")
    chunks = []
    for name in names:
        with open(os.path.join(MODULES, name), encoding="utf-8") as fh:
            chunks.append(fh.read())
    return "\n".join(chunks), names


def main():
    content, names = build()
    if "--check" in sys.argv[1:]:
        with open(OUT, encoding="utf-8") as fh:
            current = fh.read()
        if current != content:
            raise SystemExit("src/app.js 与分片拼接结果不一致：请运行 tools/build_appjs.py 重新生成")
        print("app.js 与分片一致：%d 个分片" % len(names))
        return
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.replace(tmp, OUT)
    print("已生成 app.js：%d 个分片" % len(names))


if __name__ == "__main__":
    main()
