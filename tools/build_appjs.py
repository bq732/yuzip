#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 src/app_modules/ 的分片按文件名顺序拼接为运行时 src/app.js。

前端是 ES module 单入口（index.html 只加载 app.js），且大量函数共享
cfg/listing/sources/vault 等可变状态，无法安全拆成互相 import 的模块，
因此按功能拆成源码分片，再拼回单文件：既获得物理分文件的可维护性，
又保持运行时行为与单模块完全一致。
修改前端逻辑请编辑分片后运行本脚本，不要直接改生成的 app.js。
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, os.pardir, "src")
MODULES = os.path.join(SRC, "app_modules")
OUT = os.path.join(SRC, "app.js")

def main():
    names = sorted(n for n in os.listdir(MODULES) if n.endswith(".js"))
    if not names:
        raise SystemExit("app_modules/ 没有分片文件")
    chunks = []
    for name in names:
        with open(os.path.join(MODULES, name), encoding="utf-8") as fh:
            chunks.append(fh.read())
    # 分片之间用一个空行分隔，保持源码可读；分片内部内容原样保留。
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(chunks))
    print("已生成 app.js：%d 个分片" % len(names))

if __name__ == "__main__":
    main()