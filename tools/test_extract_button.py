#!/usr/bin/env python3
# 回归：解压面板「打开 / 开始解压 / 批量解压」按钮的状态与点击行为。
# 直接从真实分片提取函数体，在 node 里用 mock DOM 执行，避免测试副本与实现漂移。
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "app_modules" / "11-archive.js"


def extract_function(text: str, name: str) -> str:
    start = text.index("function " + name + "(")
    brace = text.index("{", start)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    raise ValueError("unbalanced braces in " + name)


def node(js: str) -> dict:
    p = subprocess.run(["node", "-e", js], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr)
    return json.loads(p.stdout)


# —— syncExtractMode：按钮启用/文案 ——
MODE_JS = r"""
const fnSrc = %s;
const MOCK = %s;
let $ = (id) => (els[id] = els[id] || {disabled: false, textContent: '', title: '', dataset: {}, value: ''});
let els = {};
let extractSelection = () => MOCK.selection;
let extractTyped = () => MOCK.typed;
let extractPicked = MOCK.picked;
let currentExtractPath = () => MOCK.current;
let syncListCardMode = () => {};
let listing = MOCK.listing;
let extracting = MOCK.extracting || false;
let batchExtracting = MOCK.batchExtracting || false;
eval(fnSrc);
syncExtractMode();
console.log(JSON.stringify({text: $('btn-extract').textContent, disabled: $('btn-extract').disabled}));
"""


def run_mode(fn: str, mock: dict) -> dict:
    return node(MODE_JS % (json.dumps(fn), json.dumps(mock)))


# —— onExtractPrimary：点击行为 ——
CLICK_JS = r"""
const fnSrc = %s;
const MOCK = %s;
const log = {added: null, listed: false, toast: null, cleared: false};
let $ = (id) => (els[id] = els[id] || {value: MOCK.input || ''});
let els = {};
let extractTyped = () => MOCK.typed;
let extractSelection = () => MOCK.selection;
let extractPicked = MOCK.picked;
let addExtractPicked = (paths) => { log.added = paths; };
let invalidateListing = () => {};
let doList = () => { log.listed = true; };
let toast = (msg) => { log.toast = msg; };
eval(fnSrc);
onExtractPrimary();
log.cleared = $('open-path').value === '';
console.log(JSON.stringify(log));
"""


def run_click(fn: str, mock: dict) -> dict:
    return node(CLICK_JS % (json.dumps(fn), json.dumps(mock)))


def check(name: str, ok: bool, detail: str, failed: list):
    print(("  ok  " if ok else " FAIL ") + f"{name}: {detail}")
    if not ok:
        failed.append(name)


def main() -> int:
    src = SRC.read_text(encoding="utf-8")
    mode_fn = extract_function(src, "syncExtractMode")
    click_fn = extract_function(src, "onExtractPrimary")
    failed = []

    print("== syncExtractMode ==")
    mode_cases = [
        ("单包已列出", dict(selection=["/a.zip"], typed=["/a.zip"], picked=[], current="/a.zip",
                          listing=dict(path="/a.zip", entries=[1])), False, "开始解压"),
        ("单包未列出", dict(selection=["/a.zip"], typed=["/a.zip"], picked=[], current="/a.zip",
                          listing=None), True, "开始解压"),
        ("换包旧列表", dict(selection=["/b.zip"], typed=["/b.zip"], picked=[], current="/b.zip",
                          listing=dict(path="/a.zip", entries=[1])), True, "开始解压"),
        ("空目录", dict(selection=["/a.zip"], typed=["/a.zip"], picked=[], current="/a.zip",
                       listing=dict(path="/a.zip", entries=[])), True, "开始解压"),
        ("多包批量", dict(selection=["/a.zip", "/b.zip"], typed=[], picked=["/a.zip", "/b.zip"],
                        current="/a.zip", listing=None), False, "批量解压"),
        # 输入框手输多个路径（未点打开加入）-> 批量解压按钮同样可用
        ("输入框多路径批量", dict(selection=["/a.zip", "/b.zip"], typed=["/a.zip", "/b.zip"],
                             picked=[], current="/a.zip", listing=None), False, "批量解压"),
        # 多包且旧单包列表仍在 -> 不误伤，仍可用
        ("多包+旧列表", dict(selection=["/a.zip", "/b.zip"], typed=[], picked=["/a.zip", "/b.zip"],
                          current="/b.zip", listing=dict(path="/a.zip", entries=[1])), False, "批量解压"),
        ("解压中", dict(selection=["/a.zip"], typed=["/a.zip"], picked=[], current="/a.zip",
                       listing=dict(path="/a.zip", entries=[1]), extracting=True), True, "开始解压"),
    ]
    for name, mock, want_disabled, want_text in mode_cases:
        got = run_mode(mode_fn, mock)
        check(name, got["disabled"] == want_disabled and got["text"] == want_text,
              f"disabled={got['disabled']} text={got['text']}", failed)

    print("\n== onExtractPrimary ==")
    # 输入框不为空：增加到已选列表、清空输入框、不列举
    r = run_click(click_fn, dict(typed=["/a.zip"], selection=["/a.zip"], picked=[], input="/a.zip"))
    check("输入不为空→增加", r["added"] == ["/a.zip"] and r["cleared"] and not r["listed"],
          f"added={r['added']} cleared={r['cleared']} listed={r['listed']}", failed)
    # 多个手输路径一起加入
    r = run_click(click_fn, dict(typed=["/a.zip", "/b.zip"], selection=["/a.zip", "/b.zip"],
                                 picked=[], input="/a.zip,/b.zip"))
    check("多路径一起增加", r["added"] == ["/a.zip", "/b.zip"] and not r["listed"],
          f"added={r['added']} listed={r['listed']}", failed)
    # 输入为空 + 恰好一个已选：列举内容
    r = run_click(click_fn, dict(typed=[], selection=["/a.zip"], picked=["/a.zip"], input=""))
    check("空输入+1已选→列举", r["listed"] and r["added"] is None,
          f"listed={r['listed']} added={r['added']}", failed)
    # 输入为空 + 零已选：提示，不列举
    r = run_click(click_fn, dict(typed=[], selection=[], picked=[], input=""))
    check("空输入+0已选→提示", not r["listed"] and r["toast"] is not None,
          f"listed={r['listed']} toast={r['toast']}", failed)
    # 输入为空 + 多已选：提示批量，不列举
    r = run_click(click_fn, dict(typed=[], selection=["/a.zip", "/b.zip"],
                                 picked=["/a.zip", "/b.zip"], input=""))
    check("空输入+多已选→提示批量", not r["listed"] and r["toast"] is not None,
          f"listed={r['listed']} toast={r['toast']}", failed)

    total = len(mode_cases) + 5
    print(f"\n{total - len(failed)}/{total} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
