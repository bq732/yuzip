"""可选功能回归：设置、自动尝试密码（当前输入与密码库条目各按设置编码）、嵌套递归、清理中间包、成功后删原包、内层密码弹窗、默认入口关联配置。

运行方式与 tests-regress.py 一致：
    YUZIP_7Z=/path/to/7zzs python3 tools/tests-features.py
测试根目录用 YUZIP_FEATURE_TMP 或 YUZIP_TMP 覆盖。
"""
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_SRC = os.path.join(HERE, os.pardir, "src")
ROOT_APP = os.path.join(HERE, os.pardir)
import testlib
ROOT = testlib.make_root("YuZip-feat-", ("YUZIP_FEATURE_TMP", "YUZIP_TMP"))
testlib.fresh_dir(ROOT)
_VAR = testlib.isolate(os.path.join(ROOT, "var"), ROOT_SRC)
if not os.environ.get("TRIM_API_TOKEN"):
    os.environ["YUZIP_DEV_NO_ACL"] = "1"
import server as server  # noqa: E402

testlib.require_7z(server, "/tmp/7zmac/7zzs")
_real = testlib.allow_test_root(server, ROOT)

ok, fail = [], []


def job():
    return {"id": "f%s" % os.urandom(3).hex(), "cancelled": False,
            "log": collections.deque(maxlen=300), "progress": 0,
            "proc": None, "procs": []}


def check(name, fn):
    try:
        r = fn()
        if r is False:
            raise AssertionError("布尔断言返回 False")
        ok.append(name)
        print("PASS", name, "" if r is None else str(r)[:120])
    except Exception as exc:
        fail.append((name, repr(exc)))
        print("FAIL", name, "->", repr(exc)[:500])


def raises(exc_type, fn, needle=None):
    try:
        fn()
    except exc_type as exc:
        if needle and needle not in str(exc):
            raise AssertionError("异常文案应含 %r，实际 %r" % (needle, str(exc)))
        return str(exc)
    raise AssertionError("应抛 %s，实际未抛" % exc_type.__name__)


def fresh_dir(path):
    """清空测试目录；拒绝删除 /、$HOME 或测试根之外的路径。"""
    return testlib.fresh_dir(path, _real)


def make_zip(path, entries):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries:
            zf.writestr(name, content)
    return path


def list_files(root):
    out = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            out.append(os.path.relpath(os.path.join(dirpath, name), root).replace("\\", "/"))
    return sorted(out)


def settings(uid=None, **kw):
    base = {"autoPassword": True, "autoPasswordCache": False, "autoPasswordCacheTtl": 60,
            "autoStartFromOpen": True,
            "recursiveExtract": False, "recursiveDepth": 3, "recursiveLimit": 200,
            "detectHiddenArchives": False, "cleanupNested": False, "keepHiddenCarriers": False,
            "deleteOriginal": False}
    base.update(kw)
    return server.update_settings(base, uid)


def run_extract_with_prompts(params, answers):
    """在线程里跑 do_extract，按顺序应答内层包密码提示。

    answers 项：("skip",) 或 ("ok", password, encoding)。
    返回 (job, box, waits)；box 为 {"ok":True,"result":...} 或 {"ok":False,"error":...}。
    """
    j = job()
    box = {}
    def runner():
        try:
            box["result"] = server.do_extract(j, params)
            box["ok"] = True
        except BaseException as exc:  # noqa: BLE001
            box["ok"] = False
            box["error"] = exc
    t = threading.Thread(target=runner, daemon=True)
    t.start()
    waits = []
    for ans in answers:
        deadline = time.time() + 15
        wait = None
        while time.time() < deadline:
            w = j.get("_pwd_wait")
            if w is not None and all(w is not x for x in waits) and not w["event"].is_set():
                wait = w
                break
            if not t.is_alive():
                break
            time.sleep(0.02)
        assert wait is not None, "等待内层包密码提示超时"
        waits.append(wait)
        if ans[0] == "skip":
            wait["result"] = {"action": "skip"}
        else:
            wait["result"] = {"action": "ok", "password": ans[1],
                              "passwordEncoding": ans[2] if len(ans) > 2 else ""}
        wait["event"].set()
    t.join(timeout=25)
    assert not t.is_alive(), "解压线程未结束"
    return j, box, waits


os.makedirs(ROOT + "/src", exist_ok=True)
with open(ROOT + "/src/hello.txt", "w", encoding="utf-8") as fh:
    fh.write("hello feature")

# 隔离所有持久化文件到本次测试目录。
server.SETTINGS_FILE = ROOT + "/var/settings.json"
server.VAULT_FILE = ROOT + "/var/passwords.json"
server.VAULT_KEY_FILE = server.VAULT_FILE + ".key"
server._VAULT_KEY = None
server._AUTO_PWD_CACHE.clear()

def _default_settings_off():
    s = server.get_settings()
    # 外层开关默认关闭；耗性能或改变清理结果的选项保持关闭
    for key in ("autoPassword", "autoStartFromOpen", "recursiveExtract", "deleteOriginal",
                "batchPassword", "protectResources", "pairVolumes",
                "detectHiddenArchives", "keepHiddenCarriers"):
        assert s[key] is False, (key, s)
    # 密码库尝试顺序默认智能排序
    assert s["passwordOrder"] == "smart", s
    # 下级行为选项默认开启，仅在上层开关开启时生效
    assert s["autoPasswordCache"] is True and s["autoPasswordCacheTtl"] == 60, s
    assert s["cleanupNested"] is True, s
    assert s["recursiveDepth"] == 3 and s["recursiveLimit"] == 200 and s["nestedBudgetMiB"] == 0, s
    return "outer switches and costly/deleting options default off; smart order; cache/cleanup on"
check("optional settings default off", _default_settings_off)


# ---------- 默认入口配置（只静态注册压缩包，含 exe；无隐写文件关联） ----------
def _default_entry_config_contract():
    # 默认入口配置：桌面入口 + 仅压缩包/归档及 exe 的打开方式入口，不含媒体/隐写类型。
    conf = json.load(open(os.path.join(ROOT_SRC, "ui-config.json"), encoding="utf-8"))
    urls = conf[".url"]
    assert set(urls.keys()) == {"com.yu.yuzip.Application", "com.yu.yuzip.Open"}, urls.keys()
    entry = urls["com.yu.yuzip.Open"]
    types = entry["fileTypes"]
    assert isinstance(types, list) and len(types) == len(set(types)), "fileTypes 不应重复"
    # 压缩包 + exe 默认关联
    for ext in ("zip", "7z", "rar", "tar", "gz", "exe"):
        assert ext in types, ext
    # 不注册任何常见媒体/隐写文件关联
    for ext in ("mp4", "mkv", "avi", "mov", "jpg", "jpeg", "png", "gif", "webp", "mp3", "wav", "flac"):
        assert ext not in types, "不应包含媒体/隐写类型: %s" % ext
    assert entry.get("noDisplay") is True and entry.get("allUsers") is True
    assert entry.get("gatewayPrefix") == "/app/com-yu-yuzip" and entry.get("gatewaySocket") == "app.sock"
    return "archive(+exe) entry only, no media/stego types"
check("default entry config: archives + exe only", _default_entry_config_contract)


def _settings_ui_autosave_contract():
    html = open(os.path.join(ROOT_SRC, "index.html"), encoding="utf-8").read()
    assert re.findall(r'data-tab="([^"]+)"', html) == ["extract", "create", "tasks", "settings"]
    assert 'id="panel-vault"' not in html
    panel = html.split('id="panel-settings"', 1)[1].split('</main>', 1)[0]
    assert re.findall(r"<h2>([^<]+)</h2>", panel) == ["密码库", "授权管理", "自动解压与密码", "清理与嵌套", "默认压缩与解压行为", "外观"]
    # 外观风格为分段按钮，直接提供 flat/glass 两个选项。
    for style in ("navStyle", "uiStyle"):
        options = panel.split('id="pref-%s"' % style, 1)[1].split('</div>', 1)[0]
        assert re.findall(r'data-value="([^"]+)"', options) == ["flat", "glass"], style
    for vault_id in ("vault-pass", "vault-label", "btn-vault-add", "vault-list"):
        assert panel.count('id="%s"' % vault_id) == 1, vault_id
    assert 'id="btn-save-settings"' not in html, "设置页不应保留手动保存按钮"
    assert "识别并解压隐藏压缩包（较慢）" in panel
    assert "记住已验证的密码" in panel
    assert "同一批解压共用已验证密码" in panel
    assert "一次批量解压的多个压缩包算同一批" in panel
    assert "保留隐藏压缩包载体" in panel
    assert "配对成功后原分卷也会自动删除" in panel
    assert "隐写" not in panel and "递归解压" not in panel
    # 自动解压与密码：自动开始解压在自动尝试密码前面；缓存选项包裹在可隐藏容器内
    assert panel.index('id="set-auto-start"') < panel.index('id="set-auto-password"')
    assert 'id="auto-password-cache-options"' in panel
    # 清理与嵌套：删除原包在最上面；递归选项包裹在可隐藏容器内；清理中间包紧接在程序资源目录之前
    assert panel.index('id="set-delete-original"') < panel.index('id="set-recursive"')
    assert 'id="recursive-options"' in panel
    ordered = ("set-recursive-depth", "set-recursive-limit", "set-nested-budget",
               "set-cleanup-nested", "set-protect-resources", "set-pair-volumes",
               "set-hidden-archives", "set-keep-carriers")
    positions = [panel.index('id="%s"' % i) for i in ordered]
    assert positions == sorted(positions), positions
    assert panel.index('id="set-recursive"') < positions[0]
    # 解压页本次选项：新增项与设置项默认值解耦，可单独调整
    extract_panel = html.split('id="panel-extract"', 1)[1].split('id="panel-create"', 1)[0]
    once_ids = ("once-clean", "once-protect-resources", "once-pair-volumes", "once-hidden", "once-carriers")
    once_pos = [extract_panel.index('id="%s"' % i) for i in once_ids]
    assert once_pos == sorted(once_pos), once_pos
    archive_js = open(os.path.join(ROOT_SRC, "app_modules", "11-archive.js"), encoding="utf-8").read()
    workspace_js = open(os.path.join(ROOT_SRC, "app_modules", "12-workspace.js"), encoding="utf-8").read()
    assert "protectResources: $('once-protect-resources').checked" in archive_js
    assert "pairVolumes: $('once-pair-volumes').checked" in archive_js
    assert "onceEdited.has('once-protect-resources')" in workspace_js
    assert "onceEdited.has('once-pair-volumes')" in workspace_js
    assert "识别并解压隐藏压缩包（较慢）" in extract_panel
    assert "保留隐藏压缩包载体" in extract_panel
    assert "once-keep').disabled = !s.deleteOriginal" not in workspace_js
    assert "ensureExtractAccess([path], dest, false)" not in workspace_js
    assert "ensureAccess({files:[path]})" in workspace_js
    css = open(os.path.join(ROOT_SRC, "style.css"), encoding="utf-8").read()
    assert "#set-recursive-limit{width:120px;max-width:120px}" in css
    assert "修改后自动保存" in html, html[html.find("panel-settings"):html.find("panel-settings")+500]
    for el_id in ("set-auto-password", "set-auto-password-cache", "set-auto-password-cache-ttl",
                  "set-auto-start", "set-recursive", "set-protect-resources", "set-pair-volumes",
                  "set-hidden-archives", "set-recursive-depth", "set-recursive-limit",
                  "set-cleanup-nested", "set-keep-carriers", "set-delete-original",
                  "once-protect-resources", "once-pair-volumes"):
        assert ('id="%s"' % el_id) in html, el_id
    feat = open(os.path.join(ROOT_SRC, "app_modules", "06b-features.js"), encoding="utf-8").read()
    assert "addEventListener('change', onSettingsChanged)" in feat
    assert "document.querySelectorAll('#panel-settings .settings-list input, #panel-settings .settings-list select')" in feat
    assert "cacheOptions.hidden = !autoPwd" in feat and "recursiveOptions.hidden = !recursive" in feat
    assert "btn-save-settings" not in feat
    return "no save button; change auto-saves all setting controls"
check("settings UI auto-save on change", _settings_ui_autosave_contract)


# ---------- 自动密码：当前输入与密码库条目按各自设定编码尝试 ----------
def _candidate_encoding():
    server.vault_remember(3100, "密码甲", "a")
    server.vault_remember(3100, "密码乙", "b")
    s = settings(autoPassword=True)
    cands = server.password_candidates(3100, "输入密码", "", s)
    assert [(c["password"], c["encoding"], c["source"]) for c in cands] == [
        ("输入密码", "utf-8", "input"), ("密码甲", "utf-8", "vault"), ("密码乙", "utf-8", "vault")
    ], cands
    gbk = server.password_candidates(3100, "输入密码", "GBK", s)
    assert [(c["password"], c["encoding"], c["source"]) for c in gbk] == [
        ("输入密码", "gbk", "input"), ("密码甲", "utf-8", "vault"), ("密码乙", "utf-8", "vault")
    ], gbk
    off = settings(autoPassword=False)
    assert server.password_candidates(3100, "输入密码", "", off) == []
    assert server.password_candidates(None, "abc", "utf-8", s) == [
        {"password": "abc", "encoding": "utf-8", "source": "input"}]
    return "input follows selected encoding; vault entries default to UTF-8"
check("password candidates: input encoding + vault (UTF-8)", _candidate_encoding)




def _retry_extra_auto_off():
    """关闭自动尝试时，任务当前输入（extra）仍会被尝试一次；已试过的字节不重试。"""
    off = settings(uid=3103, autoPassword=False)
    params = {"password": "外层密码", "passwordEncoding": ""}
    got = server._retry_passwords(3103, "/nonexistent/x.zip", params, off,
                                  extra={"password": "当前输入", "encoding": "gbk", "source": "input"})
    assert [(c["password"], c["encoding"], c["source"]) for c in got] == [
        ("当前输入", "gbk", "input")], got
    assert server._retry_passwords(3103, "/nonexistent/x.zip", params, off) == []
    dup = server._retry_passwords(3103, "/nonexistent/x.zip", params, off,
                                  extra={"password": "外层密码", "encoding": "utf-8", "source": "input"})
    assert dup == [], dup
    on = settings(uid=3103, autoPassword=True)
    server.vault_remember(3103, "库密码", "v")
    both = server._retry_passwords(3103, "/nonexistent/x.zip", {"password": "", "passwordEncoding": ""}, on,
                                   extra={"password": "当前输入", "encoding": "gbk", "source": "input"})
    assert [(c["password"], c["encoding"]) for c in both][:2] == [
        ("当前输入", "gbk"), ("库密码", "utf-8")], both
    return "auto off still tries task current input once"
check("retry candidates: task current input even when auto off", _retry_extra_auto_off)


def _vault_changes_keep_auto_cache():
    """密码库增删改不影响已匹配缓存；只有关闭缓存或自动尝试开关时才清空。"""
    uid = 3104
    p = make_zip(ROOT + "/cache_keep.zip", [("a.txt", b"a")])
    s = settings(uid=uid, autoPassword=True, autoPasswordCache=True)
    server._AUTO_PWD_CACHE.clear()
    server.vault_remember(uid, "old-vault-pwd", "旧密码")
    server.auto_password_cache_put(uid, p, {"password": "old-vault-pwd", "encoding": "utf-8", "source": "vault"},
                                   settings=s)
    assert server.auto_password_cache_get(uid, p, settings=s)["password"] == "old-vault-pwd"
    entry = [it for it in server.vault_list(uid) if it.get("password") == "old-vault-pwd"][0]
    server.vault_forget(uid, entry["id"])
    assert server.auto_password_cache_get(uid, p, settings=s)["password"] == "old-vault-pwd"
    server.vault_remember(uid, "pwd-a", "A")
    entry = [it for it in server.vault_list(uid) if it.get("password") == "pwd-a"][0]
    assert server.vault_update(uid, entry["id"], "pwd-b", "B")
    assert server.auto_password_cache_get(uid, p, settings=s)["password"] == "old-vault-pwd"
    server.update_settings({"autoPasswordCache": False}, uid=uid)
    assert server.auto_password_cache_get(uid, p, settings=server.get_settings(uid)) is None
    return "vault changes keep cache; switch off clears it"
check("vault changes keep auto-password cache", _vault_changes_keep_auto_cache)


def _cache_scope_and_labels():
    """任务缓存只属于当前任务；跨任务缓存默认关闭、需显式开启；来源标签区分密码库与缓存。"""
    uid = 3105
    p = make_zip(ROOT + "/cache_scope.zip", [("a.txt", b"a")])
    cand = {"password": "cached-only-pwd", "encoding": "utf-8", "source": "input"}
    off = settings(uid=uid, autoPassword=True, autoPasswordCache=False)
    server._AUTO_PWD_CACHE.clear()
    j1, j2 = job(), job()
    server.auto_password_cache_put(uid, p, cand, settings=off, job=j1)
    # 当前任务内可见；其他任务、无 job 都不可见
    assert server.auto_password_cache_get(uid, p, settings=off, job=j1)["password"] == "cached-only-pwd"
    assert server.auto_password_cache_get(uid, p, settings=off, job=j2) is None
    assert server.auto_password_cache_get(uid, p, settings=off) is None
    # 关闭跨任务缓存时不写全局缓存
    server.auto_password_cache_put(uid, p, cand, settings=off)
    assert server.auto_password_cache_get(uid, p, settings=off) is None
    # 开启后写入全局缓存，候选命中来源标记为 cache
    on = settings(uid=uid, autoPassword=True, autoPasswordCache=True, autoPasswordCacheTtl=15)
    server.auto_password_cache_put(uid, p, cand, settings=on)
    assert server.auto_password_cache_get(uid, p, settings=on)["password"] == "cached-only-pwd"
    assert server.auto_password_cache_get(3999, p, settings=on) is None
    cands = server._retry_passwords(uid, p, {"password": "", "passwordEncoding": ""}, on)
    assert cands and cands[0]["password"] == "cached-only-pwd" and cands[0]["source"] == "cache", cands
    # 不在密码库 -> “缓存”；仍在密码库 -> “密码库”
    assert server.auto_password_source_label("cache", uid=uid, password="cached-only-pwd") == "缓存"
    server.vault_remember(uid, "cached-only-pwd", "库内")
    assert server.auto_password_source_label("cache", uid=uid, password="cached-only-pwd") == "密码库"
    # 关闭缓存开关会清掉该用户跨任务缓存
    server.update_settings({"autoPasswordCache": False}, uid=uid)
    assert server.auto_password_cache_get(uid, p, settings=server.get_settings(uid)) is None
    # 重新开启缓存后，关闭自动尝试密码也会清掉缓存
    s_on = settings(uid=uid, autoPassword=True, autoPasswordCache=True)
    server.auto_password_cache_put(uid, p, cand, settings=s_on)
    assert server.auto_password_cache_get(uid, p, settings=s_on)["password"] == "cached-only-pwd"
    server.update_settings({"autoPassword": False}, uid=uid)
    assert server.auto_password_cache_get(uid, p, settings=s_on) is None
    return "task cache isolated; global cache opt-in; labels distinguish vault/cache"
check("cache scope, opt-in switch and source labels", _cache_scope_and_labels)


def _preview_password_cached():
    """预览时手动输入的密码验证成功后应写入缓存；无密码再打开时来源标注“缓存”，入库后标注“密码库”。"""
    uid = 3106
    z = ROOT + "/preview_cache.7z"
    subprocess.run([server.SEVENZ, "a", "-t7z", "-ppreview-pass", "-mhe=on", z,
                    ROOT + "/src/hello.txt"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert os.path.exists(z)
    s = settings(uid=uid, autoPassword=True, autoPasswordCache=True)
    server._AUTO_PWD_CACHE.clear()
    res, label = server.auto_list_with_password(
        job(), {"path": z, "uid": uid, "password": "preview-pass", "passwordEncoding": ""})
    assert label == "" and res.get("entries"), res.get("count")
    cached = server.auto_password_cache_get(uid, z, settings=s)
    assert cached and cached["password"] == "preview-pass", cached
    res2, label2 = server.auto_list_with_password(job(), {"path": z, "uid": uid})
    assert label2 == "缓存" and res2.get("autoPassword", {}).get("source") == "缓存", (
        label2, res2.get("autoPassword"))
    server.vault_remember(uid, "preview-pass", "库")
    server.auto_password_cache_put(uid, z, {"password": "preview-pass", "encoding": "utf-8", "source": "vault"},
                                   settings=s)
    res3, label3 = server.auto_list_with_password(job(), {"path": z, "uid": uid})
    assert label3 == "密码库", (label3, res3.get("autoPassword"))
    return "manual preview password cached; cache/vault labels correct"
check("preview password cached and labelled", _preview_password_cached)


def _auto_vault_wrong_input():
    z = ROOT + "/pwd.7z"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": z,
                              "fmt": "7z", "password": "s3cret-auto"})
    server.vault_remember(3002, "s3cret-auto", "库内密码")
    settings(autoPassword=True, recursiveExtract=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_auto2")
    r = server.do_extract(job(), {"path": z, "dest": out, "uid": 3002, "password": "wrong-input"})
    assert r.get("autoPassword", {}).get("used") is True, r
    assert r["autoPassword"]["source"] == "密码库", r["autoPassword"]
    assert os.path.exists(r["dest"] + "/hello.txt")
    return r["autoPassword"]
check("auto: wrong input falls back to vault", _auto_vault_wrong_input)


def _auto_list_header_encrypted():
    z = ROOT + "/hdr.7z"
    src = ROOT + "/src"
    subprocess.run([server.SEVENZ, "a", "-t7z", "-p" + "hdrpass", "-mhe=on", z, src],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert os.path.exists(z)
    server.vault_remember(3003, "hdrpass", "头加密")
    settings(autoPassword=True, recursiveExtract=False)
    server._AUTO_PWD_CACHE.clear()
    res, label = server.auto_list_with_password(job(), {"path": z, "uid": 3003})
    assert res.get("autoPassword", {}).get("used") is True, res.keys()
    assert res.get("count", 0) > 0 and label == "密码库", (label, res.get("count"))
    return "auto list via vault"
check("auto: encrypted-header 7z list via vault", _auto_list_header_encrypted)


def _auto_disabled_and_isolation():
    settings(autoPassword=False, recursiveExtract=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_auto3")
    raises(server.PasswordRequired, lambda: server.do_extract(
        job(), {"path": ROOT + "/pwd.7z", "dest": out, "uid": 3002, "password": "wrong-input"}))
    settings(autoPassword=True, recursiveExtract=False)
    server._AUTO_PWD_CACHE.clear()
    raises(server.PasswordRequired, lambda: server.do_extract(
        job(), {"path": ROOT + "/pwd.7z", "dest": out, "uid": 3999}))
    return "关闭开关/无库内匹配时仍提示密码"
check("auto disabled / user isolation", _auto_disabled_and_isolation)


def _manual_encoding_still_works():
    """手动在弹窗选择的密码编码可用。"""
    pwd = "某不知名网友分享"
    z = ROOT + "/manual_gbk.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": z,
                              "fmt": "zip", "password": pwd, "passwordEncoding": "gbk"})
    settings(autoPassword=False, recursiveExtract=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_manual_gbk")
    r = server.do_extract(job(), {"path": z, "dest": out, "uid": 3101,
                                  "password": pwd, "passwordEncoding": "gbk"})
    assert os.path.exists(r["dest"] + "/hello.txt"), r
    assert r.get("passwordEncoding") == "gbk", r.get("passwordEncoding")
    return "manual GBK password works"
check("manual password encoding supported", _manual_encoding_still_works)


# ---------- 嵌套递归 / 清理 / 删原包 ----------
def _build_nested_fixture(prefix):
    d = ROOT + "/" + prefix
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    level3 = make_zip(d + "/level3.zip", [("leaf.txt", b"leaf-data")])
    level2 = d + "/level2.zip"
    with zipfile.ZipFile(level2, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"level2-a")
        zf.write(level3, "level3.zip")
    level1 = d + "/level1.zip"
    with zipfile.ZipFile(level1, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("l1/b.txt", b"level1-b")
        zf.write(level2, "level2.zip")
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top-content")
        zf.write(level1, "level1.zip")
    return outer


def _nested_recursive_cleanup():
    outer = _build_nested_fixture("nest1")
    settings(autoPassword=True, recursiveExtract=True,
             recursiveDepth=3, cleanupNested=True, deleteOriginal=False)
    out = fresh_dir(ROOT + "/out_nest1")
    r = server.do_extract(job(), {"path": outer, "dest": out})
    files = list_files(out)
    assert any(f.endswith("top.txt") for f in files), files
    assert any(f.endswith("l1/b.txt") for f in files), files
    assert any(f.endswith("level2/a.txt") for f in files), files
    assert any(f.endswith("level3/leaf.txt") for f in files), files
    assert not any(f.endswith(".zip") for f in files), files
    assert r.get("nestedCount") == 3, r.get("nestedCount")
    assert r.get("nestedCleaned") == 3, r.get("nestedCleaned")
    assert os.path.exists(outer), "deleteOriginal=false 时不应删除原包"
    assert "递归解压" in r.get("note", ""), r.get("note")
    return files
check("recursive extract 3 levels + cleanup intermediates", _nested_recursive_cleanup)


def _nested_delete_original():
    outer = _build_nested_fixture("nest2")
    settings(autoPassword=True, recursiveExtract=True,
             recursiveDepth=3, cleanupNested=True, deleteOriginal=True)
    out = fresh_dir(ROOT + "/out_nest2")
    r = server.do_extract(job(), {"path": outer, "dest": out})
    assert r.get("originalDeleted") is True, r.get("note")
    assert not os.path.exists(outer), "全部成功后应删除原始压缩包"
    assert any(f.endswith("leaf.txt") for f in list_files(out))
    return "original deleted after full success"
check("delete original only after all layers succeed", _nested_delete_original)


def _settings_snapshot_isolation():
    uid = 6023
    outer = _build_nested_fixture("snap")
    settings(uid, recursiveExtract=True, recursiveDepth=3, cleanupNested=False, deleteOriginal=False)
    snapshot = server.get_settings(uid)
    # 运行中修改设置页：递归关闭且改为清理中间包，但已提交任务应沿用快照。
    server.update_settings({"recursiveExtract": False, "cleanupNested": True}, uid)
    out = fresh_dir(ROOT + "/out_snap")
    j = job()
    j.update(uid=uid, _settings_snapshot=dict(snapshot))
    r = server.do_extract(j, {"path": outer, "dest": out, "uid": uid})
    files = list_files(out)
    assert r.get("nestedCount") == 3 and not r.get("nestedCleaned"), r.get("note")
    assert any(f.endswith(".zip") for f in files), files
    # 新提任务读取新设置：不再递归内层包。
    out2 = fresh_dir(ROOT + "/out_snap2")
    r2 = server.do_extract(job(), {"path": outer, "dest": out2, "uid": uid})
    files2 = list_files(out2)
    assert not r2.get("nestedCount") and any(f.endswith(".zip") for f in files2), r2.get("note")
    # API 提交时也固定快照：作业登记后立即改设置页，作业仍按提交时配置运行。
    server.update_settings({"recursiveExtract": True, "recursiveDepth": 3, "cleanupNested": False}, uid)
    out3 = fresh_dir(ROOT + "/out_snap3")
    req = _FakeHandler("/api/extract", {"path": outer, "dest": out3}, str(uid))
    server.Handler.do_POST(req)
    assert req.code == 202, req.response_json()
    jid = req.response_json()["id"]
    server.update_settings({"recursiveExtract": False, "cleanupNested": True}, uid)
    view = _await_jobs([jid], uid)[0]
    assert view["ok"] and view["result"].get("nestedCount") == 3 and not view["result"].get("nestedCleaned"), view

def _nested_vault_test():
    d = ROOT + "/nest_vault"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    inner = d + "/inner.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": "inner-vault-pass"})
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top")
        zf.write(inner, "inner.zip")
    server.vault_remember(3102, "inner-vault-pass", "内层库密码")
    settings(autoPassword=True, recursiveExtract=True, recursiveDepth=3,
             cleanupNested=True, deleteOriginal=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_nest_vault")
    r = server.do_extract(job(), {"path": outer, "dest": out, "uid": 3102, "password": "outer-none"})
    files = list_files(out)
    assert any(f.endswith("hello.txt") for f in files), files
    assert not any(f.endswith("inner.zip") for f in files), files
    assert r.get("nestedCount") == 1 and r.get("nestedCleaned") == 1, r.get("note")
    return "nested vaulted UTF-8 password + cleanup ok"
check("nested fallback via vault (UTF-8) + cleanup", _nested_vault_test)


def _nested_manual_password_prompt():
    """内层包自动候选全失败 -> 弹窗等待输入：先输错一次再审，错误密码不落盘。"""
    d = ROOT + "/nest_prompt"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    inner = d + "/inner_enc.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": "inner-secret"})
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top")
        zf.write(inner, "inner_enc.zip")
    settings(autoPassword=False, recursiveExtract=True,
             recursiveDepth=3, cleanupNested=True, deleteOriginal=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_nest_prompt")
    j, box, waits = run_extract_with_prompts(
        {"path": outer, "dest": out, "uid": 5000},
        [("ok", "wrong-pwd", ""), ("ok", "inner-secret", "")])
    assert box["ok"], box
    assert len(waits) == 2, len(waits)
    assert waits[0]["promptId"] != waits[1]["promptId"]
    assert "密码或编码不正确" in waits[1]["message"], waits[1]["message"]
    r = box["result"]
    assert r.get("nestedCount") == 1, r.get("nestedCount")
    files = list_files(out)
    assert any(f.endswith("hello.txt") for f in files), files
    assert not any(f.endswith("inner_enc.zip") for f in files), "成功后应清理中间包: %r" % files
    assert os.path.exists(outer), "deleteOriginal=false 应保留原包"
    return "manual inner password re-prompt and unlock ok"
check("nested prompt: wrong then correct manual password", _nested_manual_password_prompt)


def _nested_plain_outer_preset_password():
    """外层无密码 + 提前设置密码 + 关闭自动尝试：内层同密码同编码直接解开，不需要弹窗。"""
    d = ROOT + "/nest_plain_preset"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    inner = d + "/inner_enc.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": "preset-inner-pass"})
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top")
        zf.write(inner, "inner_enc.zip")
    settings(uid=5032, autoPassword=False, recursiveExtract=True,
             recursiveDepth=3, cleanupNested=False, deleteOriginal=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_nest_plain_preset")
    j, box, waits = run_extract_with_prompts(
        {"path": outer, "dest": out, "uid": 5032,
         "password": "preset-inner-pass", "passwordEncoding": ""}, [])
    assert box["ok"], box
    assert not waits, waits
    r = box["result"]
    assert r.get("nestedCount") == 1, r
    assert any(f.endswith("hello.txt") for f in list_files(out)), list_files(out)
    return "outer without password reuses preset current input when auto off"
check("nested: plain outer reuses preset current input (auto off)", _nested_plain_outer_preset_password)


def _nested_sibling_reuses_manual_password():
    """关闭自动尝试：手动输入一次内层密码后，同级同密码内层包自动复用，不再弹窗。"""
    d = ROOT + "/nest_siblings"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    enc = []
    for name in ("a_enc.zip", "b_enc.zip"):
        p = d + "/" + name
        server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": p,
                                  "fmt": "zip", "password": "sibling-secret"})
        enc.append(p)
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top")
        for p in enc:
            zf.write(p, os.path.basename(p))
    settings(uid=5033, autoPassword=False, recursiveExtract=True,
             recursiveDepth=3, cleanupNested=False, deleteOriginal=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_nest_siblings")
    j, box, waits = run_extract_with_prompts(
        {"path": outer, "dest": out, "uid": 5033}, [("ok", "sibling-secret", "")])
    assert box["ok"], box
    assert len(waits) == 1, len(waits)
    r = box["result"]
    assert r.get("nestedCount") == 2, r
    files = list_files(out)
    assert sum(f.endswith("hello.txt") for f in files) >= 2, files
    return "manual inner password reused for sibling archive"
check("nested: manual inner password reused by sibling", _nested_sibling_reuses_manual_password)


def _nested_task_current_input_gbk():
    """外层由密码库自动匹配，内层为 GBK 编码密码：任务当前输入（含设定编码）应作为候选解开。"""
    d = ROOT + "/nest_task_gbk"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    inner_pwd = "某不知名网友分享"
    inner = d + "/inner_gbk.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": inner_pwd, "passwordEncoding": "gbk"})
    outer = d + "/outer.7z"
    server.do_archive(job(), {"sources": [inner], "output": outer,
                              "fmt": "7z", "password": "outer-extra-pass"})
    server.vault_remember(5031, "outer-extra-pass", "外层")
    settings(uid=5031, autoPassword=True, recursiveExtract=True, recursiveDepth=3,
             cleanupNested=False, deleteOriginal=False)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_nest_task_gbk")
    j, box, waits = run_extract_with_prompts(
        {"path": outer, "dest": out, "uid": 5031,
         "password": inner_pwd, "passwordEncoding": "gbk"}, [])
    assert box["ok"], box
    assert not waits, waits
    r = box["result"]
    assert r.get("nestedCount") == 1, r
    assert any(f.endswith("hello.txt") for f in list_files(out)), list_files(out)
    return "task current input (GBK) unlocks inner after outer vault match"
check("nested: task current input with GBK encoding", _nested_task_current_input_gbk)


def _nested_skip_keeps_original():
    d = ROOT + "/nest_skip"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    inner = d + "/needpwd.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": "unknown-secret-pwd"})
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top")
        zf.write(inner, "needpwd.zip")
        zf.write(make_zip(d + "/other.zip", [("extra.txt", b"x")]), "other.zip")
    settings(uid=5001, autoPassword=True, recursiveExtract=True, recursiveLimit=1,
             recursiveDepth=3, cleanupNested=True, deleteOriginal=True)
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_nest_skip")
    j, box, waits = run_extract_with_prompts(
        {"path": outer, "dest": out, "uid": 5001}, [("skip",)])
    assert box["ok"], box
    assert len(waits) == 1
    r = box["result"]
    files = list_files(out)
    assert any(f.endswith("needpwd.zip") for f in files), files
    assert any(f.endswith("top.txt") for f in files), files
    assert r.get("originalDeleted") is False, r.get("originalDeleted")
    assert os.path.exists(outer), "内层未解开时必须保留原始压缩包"
    assert r["nestedSkipped"] == ["needpwd.zip", "other.zip"] and r["nestedLimitReached"], r
    assert any(f.endswith("other.zip") for f in files) and not r.get("nestedCount"), files
    assert "跳过内层压缩包" in r.get("note", ""), r.get("note")
    assert "保留原始压缩包" in r.get("note", ""), r.get("note")
    return r.get("note")
check("nested prompt skip keeps intermediate and original archive", _nested_skip_keeps_original)


def _nested_skips_docx():
    d = ROOT + "/nest4"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    docx = d + "/report.docx"
    make_zip(docx, [("word/document.xml", b"<w:document/>")])
    outer = d + "/outer.zip"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top.txt", b"top")
        zf.write(docx, "report.docx")
    settings(autoPassword=True, recursiveExtract=True,
             recursiveDepth=3, cleanupNested=True, deleteOriginal=False)
    out = fresh_dir(ROOT + "/out_nest4")
    r = server.do_extract(job(), {"path": outer, "dest": out})
    files = list_files(out)
    assert any(f.endswith("report.docx") for f in files), files
    assert not any("word/document.xml" in f or "report/" in f for f in files), files
    assert not r.get("nestedCount"), r.get("nestedCount")
    return "docx container untouched"
check("docx-like ZIP containers are not treated as nested archives", _nested_skips_docx)


def _nested_depth_limit():
    outer = _build_nested_fixture("nest5")
    settings(autoPassword=True, recursiveExtract=True,
             recursiveDepth=1, cleanupNested=True, deleteOriginal=True)
    out = fresh_dir(ROOT + "/out_nest5")
    r = server.do_extract(job(), {"path": outer, "dest": out})
    files = list_files(out)
    assert any(f.endswith("l1/b.txt") for f in files), files
    assert any(f.endswith("level2.zip") for f in files), files
    assert not any(f.endswith("level2/a.txt") for f in files), files
    assert any(f.endswith("level1.zip") for f in files), "更深层未处理时应保留中间包: %r" % files
    assert os.path.exists(outer), "超过层数视为未全部完成，应保留原包"
    assert r.get("originalDeleted") is False
    assert r.get("nestedDepthLimited"), r.get("note")
    return r.get("note")
check("depth limit stops recursion and keeps archives", _nested_depth_limit)


def _nested_package_limit():
    outer = _build_nested_fixture("nest_limit")
    for limit in (2, 3):
        settings(recursiveExtract=True, recursiveLimit=limit, cleanupNested=True, deleteOriginal=True)
        out = fresh_dir(ROOT + "/out_limit_%d" % limit)
        result = server.do_extract(job(), {"path": outer, "dest": out})
        files = list_files(out)
        assert result["nestedCount"] == limit, result
        if limit == 2:
            assert result["nestedLimitReached"] and result["nestedSkipped"] == ["level3.zip"], result
            assert all(any(f.endswith(name) for f in files)
                       for name in ("level1.zip", "level2.zip", "level3.zip", "a.txt", "b.txt")), files
            assert not result["originalDeleted"] and os.path.isfile(outer)
        else:
            assert not result.get("nestedLimitReached") and result["nestedCleaned"] == 3, result
            assert result["originalDeleted"] and not os.path.exists(outer)
    return "per-task cap shared by all levels; exact limit permits cleanup"
check("nested package limit and exact boundary", _nested_package_limit)


def _recursive_off():
    outer = _build_nested_fixture("nest6")
    settings(autoPassword=True, recursiveExtract=False,
             recursiveDepth=3, cleanupNested=True, deleteOriginal=False)
    out = fresh_dir(ROOT + "/out_nest6")
    r = server.do_extract(job(), {"path": outer, "dest": out})
    files = list_files(out)
    assert any(f.endswith("level1.zip") for f in files), files
    assert not any(f.endswith("l1/b.txt") for f in files), files
    assert not r.get("nestedCount")
    return "recursion off keeps inner zip"
check("recursiveExtract=false leaves nested archives untouched", _recursive_off)


# ---------- API ----------
class _FakeRFile:
    def __init__(self, raw):
        self.b = raw
    def read(self, n):
        return self.b[:n]


class _FakeWFile:
    def __init__(self):
        self.buf = b""
    def write(self, b):
        self.buf += b


class _FakeHandler:
    def __init__(self, path, data=None, uid="5000"):
        self.path = path
        self._data = data
        body = b"" if data is None else json.dumps(data).encode("utf-8")
        self.headers = {"Content-Length": str(len(body)), "Content-Type": "application/json"}
        self.rfile = _FakeRFile(body)
        self.wfile = _FakeWFile()
        self._uid_val = uid
        self.code = None
    def _path(self):
        return self.path
    def _uid(self):
        return self._uid_val
    def send_response(self, code):
        self.code = code
    def send_header(self, *a):
        pass
    def end_headers(self):
        pass
    def log_message(self, *a):
        pass
    def response_json(self):
        return json.loads(self.wfile.buf.decode("utf-8"))


def _appearance_settings():
    uid = 5018
    server.update_settings({"recursiveDepth": 4}, uid=uid)
    original = server.get_settings(uid)
    assert original["navStyle"] == original["uiStyle"] == "flat"
    for nav, ui in (("glass", "flat"), ("glass", "glass"), ("flat", "glass"), ("flat", "flat")):
        for key, value in (("navStyle", nav), ("uiStyle", ui)):
            if server.get_settings(uid)[key] != value:
                h = _FakeHandler("/api/settings", {key: value}, uid=str(uid))
                server.Handler.do_POST(h)
                assert h.response_json()["ok"]
        saved = server.get_settings(uid)
        assert (saved["navStyle"], saved["uiStyle"]) == (nav, ui)
        assert saved["recursiveDepth"] == 4
        other = server.get_settings(5019)
        assert other["navStyle"] == other["uiStyle"] == "flat"
    for key in ("navStyle", "uiStyle"):
        h = _FakeHandler("/api/settings", {key: "invalid"}, uid=str(uid))
        server.Handler.do_POST(h)
        assert h.code == 400
    return "flat by default, independent, account scoped, validated"
check("appearance settings", _appearance_settings)


def _api_settings():
    h = _FakeHandler("/api/config", uid=None)
    h._uid_val = "5000"
    server.Handler.do_GET(h)
    body = h.response_json()
    assert body["ok"] and "autoPassword" in body["settings"], body.keys()
    h2 = _FakeHandler("/api/settings", {"autoPassword": False, "recursiveDepth": 4})
    server.Handler.do_POST(h2)
    b2 = h2.response_json()
    assert b2["ok"] and b2["settings"]["autoPassword"] is False, b2
    assert b2["settings"]["recursiveDepth"] == 4, b2
    assert server.get_settings(5000)["recursiveDepth"] == 4
    assert server.get_settings(5002)["recursiveDepth"] == 3
    server.update_settings({"deleteOriginal": True}, uid=5000)
    assert server.get_settings(5000)["deleteOriginal"]
    assert not server.get_settings(5002)["deleteOriginal"]
    h3 = _FakeHandler("/api/settings", {"recursiveDepth": 99})
    server.Handler.do_POST(h3)
    assert h3.code == 400, (h3.code, h3.wfile.buf)
    server.update_settings({"autoPassword": True, "recursiveDepth": 3})
    return "config/settings API ok"
check("API /api/config + /api/settings", _api_settings)


def _api_hidden_archives():
    for key in ("detectHiddenArchives", "keepHiddenCarriers"):
        h = _FakeHandler("/api/settings", {key: True})
        server.Handler.do_POST(h)
        assert h.code == 200 and h.response_json()["settings"][key]
        assert server.get_settings(5000)[key]
        assert not server.get_settings(5002)[key]
        h = _FakeHandler("/api/settings", {key: "false"})
        server.Handler.do_POST(h)
        assert h.code == 400 and server.get_settings(5000)[key]
        server.update_settings({key: False}, uid=5000)
check("API hidden detection boolean and user isolation", _api_hidden_archives)


def _api_recursive_limit():
    for value in (1, 10000, 345):
        h = _FakeHandler("/api/settings", {"recursiveLimit": value})
        server.Handler.do_POST(h)
        assert h.code == 200 and h.response_json()["settings"]["recursiveLimit"] == value
        assert server.get_settings(5000)["recursiveLimit"] == value
        assert server.get_settings(5002)["recursiveLimit"] == 200
    for value in (0, -1, 10001, 1.5, True, "300", None):
        h = _FakeHandler("/api/settings", {"recursiveLimit": value})
        server.Handler.do_POST(h)
        assert h.code == 400, (value, h.code)
        assert server.get_settings(5000)["recursiveLimit"] == 345
    return "validated integer range and user isolation"
check("API nested package limit", _api_recursive_limit)


def _api_list_auto():
    server.update_settings({"autoPassword": True})
    server._AUTO_PWD_CACHE.clear()
    h = _FakeHandler("/api/list", {"path": ROOT + "/hdr.7z", "uid": 3003}, uid="3003")
    server.Handler.do_POST(h)
    body = h.response_json()
    assert body.get("ok") and body.get("autoPassword"), body.keys()
    assert body["autoPassword"]["used"] is True
    return body["autoPassword"]
check("API /api/list auto password via vault", _api_list_auto)


def _api_job_password():
    """校验 /api/job-password 的 promptId/uid/action 处理。"""
    jid = server.new_job("extract", "test", 6000, {})
    w = {"event": threading.Event(), "promptId": "p1", "name": "x.zip", "message": "m", "result": None}
    with server.JOBS_LOCK:
        server.JOBS[jid]["_pwd_wait"] = w

    def post(data, uid="6000"):
        h = _FakeHandler("/api/job-password", data, uid=uid)
        server.Handler.do_POST(h)
        return h

    assert post({"id": jid, "promptId": "p1", "password": "x"}, uid="7000").code == 400
    assert post({"id": jid, "promptId": "bad", "password": "x"}).code == 400
    h = post({"id": jid, "promptId": "p1", "password": "secret", "passwordEncoding": "gbk"})
    assert h.code == 200, h.code
    assert w["event"].is_set() and w["result"] == {"action": "ok", "password": "secret",
                                                   "passwordEncoding": "gbk"}, w
    with server.JOBS_LOCK:
        server.JOBS.pop(jid, None)
    return "job-password endpoint ok"
check("API /api/job-password validation & result", _api_job_password)

def _make_sfx(name, header=False, padding=1024):
    # 只拼接前缀，测试和服务端都不执行 EXE。
    d = Path(ROOT, name)
    d.mkdir(exist_ok=True)
    (d / "folder").mkdir(exist_ok=True)
    (d / "folder" / "text.txt").write_bytes(b"encrypted data")
    subprocess.run([server.SEVENZ, "a", "-t7z", "-psfx-secret",
                    "-mhe=" + ("on" if header else "off"), "data.7z", "folder"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    stub = b"MZ" + server.SEVENZ_SIGNATURE + bytes(40)  # 壳代码里的假签名
    exe = d / "archive.exe"
    exe.write_bytes(stub.ljust(padding, b"\0") + (d / "data.7z").read_bytes())
    return str(exe)


def _sfx_format():
    settings(autoPassword=False)
    exe = _make_sfx("long-stub", padding=9 * 1024 * 1024 - 3)
    for ext in ("exe", "7Z", "zip", "tar.gz", "bin"):
        path = os.path.splitext(exe)[0] + "." + ext
        if path != exe:
            os.link(exe, path)
        probe = server.probe_archive(path)
        assert probe["format"] == "7z" and not probe["zip"] and not probe.get("fromSuffix"), probe
        listing = server.do_list(job(), {"path": path})
        assert not listing["fromSuffix"] and not listing["notice"]
        assert "folder/text.txt" in [e["Path"] for e in listing["entries"]]
    fake = Path(ROOT, "ordinary.exe")
    fake.write_bytes(b"MZ" + server.SEVENZ_SIGNATURE + bytes(128))
    raises(ValueError, lambda: server.probe_archive(str(fake)), "无法识别")
    result = server.do_extract(job(), {"path": exe, "password": "sfx-secret",
                                       "dest": ROOT + "/sfx-long-out"})
    assert Path(result["dest"], "text.txt").read_bytes() == b"encrypted data"
check("7z SFX: long stub, boundary, misleading extensions and false signature", _sfx_format)


def _sfx_password(header, fallback=False):
    settings(autoPassword=True, autoPasswordCache=True)
    name = "sfx-" + ("fallback" if fallback else "header" if header else "data")
    path = _make_sfx(name, header)
    if fallback:
        os.rename(path, path + ".7z")
        path += ".7z"
    uid = 6200 + int(header) + 2 * int(fallback)
    dest = ROOT + "/out-" + name
    os.makedirs(dest)
    Path(dest, "keep.txt").write_bytes(b"existing")
    params = {"path": path, "dest": dest, "uid": uid}
    server.vault_remember(uid, "bad-first")
    h = _FakeHandler("/api/list", {"path": path}, uid=str(uid))
    server.Handler.do_POST(h)
    assert h.code == 401 and h.response_json().get("needPassword"), h.response_json()
    assert server.auto_password_cache_get(uid, path) is None
    assert server.precheck_batch([path], "wrong", uid=uid)["wrongPassword"] == [path]
    jid = server.new_job("extract", name, uid, params)
    server.worker(jid, server.do_extract, dict(params, password="wrong"))
    view = server.job_view(jid, uid)
    assert view["needPassword"] and not view["ok"], view
    assert list_files(dest) == ["keep.txt"] and server.auto_password_cache_get(uid, path) is None
    server.vault_remember(uid, "sfx-secret")
    listed, label = server.auto_list_with_password(job(), params)
    assert label == "密码库" and listed["fromSuffix"] == fallback
    assert "sfx-secret" not in str(listed)
    assert server.auto_password_cache_get(uid, path)["password"] == "sfx-secret"
    server._AUTO_PWD_CACHE.clear()
    result = server.do_extract(job(), params)
    assert result["autoPassword"]["used"] and not result.get("partial"), result
    assert Path(dest, "folder/text.txt").read_bytes() == b"encrypted data"
    assert Path(dest, "keep.txt").read_bytes() == b"existing"


def _sfx_fallback():
    # 模拟魔数探测未命中，列目录、验密、实际解压仍调用真实 7-Zip。
    with patch.object(server, "_prefixed_7z_and_rar_offsets", return_value=(-1, -1)):
        _sfx_password(False, fallback=True)


check("7z SFX: encrypted data, API prompt, worker retry and vault", lambda: _sfx_password(False))
check("7z SFX: encrypted headers and vault", lambda: _sfx_password(True))
check("7z suffix fallback: encrypted data and vault", _sfx_fallback)


def _parallel_layout():
    # 两个任务在任一输出目录创建之前同时选中相同顶层名。
    jobs = [job(), job()]
    try:
        layouts = [server._smart_layout("same.7z", {"autoRename": True}, ROOT,
                                        [{"Path": "shared/file.txt"}], j) for j in jobs]
        assert layouts[0]["final"] != layouts[1]["final"] and layouts[1]["staging"]
    finally:
        for j in jobs:
            server._release_claim(j.pop("_claim", None))
check("parallel jobs claim the first output name before mkdir", _parallel_layout)


def _selected_nested_password(outer_fmt, inner_fmt, use_vault=True):
    # 用真实归档验证外层只选择某个文件，内层必须独立验密，不能继承外层成员过滤器。
    uid = 7200 + {"zip": 1, "7z": 2, "exe": 3}[inner_fmt] + (0 if use_vault else 10)
    d = Path(ROOT, "pick-" + str(uid))
    (d / "folder").mkdir(parents=True)
    (d / "plain.txt").write_bytes(b"unselected")
    (d / "leaf.txt").write_bytes(b"selected")
    inner = "folder/chosen." + inner_fmt
    fmt = "7z" if inner_fmt == "exe" else inner_fmt
    subprocess.run([server.SEVENZ, "a", "-t" + fmt, "-pinner-key", "inner." + fmt, "leaf.txt"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL)
    data = (d / ("inner." + fmt)).read_bytes()
    (d / inner).write_bytes((b"MZ" + bytes(1024) if inner_fmt == "exe" else b"") + data)
    make_zip(d / "folder/ignore.zip", [("ignored.txt", b"not selected")])
    outer = d / ("outer." + outer_fmt)
    subprocess.run([server.SEVENZ, "a", "-t" + outer_fmt, "-pouter-key", outer.name, "folder", "plain.txt"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL)
    settings(uid, recursiveExtract=True, autoPassword=True, cleanupNested=True, deleteOriginal=True)
    for password in ["wrong-first", "outer-key"] + (["inner-key"] if use_vault else []):
        server.vault_remember(uid, password)
    params = {"uid": uid, "path": str(outer), "dest": str(d / "out"), "members": [inner]}
    server.auto_list_with_password(job(), params)
    with patch.object(server, "_prompt_nested_password",
                      return_value={"action": "ok", "password": "inner-key"}) as prompt:
        result = server.do_extract(job(), params)
    assert prompt.call_count == (0 if use_vault else 1), (prompt.call_count, result.get("note"))
    assert result["autoPassword"]["used"], result.get("note")
    assert result.get("nestedCount") == 1 and result["nestedCleaned"] == 1, result.get("note")
    assert outer.is_file() and not result["originalDeleted"], result.get("note")
    files = list_files(d / "out")
    assert len(files) == 1 and files[0].endswith("leaf.txt"), files
    assert (d / "out" / files[0]).read_bytes() == b"selected"
    return "only selected archive extracted, outer retained"


check("selected encrypted ZIP in encrypted 7z", lambda: _selected_nested_password("7z", "zip"))
check("selected encrypted 7z in encrypted ZIP", lambda: _selected_nested_password("zip", "7z"))
check("selected 7z SFX in encrypted ZIP", lambda: _selected_nested_password("zip", "exe"))
check("selected nested archive prompts on vault miss", lambda: _selected_nested_password("7z", "7z", False))


def _selected_literal_nested():
    d = Path(ROOT, "literal")
    inner = make_zip(d / "inner.zip", [("leaf.txt", b"only one")]).read_bytes()
    outer = make_zip(d / "outer.zip", [("a?.zip", inner), ("ab.zip", inner), ("plain.exe", b"MZ" + bytes(1024))])
    settings(recursiveExtract=True, cleanupNested=True, deleteOriginal=True)
    r = server.do_extract(job(), {"path": str(outer), "dest": str(d / "out"),
                                  "members": ["a?.zip", "plain.exe"]})
    assert r.get("nestedCount") == 1 and not r.get("nestedFailed"), r.get("note")
    assert list_files(r["dest"]) == ["a?/leaf.txt", "plain.exe"], list_files(r["dest"])
    assert outer.is_file() and not r["originalDeleted"]
check("selected literal wildcard does not expand other archives; plain EXE untouched", _selected_literal_nested)


def _hidden_filter():
    d = Path(ROOT, "hidden_filter")
    data = make_zip(d / "source.zip", [("data.txt", b"payload")]).read_bytes()
    carriers = {"photo.JPG": data, "audio.mp3": b"ID3" + bytes(128) + data, "noext": data,
                "clip.mp4": b"\0\0\0\x18ftypisom" + bytes(80) + data}
    other = {"normal.png": b"\x89PNG\r\n\x1a\n" + bytes(128), "music.wav": b"RIFF" + bytes(64)}
    for ext in ("docx", "xlsx", "pptx", "apk", "jar", "epub", "z01", "002", "part2.rar"):
        other["ignore." + ext] = data
    paths = []
    for name, content in {**carriers, **other}.items():
        (d / name).write_bytes(content)
        paths.append(str(d / name))
    with patch.object(server, "detect_format", wraps=server.detect_format) as detect:
        assert not server._nested_archive_candidates(paths, {}, job())
        detect.assert_not_called()
    opts = settings(recursiveExtract=True, detectHiddenArchives=True, cleanupNested=True, keepHiddenCarriers=True)
    expected = sorted(str(d / k) for k in carriers)
    assert server._nested_archive_candidates(paths, opts, job()) == expected
    raises(RuntimeError, lambda: server._nested_archive_candidates(paths, opts, {"cancelled": True}), "取消")
    outer = make_zip(d / "outer.zip", list({**carriers, **other}.items()))
    result = server.do_extract(job(), {"path": str(outer), "dest": str(d / "out")})
    out = Path(result["dest"])
    assert result.get("nestedCount") == result.get("nestedHidden") == len(carriers), result.get("note")
    assert not result.get("nestedCleaned") and not result.get("nestedFailed"), result.get("note")
    assert len(list(out.rglob("data.txt"))) == len(carriers), list_files(out)
    assert all((out / name).read_bytes() == data for name, data in {**carriers, **other}.items())
check("disguised ZIP carriers retained, ordinary files and containers excluded", _hidden_filter)


def _hidden_encrypted_layers():
    d = Path(ROOT, "hidden_layers")
    d.mkdir()
    (d / "leaf.txt").write_bytes(b"the leaf")
    subprocess.run([server.SEVENZ, "a", "-t7z", "-pleaf-key", "-mhe=on", "leaf.7z", "leaf.txt"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL)
    image = b"\x89PNG\r\n\x1a\n" + bytes(300) + (d / "leaf.7z").read_bytes()
    (d / "picture.png").write_bytes(image)
    subprocess.run([server.SEVENZ, "a", "-tzip", "-pmiddle-key", "middle.zip", "picture.png"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL)
    video = b"\0\0\0\x18ftypisom" + bytes(128) + (d / "middle.zip").read_bytes()
    outer = make_zip(d / "outer.zip", [("movie.mp4", video), ("other.jpg", image)])
    uid = 7600
    for secret in ("wrong-first", "middle-key", "leaf-key"):
        server.vault_remember(uid, secret)
    params = {"path": str(outer), "uid": uid, "members": ["movie.mp4"]}
    for mode, recursive, hidden in (("off", True, False), ("disabled", False, True), ("on", True, True)):
        settings(uid, recursiveExtract=recursive, detectHiddenArchives=hidden, autoPassword=True,
                 cleanupNested=True, keepHiddenCarriers=True, deleteOriginal=True)
        with patch.object(server, "_prompt_nested_password", return_value={"action": "skip"}) as prompt:
            r = server.do_extract(job(), dict(params, dest=str(d / mode)))
        prompt.assert_not_called()
        out = Path(r["dest"])
        assert outer.is_file() and not r["originalDeleted"] and not (out / "other.jpg").exists()
        assert (out / "movie.mp4").read_bytes() == video
        if mode != "on":
            assert list_files(out) == ["movie.mp4"], list_files(out)
            continue
        assert r.get("nestedCount") == r.get("nestedHidden") == 2, r.get("note")
        assert (out / "movie/picture.png").read_bytes() == image
        assert (out / "movie/picture/leaf.txt").read_bytes() == b"the leaf"
        assert not r.get("nestedCleaned")
check("selected MP4 ZIP to PNG 7z with different vault passwords, both switches required",
      _hidden_encrypted_layers)


def _hidden_limits():
    d = Path(ROOT, "hidden_limits")
    data = make_zip(d / "leaf.zip", [("leaf.txt", b"data")]).read_bytes()
    middle = make_zip(d / "mid.zip", [("leaf.jpg", data)]).read_bytes()
    outer = make_zip(d / "outer.zip", [("mid.zip", middle)])
    for mode, depth, limit in (("depth", 1, 2), ("count", 2, 1), ("ok", 2, 2)):
        settings(recursiveExtract=True, detectHiddenArchives=True, recursiveDepth=depth, recursiveLimit=limit,
                 cleanupNested=True, keepHiddenCarriers=True, deleteOriginal=True)
        r = server.do_extract(job(), {"path": str(outer), "dest": str(d / mode)})
        out = Path(r["dest"])
        assert (out / "mid/leaf.jpg").read_bytes() == data
        if mode == "ok":
            assert r["nestedCleaned"] == r["nestedHidden"] == 1 and r["nestedCount"] == 2
            assert not (out / "mid.zip").exists() and not outer.exists()
            assert (out / "mid/leaf/leaf.txt").is_file()
        else:
            assert r["nestedDepthLimited" if mode == "depth" else "nestedLimitReached"], r.get("note")
            assert (out / "mid.zip").exists() and outer.exists() and not r.get("nestedCleaned")
            assert not (out / "mid/leaf/leaf.txt").exists()
check("hidden and regular archives share depth, count and cleanup rules", _hidden_limits)


def _hidden_cleanup_options():
    d = Path(ROOT, "hidden_cleanup")
    leaf = make_zip(d / "leaf.zip", [("result.txt", b"ok")]).read_bytes()
    mid = make_zip(d / "mid.zip", [("photo.jpg", leaf)]).read_bytes()
    outer = make_zip(d / "outer.zip", [("movie.mp4", mid), ("ignored", b"not selected")])
    for name, cleanup, keep in (("off", False, False), ("clean", True, False), ("keep", True, True)):
        settings(recursiveExtract=True, detectHiddenArchives=True, cleanupNested=cleanup,
                 keepHiddenCarriers=keep, deleteOriginal=True)
        r = server.do_extract(job(), {"path": str(outer), "members": ["movie.mp4"], "dest": str(d / name)})
        out = Path(r["dest"])
        assert outer.exists() and not r["originalDeleted"] and r["nestedHidden"] == 2
        assert (out / "movie/photo/result.txt").read_bytes() == b"ok"
        for path in (out / "movie.mp4", out / "movie/photo.jpg"):
            assert path.exists() == (not cleanup or keep), (name, path)
        assert r.get("nestedCleaned", 0) == (2 if cleanup and not keep else 0)
check("successful hidden layers follow cleanup unless keep carriers is enabled", _hidden_cleanup_options)


def _hidden_password_skip():
    d = Path(ROOT, "hidden_skip")
    d.mkdir()
    (d / "leaf").write_bytes(b"data")
    subprocess.run([server.SEVENZ, "a", "-t7z", "-pnot-in-vault", "data.7z", "leaf"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL)
    data = (d / "data.7z").read_bytes()
    outer = make_zip(d / "outer.zip", [("music.mp3", data)])
    uid = 7601
    server.vault_remember(uid, "wrong")
    settings(uid, recursiveExtract=True, detectHiddenArchives=True, cleanupNested=True, deleteOriginal=True)
    _, box, waits = run_extract_with_prompts({"path": str(outer), "uid": uid, "dest": str(d / "out")},
                                             [("skip",)])
    assert box["ok"] and len(waits) == 1 and waits[0]["name"] == "music.mp3", box
    result = box["result"]
    assert outer.exists() and result["nestedSkipped"] == ["music.mp3"] and not result["originalDeleted"]
    assert (Path(result["dest"]) / "music.mp3").read_bytes() == data
check("hidden archive vault miss prompts, skipping keeps both files", _hidden_password_skip)


def _delete_requires_full_extract():
    settings(deleteOriginal=True)
    arc = make_zip(ROOT + "/retain.zip", [("a.txt", "one"), ("b.txt", "two")])
    params = {"path": arc, "dest": ROOT + "/out-retain"}
    first = server.do_extract(job(), dict(params, members=["a.txt"]))
    assert not first["originalDeleted"] and os.path.exists(arc)
    second = server.do_extract(job(), params)
    assert second.get("skipped") == 1 and not second["originalDeleted"] and os.path.exists(arc)
    original = server._original_identity(arc)
    replacement = make_zip(ROOT + "/new.zip", [("new.txt", "new")])
    os.replace(replacement, arc)
    result = {"files": 2}
    server._apply_post_extract_options(job(), params, result, [], server.get_settings(), original)
    assert not result["originalDeleted"] and os.path.exists(arc)
check("keep original after selection or partial skip", _delete_requires_full_extract)


def _batch_post(uid, paths, **kw):
    h = _FakeHandler("/api/batch-extract", dict(kw, paths=paths), str(uid))
    server.Handler.do_POST(h)
    assert h.code == 202, h.response_json()
    return h.response_json()["ids"]


def _await_jobs(ids, uid, extra=0):
    deadline = time.monotonic() + 18
    while time.monotonic() < deadline:
        jobs = server.list_jobs(uid)
        relevant = [j for j in jobs if j["id"] in ids or (extra and j["title"].startswith("分卷配对 "))]
        if len(relevant) == len(ids) + extra and all(j["done"] for j in relevant):
            return relevant
        time.sleep(.03)
    raise AssertionError([(j["title"], j["stage"], j["error"]) for j in jobs])


def _batch_shared():
    uid = 6011
    settings(uid, batchPassword=True, recursiveExtract=True)
    d = Path(fresh_dir(ROOT + "/batchshared"))
    d.mkdir()
    secret = "same-pass-987"
    inner = str(d / "inner.zip")
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": secret})
    paths = [make_zip(str(d / (name + ".zip")), [("child.zip", Path(inner).read_bytes())])
             for name in ("one", "two", "three")]
    with patch.object(server, "_prompt_nested_password",
                      return_value={"action": "ok", "password": secret}) as prompt:
        ids = _batch_post(uid, paths)
        jobs = _await_jobs(ids, uid)
        assert prompt.call_count == 1, prompt.call_count
        assert all(j["ok"] and j["result"].get("nestedCount") == 1 for j in jobs), jobs
        assert all("_batch" not in server.JOBS[i] for i in ids)
        assert secret not in json.dumps(jobs)
        assert not server.vault_list(uid)
        assert not server.auto_password_cache_get(uid, inner, settings=server.get_settings(uid))
        # 新批次不复用，且不会把其他用户的候选带入。
        ids = _batch_post(uid, paths[:2], dest=str(d / "second"))
        _await_jobs(ids, uid)
        assert prompt.call_count == 2
check("batch prompts once and clears shared passwords", _batch_shared)


def _share_isolation():
    s = settings(6012, batchPassword=True)
    j = job()
    j.update(uid="6012", _batch=server.ExtractionBatch(6012, [j["id"]], s))
    server.JOBS[j["id"]] = j
    try:
        server._verified_hit(j, 6012, {"password": "a", "encoding": "utf-8"}, s)
        assert server._batch_candidates(j, 6012, s)
        assert not server._batch_candidates(j, 6013, s)
        server.update_settings({"batchPassword": False}, 6012)
        assert not server._batch_candidates(j, 6012, s)
    finally:
        server.JOBS.pop(j["id"])
check("shared password opt-out and uid isolation", _share_isolation)


def _vault_order():
    uid = 6014
    s = settings(uid, passwordOrder="frequent")
    for pwd in ("first", "second", "third"):
        server.vault_remember(uid, pwd)
    for pwd in ("second", "second", "third"):
        server._record_vault_hit(uid, {"password": pwd}, s)
    def values(order):
        return [c["password"] for c in server.password_candidates(uid, settings=dict(s, passwordOrder=order))]
    assert values("saved") == ["first", "second", "third"]
    assert values("recent")[0] == "third"
    assert values("frequent")[0] == values("smart")[0] == "second"
    assert [i["password"] for i in server.vault_list(uid)] == values("saved")
    raises(ValueError, lambda: server.update_settings({"passwordOrder": "invalid"}, uid))
check("password order is independent from vault display", _vault_order)


def _budget_and_protection():
    uid = 6015
    d = Path(fresh_dir(ROOT + "/budget"))
    d.mkdir()
    small = Path(make_zip(str(d / "child.zip"), [("file.txt", b"small")])).read_bytes()
    outer = make_zip(str(d / "root.zip"), [("app/start.exe", b"MZP"), ("app/data.zip", small),
                                          ("other/data.zip", small), ("extra.zip", small)])
    settings(uid, recursiveExtract=True, protectResources=True, cleanupNested=True, deleteOriginal=True)
    result = server.do_extract(job(), {"path": outer, "uid": uid})
    assert result["nestedCount"] == 2 and result["nestedPartial"] and Path(outer).exists(), result
    assert any(i["state"] == "protected" and i["path"] == "app/data.zip"
               for i in result["nestedDetails"]), result
    assert (d / "root/app/data.zip").exists()
    assert (d / "root/other/data/file.txt").exists()
    child = Path(make_zip(str(d / "big.zip"), [("file.txt", b"x" * 640000)])).read_bytes()
    package = make_zip(str(d / "both.zip"), [("one.zip", child), ("two.zip", child)])
    settings(uid, recursiveExtract=True, nestedBudgetMiB=1, deleteOriginal=True)
    r = server.do_extract(job(), {"path": package, "uid": uid})
    assert r["nestedCount"] == 1 and r["nestedPartial"] and r["expandedBytes"] < 1048576, r
    assert not (d / "both/two/file.txt").exists() and Path(package).exists()
    assert any("累计" in i["reason"] for i in r["nestedDetails"]), r
    assert server._nested_cycle(job(), str(d / "both/two.zip"), [str(d / "big.zip")])
    raises(ValueError, lambda: server.update_settings({"nestedBudgetMiB": -1}, uid))
check("protect program folders, byte budget, identical siblings and ancestors", _budget_and_protection)


def _nested_retry():
    uid = 6016
    settings(uid, recursiveExtract=True, deleteOriginal=True)
    d = Path(fresh_dir(ROOT + "/retry"))
    d.mkdir()
    inner = str(d / "password.zip")
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": inner,
                              "fmt": "zip", "password": "redo"})
    outer = make_zip(str(d / "out.zip"), [(name + "/same.zip", Path(inner).read_bytes())
                                          for name in ("left", "right")])
    with patch.object(server, "_prompt_nested_password", return_value={"action": "skip"}):
        jid = _batch_post(uid, [outer])[0]
        view = _await_jobs([jid], uid)[0]
    items = view["result"]["nestedDetails"]
    left, right = items
    assert left["path"] == "left/same.zip" and right["path"] == "right/same.zip"
    raises(ValueError, lambda: server.retry_nested(jid, left["token"], uid + 1))
    (d / "out/right/same.zip").write_bytes(b"changed")
    raises(ValueError, lambda: server.retry_nested(jid, right["token"], uid))
    with patch.object(server, "_prompt_nested_password", return_value={"action": "ok", "password": "redo"}):
        req = _FakeHandler("/api/retry-nested", {"id": jid, "token": left["token"]}, str(uid))
        server.Handler.do_POST(req)
        assert req.code == 200
        new_id = req.response_json()["id"]
        res = _await_jobs([new_id], uid)[0]
        assert res["ok"], res
        raises(ValueError, lambda: server.retry_nested(jid, left["token"], uid))
    assert (d / "out/left/same.zip").exists() and Path(outer).exists()
    assert list((d / "out/left").rglob("hello.txt"))
check("nested retry checks uid, identity, one-shot and preserves source", _nested_retry)


check("submitted extract tasks keep submission-time settings snapshot", _settings_snapshot_isolation)

def _batch_parts():
    uid = 6017
    # 全局关闭配对，仅本次批量任务开启；验证单次选项可覆盖全局设置。
    settings(uid, recursiveExtract=True, pairVolumes=False, deleteOriginal=True, cleanupNested=True)
    d = Path(fresh_dir(ROOT + "/batchparts"))
    d.mkdir()
    whole = Path(make_zip(str(d / "joined.zip"), [("joined.txt", b"test payload")])).read_bytes()
    paths = [make_zip(str(d / ("part%d.zip" % i)), [("joined.zip.%03d" % i, body)])
             for i, body in [(2, whole[64:]), (1, whole[:64])]]
    with patch.object(server, "heavy_limit", return_value=1):
        ids = _batch_post(uid, paths, options={"recursiveExtract": True, "pairVolumes": True})
        # 批次提交后修改设置页，不应影响已提交批次的外包、配对及分卷/原包清理。
        server.update_settings({"recursiveExtract": False, "pairVolumes": False,
                                "cleanupNested": False, "deleteOriginal": False}, uid)
        results = _await_jobs(ids, uid, 1)
    assert all(j["ok"] for j in results), [(j["title"], j["error"]) for j in results]
    assert list((d / "part1").rglob("joined.txt"))
    # 配对及分包均完整成功：批次收尾按提交时快照删除外包原包与原分卷。
    assert not any(Path(p).exists() for p in paths)
    assert not (d / "part1/joined.zip.001").exists()
    assert not (d / "part2/joined.zip.002").exists()
    outer = [j for j in results if j["id"] in ids]
    assert all(j["result"].get("originalDeleted") is True and
               not j["result"].get("originalDeleteError") and
               "已删除原始压缩包" in j["result"].get("note", "") for j in outer), outer
    pair = next(j for j in results if j["title"].startswith("分卷配对 "))
    assert "已删除原分卷" in pair["result"]["note"] and pair["result"]["sourceVolumesDeleted"] == 2
    assert not list(d.rglob(".yuzip-stage-*"))
    dummy = d / "dummy.7z.001"
    dummy.write_bytes(b"x")
    first = server._original_identity(str(dummy))
    raises(ValueError, lambda: server._check_volume_set([(1, first)], uid), "不完整")
    raises(ValueError, lambda: server._check_volume_set([(1, first), (1, first)], uid), "冲突")
check("pair volumes out of order and clean sources with cleanupNested", _batch_parts)


def _batch_parts_cleanup_off():
    uid = 6021
    # 全局保留原包且开启中间包清理；本次显式取消保留原包并关闭中间包清理。
    settings(uid, recursiveExtract=True, pairVolumes=True, cleanupNested=True, deleteOriginal=False)
    d = Path(fresh_dir(ROOT + "/batchpartskeep"))
    d.mkdir()
    whole = Path(make_zip(str(d / "joined.zip"), [("joined.txt", b"test payload")])).read_bytes()
    paths = [make_zip(str(d / ("part%d.zip" % i)), [("joined.zip.%03d" % i, body)])
             for i, body in [(2, whole[64:]), (1, whole[:64])]]
    with patch.object(server, "heavy_limit", return_value=1):
        ids = _batch_post(uid, paths, options={"recursiveExtract": True, "pairVolumes": True,
                                               "cleanupNested": False, "keepOriginal": False})
        results = _await_jobs(ids, uid, 1)
    assert all(j["ok"] for j in results), [(j["title"], j["error"]) for j in results]
    assert list((d / "part1").rglob("joined.txt"))
    # 中间包清理关闭：配对成功后保留原分卷；但本次取消保留原包仍会清理外包。
    assert (d / "part1/joined.zip.001").exists() and (d / "part2/joined.zip.002").exists()
    assert not any(Path(p).exists() for p in paths)
    pair = next(j for j in results if j["title"].startswith("分卷配对 "))
    assert "保留来源文件" in pair["result"]["note"] and "sourceVolumesDeleted" not in pair["result"]
    outer = [j for j in results if j["id"] in ids]
    assert all(j["result"].get("originalDeleted") is True for j in outer), outer
check("per-task options control split volume and original archive cleanup", _batch_parts_cleanup_off)


def _batch_parts_keep_original():
    uid = 6024
    settings(uid, recursiveExtract=True, pairVolumes=True, cleanupNested=False, deleteOriginal=True)
    d = Path(fresh_dir(ROOT + "/batchpartskeeporig"))
    d.mkdir()
    whole = Path(make_zip(str(d / "joined.zip"), [("joined.txt", b"test payload")])).read_bytes()
    paths = [make_zip(str(d / ("part%d.zip" % i)), [("joined.zip.%03d" % i, body)])
             for i, body in [(2, whole[64:]), (1, whole[:64])]]
    with patch.object(server, "heavy_limit", return_value=1):
        ids = _batch_post(uid, paths, options={"recursiveExtract": True, "pairVolumes": True,
                                               "cleanupNested": False, "keepOriginal": True})
        results = _await_jobs(ids, uid, 1)
    assert all(j["ok"] for j in results), [(j["title"], j["error"]) for j in results]
    assert all(Path(p).exists() for p in paths), "本次保留原包时外包不应删除"
    outer = [j for j in results if j["id"] in ids]
    assert all(j["result"].get("originalDeleted") is not True and
               not j["result"].get("originalDeleteError") and
               not j["result"].get("originalDeferred") for j in outer), outer
check("per-task keepOriginal retains outer archives", _batch_parts_keep_original)


def _batch_parts_partial_failure():
    uid = 6025
    settings(uid, recursiveExtract=True, pairVolumes=True, cleanupNested=False, deleteOriginal=True)
    d = Path(fresh_dir(ROOT + "/batchpartspartial"))
    d.mkdir()
    whole = Path(make_zip(str(d / "joined.zip"), [("joined.txt", b"test payload")])).read_bytes()
    paths = [
        make_zip(str(d / "part1.zip"), [("ok.zip.001", whole[:64])]),
        make_zip(str(d / "part2.zip"), [("ok.zip.002", whole[64:]), ("bad.zip.001", b"broken")]),
    ]
    with patch.object(server, "heavy_limit", return_value=1):
        ids = _batch_post(uid, paths, options={"recursiveExtract": True, "pairVolumes": True,
                                               "cleanupNested": False})
        results = _await_jobs(ids, uid, 2)
    outer = [j for j in results if j["id"] in ids]
    pairs = [j for j in results if j["title"].startswith("分卷配对 ")]
    assert all(j["ok"] for j in outer), [(j["title"], j["error"]) for j in outer]
    assert len(pairs) == 2 and any(not j["ok"] for j in pairs), pairs
    assert all(Path(p).exists() for p in paths), "任一配对失败应保留全部外包原包"
    assert all(j["result"].get("originalDeleted") is False and
               "保留原始压缩包" in j["result"].get("originalDeleteError", "") for j in outer), outer
check("one failed pairing group retains all deferred outer archives", _batch_parts_partial_failure)


def _deferred_original_cleanup_guards():
    from yuzip_server import batch as batch_mod, acl
    uid = 6026
    d = Path(fresh_dir(ROOT + "/deferred_cleanup"))
    d.mkdir()
    a, b = d / "a.zip", d / "b.zip"
    a.write_bytes(b"a")
    b.write_bytes(b"b")
    sources = {"a": server._original_identity(str(a)), "b": server._original_identity(str(b))}
    with patch.object(acl, "may_remove_original", return_value=False):
        removed, err = batch_mod._cleanup_original_sources(sources, uid)
    assert removed == [] and "删除权限" in err and a.exists() and b.exists(), (removed, err)
    a.unlink()
    a.write_bytes(b"replaced")
    removed, err = batch_mod._cleanup_original_sources(sources, uid)
    assert removed == [] and err and a.exists() and b.exists(), (removed, err)
    fresh = {"a": server._original_identity(str(a)), "b": server._original_identity(str(b))}
    removed, err = batch_mod._cleanup_original_sources(fresh, uid)
    assert {jid for jid, _ in removed} == {"a", "b"} and not err
    assert not a.exists() and not b.exists()
check("deferred original cleanup guards permission and file replacement", _deferred_original_cleanup_guards)


def _batch_parts_cleanup_failure():
    from yuzip_server import acl
    uid = 6022
    settings(uid, recursiveExtract=True, pairVolumes=True, cleanupNested=True, deleteOriginal=False)
    d = Path(fresh_dir(ROOT + "/batchpartsfail"))
    d.mkdir()
    whole = Path(make_zip(str(d / "joined.zip"), [("joined.txt", b"test payload")])).read_bytes()
    paths = [make_zip(str(d / ("part%d.zip" % i)), [("joined.zip.%03d" % i, body)])
             for i, body in [(2, whole[64:]), (1, whole[:64])]]
    with patch.object(server, "heavy_limit", return_value=1), \
            patch.object(acl, "may_remove_original", return_value=False):
        ids = _batch_post(uid, paths, options={"recursiveExtract": True, "pairVolumes": True,
                                               "cleanupNested": True})
        results = _await_jobs(ids, uid, 1)
    assert all(j["ok"] for j in results), [(j["title"], j["error"]) for j in results]
    assert (d / "part1/joined.zip.001").exists() and (d / "part2/joined.zip.002").exists()
    pair = next(j for j in results if j["title"].startswith("分卷配对 "))
    assert pair["result"].get("partial") and pair["result"]["sourceVolumesDeleted"] == 0
    assert "原分卷清理未全部完成" in pair["result"]["note"]
check("split volume cleanup permission failure keeps sources and reports partial", _batch_parts_cleanup_failure)

def _encrypted_batch_parts():
    uid = 6020
    settings(uid, batchPassword=True, recursiveExtract=True, pairVolumes=True)
    d = Path(fresh_dir(ROOT + "/encparts"))
    d.mkdir()
    password = "volume-answer"
    whole = str(d / "secure.7z")
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": whole,
                              "fmt": "7z", "password": password})
    data = Path(whole).read_bytes()
    paths = []
    for i, content in enumerate([data[:64], data[64:]], 1):
        part = d / ("secure.7z.%03d" % i)
        part.write_bytes(content)
        output = str(d / ("outer%d.zip" % i))
        server.do_archive(job(), {"sources": [str(part)], "output": output,
                                  "fmt": "zip", "password": password})
        paths.append(output)
    with patch.object(server, "_prompt_nested_password",
                      return_value={"action": "ok", "password": password}) as prompt:
        jobs = _await_jobs(_batch_post(uid, paths), uid, 1)
    assert all(j["ok"] for j in jobs), [(j["title"], j["error"]) for j in jobs]
    assert prompt.call_count == 1, prompt.call_args_list
    assert len(list(d.rglob("hello.txt"))) == 1
    assert not list(d.rglob(".yuzip-stage-*"))
check("encrypted 7z volumes inherit the verified outer password", _encrypted_batch_parts)


def _batch_mixed_passwords():
    uid = 6018
    settings(uid, batchPassword=True)
    d = Path(fresh_dir(ROOT + "/mixedpwd"))
    d.mkdir()
    paths = []
    answers = {}
    for i, (password, encoding) in enumerate([("密码甲", "gbk"), ("alternate", ""), ("密码甲", "gbk")]):
        path = str(d / ("input%d.zip" % i))
        server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": path,
                                  "fmt": "zip", "password": password, "passwordEncoding": encoding})
        paths.append(path)
        answers[path] = {"action": "ok", "password": password, "passwordEncoding": encoding}
    with patch.object(server, "_prompt_nested_password", side_effect=lambda j, p, why: answers[p]) as prompt:
        jobs = _await_jobs(_batch_post(uid, paths), uid)
    assert all(j["ok"] for j in jobs) and prompt.call_count == 2, jobs
    assert any(j["result"]["autoPassword"]["source"] == "本批次" for j in jobs)
    assert len(list(d.rglob("hello.txt"))) == 3
    assert all(secret not in json.dumps(jobs, ensure_ascii=False) for secret in ("密码甲", "alternate"))
check("mixed batch passwords, verified GBK candidate and no duplicate outputs", _batch_mixed_passwords)


def _batch_cancel_and_origin():
    uid = 6019
    s = settings(uid, batchPassword=True, recursiveExtract=True, pairVolumes=True, deleteOriginal=True)
    d = Path(fresh_dir(ROOT + "/cancelparts"))
    d.mkdir()
    outer = make_zip(str(d / "first.zip"), [("data.zip.001", b"PK"), ("data.zip.002", b"data")])
    with patch.object(server, "heavy_limit", return_value=0):
        ids = _batch_post(uid, [outer, str(d / "second.zip")])
        batch = server.JOBS[ids[0]]["_batch"]
        for who in (uid + 1, uid):
            h = _FakeHandler("/api/cancel", {"id": ids[1]}, str(who))
            server.Handler.do_POST(h)
            assert h.response_json()["cancelled"] == (who == uid)
            assert (ids[1] in batch.pending) == (who != uid)
    server.pump_jobs()
    jobs = _await_jobs(ids, uid, 1)
    assert not batch.pending and batch.incomplete and not batch.groups and not batch.passwords
    assert any("未完成" in (j["error"] or "") for j in jobs), jobs
    assert (d / "first/data.zip.001").exists() and (d / "first.zip").exists()
    j = job()
    j["_batch"] = server.ExtractionBatch(uid, [j["id"]], s)
    stats = {"root": str(d), "details": [], "total": 0, "skipped": [], "registered": 0}
    stray = str(d / "first/data.zip.002")
    server._collect_batch_volumes(j, [stray], s, set(), stats)
    assert not j["_batch"].groups and stats["skipped"]
    for i in range(120):
        server._nested_detail(j, stats, str(d / str(i)), 1, "done")
    server._nested_detail(j, stats, stray, 1, "failed")
    assert len(stats["details"]) == 100 and stats["details"][-1]["state"] == "failed"
check("cancel queued item, ignore unrelated volumes and cap details", _batch_cancel_and_origin)


def _batch_with_extra_volumes():
    uid = 6120
    settings(uid, recursiveExtract=True, pairVolumes=True, cleanupNested=True, deleteOriginal=True)
    root = Path(fresh_dir(ROOT + "/extra-volumes"))
    root.mkdir()
    zip_data = make_zip(root / "base.zip", [("a.txt", b"payload")]).read_bytes()
    other = make_zip(root / "second.zip", [("other.txt", b"unrelated")]).read_bytes()
    subprocess.run([server.SEVENZ, "a", "-t7z", "base.7z", "base.zip"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    seven = (root / "base.7z").read_bytes()
    for i, (fmt, pieces, safe) in enumerate([
            ("zip", [zip_data[:64], zip_data[64:], b"unrelated"], False),
            ("zip", [zip_data, other], False),
            ("7z", [seven[:64], seven[64:], b"unrelated"], False),
            ("7z", [seven[:64], seven[64:]], True)]):
        d = root / str(i)
        name = "joined." + fmt
        paths = [make_zip(str(d / ("outer%d.zip" % n)), [(name + ".%03d" % n, chunk)])
                 for n, chunk in enumerate(pieces, 1)]
        ids = _batch_post(uid, paths)
        _await_jobs(ids, uid, i + 1)
        pair = next(j for j in server.list_jobs(uid) if j["title"].startswith("分卷配对 ")
                    and str(d) in (j.get("result") or {}).get("dest", ""))
        assert pair["ok"] and pair["result"]["files"], pair
        assert bool(pair["result"].get("partial")) != safe, pair
        assert pair["result"]["sourceVolumesDeleted"] == (len(pieces) if safe else 0)
        for n, path in enumerate(paths, 1):
            assert Path(path).exists() != safe
            part = Path(path).with_suffix("") / (name + ".%03d" % n)
            assert part.exists() != safe
            if not safe:
                assert part.read_bytes() == pieces[n - 1]
check("only clean complete ZIP/7z volume spans, never unrelated suffixes", _batch_with_extra_volumes)


def _batch_empty_folders():
    uid = 6121
    settings(uid, recursiveExtract=True, pairVolumes=True, deleteOriginal=True)
    d = Path(fresh_dir(ROOT + "/folder-only"))
    paths = [make_zip(str(d / "empty.zip"), [("folder/", b"")]),
             make_zip(str(d / "normal.zip"), [("x", b"x")])]
    ids = _batch_post(uid, paths)
    rows = _await_jobs(ids, uid)
    empty = next(j["result"] for j in rows if j["id"] == ids[0])
    assert empty["files"] == 0 and not empty["originalDeleted"] and not empty.get("originalDeferred")
    assert all(Path(p).exists() for p in paths)
check("empty folders cannot qualify for deferred deletion", _batch_empty_folders)


def _batch_cleanup_races():
    from yuzip_server import jobs, acl
    for uid, mode in enumerate(("cancel", "commit", "clear", "cancel-volume"), 6122):
        settings(uid, recursiveExtract=True, pairVolumes=True, deleteOriginal=True,
                 cleanupNested=mode == "cancel-volume")
        d = Path(fresh_dir(ROOT + "/race-" + mode))
        data = make_zip(d / "joined.zip", [("file.txt", b"payload")]).read_bytes()
        paths = [make_zip(str(d / ("p%d.zip" % n)), [("data.zip.%03d" % n, part)])
                 for n, part in enumerate([data[:64], data[64:]], 1)]
        queue = []
        with patch.object(jobs, "submit_job", side_effect=lambda *args: queue.append(args)):
            ids = _batch_post(uid, paths)
            for _ in ids:
                jobs.worker(*queue.pop(0))
        assert len(queue) == 1
        pair_id = queue[0][0]
        rows = [server.job_view(jid, uid, compact=True) for jid in ids]
        assert all(j["state"] == "settling" and not j["clearable"] and not j["expiresAt"] for j in rows)
        if mode == "clear":
            h = _FakeHandler("/api/jobs/clear", {}, str(uid))
            server.Handler.do_POST(h)
            assert h.response_json()["ids"] == []
            for jid in ids:
                server.JOBS[jid]["finished"] = 1
            jobs.sweep_jobs()
            assert all(jid in server.JOBS for jid in ids)
        replies = []
        def cancel():
            h = _FakeHandler("/api/cancel", {"id": pair_id}, str(uid))
            server.Handler.do_POST(h)
            replies.append((h.code, h.response_json()))

        def permission(path, owner):
            if mode.startswith("cancel") and not replies:
                cancel()
            return mode != "clear"

        unlink = os.unlink
        def before_unlink(path, *args, **kwargs):
            if mode == "commit" and path in paths and not replies:
                cancel()
            return unlink(path, *args, **kwargs)

        with patch.object(acl, "may_remove_original", permission), patch.object(os, "unlink", before_unlink):
            jobs.worker(*queue[0])
        if mode.startswith("cancel"):
            assert replies[0][1]["cancelled"] and server.job_view(pair_id, uid)["cancelled"]
            assert len(list(d.rglob("data.zip.00?"))) == 2
        elif mode == "commit":
            assert replies[0][0] == 409 and not server.job_view(pair_id, uid)["cancelled"]
        for jid, path in zip(ids, paths):
            row = server.job_view(jid, uid, compact=True)
            assert row and not row["result"].get("originalDeferred")
            if mode == "commit":
                assert row["clearable"] and row["result"]["originalDeleted"] and not Path(path).exists()
            else:
                assert row["state"] == "partial" and row["result"]["originalDeleteError"] and Path(path).exists()
check("cancel before cleanup, reject late cancellation and protect pending history", _batch_cleanup_races)


def _queued_cache_revocation():
    from yuzip_server import jobs
    uid = 6126
    d = Path(fresh_dir(ROOT + "/cache-revoke"))
    d.mkdir()
    (d / "input").write_bytes(b"file")
    subprocess.run([server.SEVENZ, "a", "-t7z", "-pfixture", "-mhe=on", "secure.7z", "input"],
                   cwd=d, check=True, stdout=subprocess.DEVNULL)
    path = str(d / "secure.7z")
    for key in ("autoPasswordCache", "autoPassword"):
        settings(uid, autoPassword=True, autoPasswordCache=True)
        with patch.object(jobs, "submit_job") as submit:
            jid = _batch_post(uid, [path], password="fixture")[0]
            server.update_settings({key: False}, uid)
        jobs.worker(*submit.call_args.args)
        assert server.job_view(jid, uid)["ok"]
        server.update_settings({key: True}, uid)
        assert server.auto_password_cache_get(uid, path) is None
check("queued extracts cannot reinstate revoked password caches", _queued_cache_revocation)


def _transaction_contract():
    base = Path(fresh_dir(ROOT + "/transaction"))
    target = base / "target"
    target.mkdir(parents=True)
    other = make_zip(str(base / "original.zip"), [("foreign.txt", b"unchanged")])
    path = make_zip(str(base / "target.zip"), [("own.txt", b"own")])
    settings(7010, recursiveExtract=True, cleanupNested=True)
    commit = server._commit_stage
    def concurrent(*a, **kw):
        (target / "concurrent.zip").write_bytes(Path(other).read_bytes())
        return commit(*a, **kw)
    with patch.object(server, "_commit_stage", concurrent):
        server.do_extract(job(), dict(path=path, uid=7010))
    assert (target / "concurrent.zip").exists() and not (target / "concurrent").exists()
    for i in range(2):
        (target / str(i)).write_text("old")
    stage = base / "stage"
    stage.mkdir()
    for i in range(2):
        (stage / str(i)).write_text("new")
    original = os.replace
    def failure(src, dest):
        if str(src) == str(target / "1"):
            raise OSError("injected")
        return original(src, dest)
    with patch.object(server.os, "replace", failure), patch.object(server.os, "walk",
            return_value=[(str(stage), [], ["0", "1"])]):
        raises(OSError, lambda: commit(dict(final=str(target), single=False), str(stage), job(), True))
    assert all((target / str(i)).read_text() == "old" for i in range(2))
    assert not list(base.glob(".yuzip-restore-*"))
check("only committed files recurse and overwrite errors roll back", _transaction_contract)


def _preserve_changed_nested():
    base = Path(fresh_dir(ROOT + "/changed-nested"))
    base.mkdir()
    inner = make_zip(str(base / "inner.zip"), [("payload", b"test")])
    path = make_zip(str(base / "outer.zip"), [("inner.zip", Path(inner).read_bytes())])
    settings(8140, recursiveExtract=True, cleanupNested=True, deleteOriginal=True)
    real = server._commit_stage
    target = base / "outer" / "inner.zip"

    def change(*args, **kwargs):
        result = real(*args, **kwargs)
        target.write_bytes(b"external change")
        return result

    with patch.object(server, "_commit_stage", change):
        result = server.do_extract(job(), dict(path=path, uid=8140))
    assert Path(path).exists() and result["nestedPartial"] and not result["originalDeleted"]
    assert target.read_bytes() == b"external change"
check("changed archive before detection prevents deletion of original", _preserve_changed_nested)


def _incomplete_cleanup():
    base = Path(fresh_dir(ROOT + "/cleanup-fault"))
    base.mkdir()
    parts = [str(base / ("a.7z.00%d" % i)) for i in (1, 2, 3)]
    for part in parts:
        Path(part).write_bytes(b"data")
    stamps = {p: server._stamp(p) for p in parts}
    unlink = os.unlink

    def fail_second(p):
        if p == parts[1]:
            raise PermissionError("injected")
        unlink(p)

    with patch.object(server.os, "unlink", fail_second):
        assert not server._cleanup_nested_archive(parts[0], stamps)
    assert Path(parts[0]).exists() and Path(parts[1]).exists() and not Path(parts[2]).exists()
    failed = dict(done=True, ok=True, result={"originalDeleteError": "denied"})
    assert not server._clearable(failed) and server._job_state(failed) == "partial"
check("partial volume cleanup and original deletion errors remain visible", _incomplete_cleanup)


def _selection_contract():
    uid = 7011
    base = Path(fresh_dir(ROOT + "/byid"))
    base.mkdir()
    names = ["report-%04d-" % i + "a" * 91 + ".txt" for i in range(1050)]
    path = make_zip(str(base / "large.zip"), [(n,b"1") for n in names])
    settings(uid)
    h = _FakeHandler("/api/list", dict(path=path), str(uid))
    server.Handler.do_POST(h)
    listing = h.response_json()
    assert "output" not in listing and "CRC" not in listing["entries"][0]
    spec = {"id": listing["listingId"], "exclude": True, "ids": [1]}
    data = dict(uid=uid, path=path, selection=spec)
    raises(ValueError, lambda: server._resolve_selection(data.copy(), uid+1))
    raises(ValueError, lambda: server._resolve_selection(dict(members=[]), uid))
    server._resolve_selection(data, uid)
    assert len(data["members"]) == len(names)-1
    j = job()
    result = server.do_extract(j, data)
    assert result["files"] == len(names)-1, result
    assert not (base/"large"/listing["entries"][1]["Path"]).exists()
    for tmp in j.get("tempfiles", []):
        server._unlink_quiet(tmp)
    assert server.do_test_archive(job(), dict(uid=uid, path=path))["note"]
    Path(path).touch()
    raises(ValueError, lambda: server._resolve_selection(dict(path=path, selection=spec), uid))
check("compact listing, exclude ids, 7z listfile, stale/empty selection and test", _selection_contract)


def _vault_boundary():
    uid = 7012
    with patch.object(server, "VAULT_MAX", 2):
        for val in ("pw-1", "pw-2"):
            server.vault_remember(uid, val)
        raises(ValueError, lambda: server.vault_remember(uid, "pw-3"))
        h = _FakeHandler("/api/vault", dict(action="list"), str(uid))
        server.Handler.do_POST(h)
        items = h.response_json()["items"]
        assert len(items) == 2 and not any("password" in it for it in items)
        for who in (uid, uid+1):
            h = _FakeHandler("/api/vault", dict(action="reveal", id=items[0]["id"]), str(who))
            server.Handler.do_POST(h)
            assert h.code == (200 if who == uid else 404)
check("vault capacity, list privacy and account boundary", _vault_boundary)


def _history_contract():
    uid = 7013
    for flag in ("ok", "needPassword", "needConfirm", "partial", "error"):
        jid = server.new_job("extract", flag, uid)
        j = server.JOBS[jid]
        j.update(done=True, queued=False, finished=time.time(), ok=flag in ("ok","partial"))
        if flag == "partial":
            j.update(result={"partial":True})
        else:
            j[flag] = True
    preview = _FakeHandler("/api/jobs/clear", {"preview": True}, str(uid))
    server.Handler.do_POST(preview)
    assert len(server.list_jobs(uid)) == 5
    h = _FakeHandler("/api/jobs/clear", {}, str(uid))
    server.Handler.do_POST(h)
    assert {j["title"] for j in server.list_jobs(uid)} == {"needPassword","needConfirm","partial","error"}
    assert all(not j["log"] for j in server.list_jobs(uid, True))
check("clear completed retains unresolved history", _history_contract)


def _stuck_task_cleanup_contract():
    """失败/等待任务可重试或删除记录；进行中任务删除会停止并移除，旧记录不残留。"""
    from yuzip_server import jobs as jobs_mod, http_helpers
    uid = 7015

    def raise_space(job, params):
        raise server.ExtractLimitExceeded("目标磁盘剩余空间不足，请清理空间后重试")

    jid = server.new_job("extract", "空间不足", uid,
                         {"path": "/vol1/a.zip", "password": "secret-pw", "uid": uid})
    server.worker(jid, raise_space, {"path": "/vol1/a.zip", "password": "secret-pw", "uid": uid})
    view = server.job_view(jid, uid)
    assert view["done"] and not view["ok"] and view["errorCode"] == "space", view
    assert view["state"] == "failed" and view["retryable"], view
    assert "secret-pw" not in json.dumps(view)
    assert server.JOBS[jid].get("params"), "失败任务应保留提交参数供重试"

    # 失败任务直接重试：按原参数（含封存密码）新建任务，旧记录移除。
    with patch.object(jobs_mod, "submit_job") as submit:
        h = _FakeHandler("/api/job-retry", {"id": jid}, str(uid))
        server.Handler.do_POST(h)
        assert h.code == 200, h.response_json()
        new_id = h.response_json()["id"]
        assert new_id != jid and jid not in server.JOBS
        assert submit.call_count == 1
        called_id, called_fn, called_params = submit.call_args[0]
        assert called_id == new_id and called_fn is server.do_extract, (called_id, called_fn)
        assert called_params.get("path") == "/vol1/a.zip"
        assert called_params.get("password") == "secret-pw"
    server.JOBS.pop(new_id, None)

    # 缺密码任务重试：补新密码，旧记录移除。
    def raise_password(job, params):
        raise http_helpers.PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")

    jid_pw = server.new_job("extract", "缺密码", uid,
                            {"path": "/vol1/b.zip", "password": "wrong", "uid": uid})
    server.worker(jid_pw, raise_password, {"path": "/vol1/b.zip", "password": "wrong", "uid": uid})
    view = server.job_view(jid_pw, uid)
    assert view["done"] and view["needPassword"] and view["retryable"], view
    with patch.object(jobs_mod, "submit_job") as submit:
        h = _FakeHandler("/api/job-retry", {"id": jid_pw, "password": "right-pw",
                                            "passwordEncoding": "gbk"}, str(uid))
        server.Handler.do_POST(h)
        assert h.code == 200, h.response_json()
        new_pw_id = h.response_json()["id"]
        assert jid_pw not in server.JOBS
        _, _, called_params = submit.call_args[0]
        assert called_params.get("password") == "right-pw"
        assert called_params.get("passwordEncoding") == "gbk"
    server.JOBS.pop(new_pw_id, None)

    # 待体积确认任务不能绕过确认直接重试。
    jid_confirm = server.new_job("extract", "待确认", uid, {"path": "/vol1/c.zip"})
    server.JOBS[jid_confirm].update(done=True, queued=False, needConfirm=True, error="体积超限")
    h = _FakeHandler("/api/job-retry", {"id": jid_confirm}, str(uid))
    server.Handler.do_POST(h)
    assert h.code == 400 and "确认" in h.response_json().get("error", ""), h.response_json()
    server.JOBS.pop(jid_confirm, None)

    # 已结束的失败/缺密码记录可单条删除；跨账号与重复删除安全。
    for target in ("space", "password"):
        jid_del = server.new_job("extract", "删除-" + target, uid, {"path": "/vol1/d.zip"})
        if target == "password":
            server.JOBS[jid_del].update(done=True, needPassword=True, error="需要密码")
        else:
            server.JOBS[jid_del].update(done=True, failed=True, error="磁盘空间不足")
        h = _FakeHandler("/api/job-delete", {"id": jid_del}, str(uid + 1))
        server.Handler.do_POST(h)
        assert h.response_json().get("removed") is False and jid_del in server.JOBS
        h = _FakeHandler("/api/job-delete", {"id": jid_del}, str(uid))
        server.Handler.do_POST(h)
        assert h.code == 200 and h.response_json().get("removed") is True
        assert jid_del not in server.JOBS
    h = _FakeHandler("/api/job-delete", {"id": "not-exist"}, str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200 and h.response_json().get("removed") is False

    # 排队中的任务删除记录：同时移出队列与任务表。
    jid_q = server.new_job("extract", "排队", uid, {"path": "/vol1/e.zip"})
    with server.PARALLEL_LOCK:
        server._JOB_QUEUE.append((jid_q, raise_space, {"path": "/vol1/e.zip"}, "heavy"))
    h = _FakeHandler("/api/job-delete", {"id": jid_q}, str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200 and h.response_json().get("removed") is True
    assert jid_q not in server.JOBS
    assert all(item[0] != jid_q for item in server._JOB_QUEUE)

    # 正在运行的任务删除记录：请求停止，worker 收尾后记录移除。
    started = threading.Event()

    def slow(job, params):
        started.set()
        while not job.get("cancelled"):
            time.sleep(0.01)
        raise RuntimeError("任务已取消")

    jid_run = server.new_job("extract", "运行中", uid, {"path": "/vol1/f.zip"})
    th = threading.Thread(target=server.worker, args=(jid_run, slow, {"path": "/vol1/f.zip"}))
    th.start()
    assert started.wait(3), "运行中任务未启动"
    h = _FakeHandler("/api/job-delete", {"id": jid_run}, str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200 and h.response_json().get("cancelling") is True, h.response_json()
    th.join(5)
    assert not th.is_alive(), "删除记录未能停止运行中任务"
    assert jid_run not in server.JOBS, "运行中任务停止后记录未移除"

    # 批内先完成的任务结束时会保留 _batch_accounted 标记，已完成后仍应能直接删除记录。
    jid_done_batch = server.new_job("extract", "批内完成", uid, {"path": "/vol1/g.zip"})
    server.JOBS[jid_done_batch].update(done=True, ok=True, _batch_accounted=True,
                                       result={"dest": ROOT, "files": 1})
    h = _FakeHandler("/api/job-delete", {"id": jid_done_batch}, str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200 and h.response_json().get("removed") is True, (h.code, h.response_json())
    assert jid_done_batch not in server.JOBS

    # 批量清除涵盖成功、已停止与已确认继续/取消的结束记录，待处理记录保持保留。
    cancelled = server.JOBS.setdefault("clear-cancelled", {
        "id": "clear-cancelled", "kind": "extract", "title": "已停止", "uid": str(uid),
        "done": True, "ok": False, "cancelled": True, "error": "任务已取消",
        "result": None, "log": collections.deque(maxlen=300), "progress": 0})
    continued = server.JOBS.setdefault("clear-continued", {
        "id": "clear-continued", "kind": "extract", "title": "已继续", "uid": str(uid),
        "done": True, "ok": False, "confirmResolved": "continued", "error": "已重新提交",
        "result": None, "log": collections.deque(maxlen=300), "progress": 0})
    assert server._clearable(cancelled) and server._clearable(continued)
    h = _FakeHandler("/api/jobs/clear", {"preview": True}, str(uid))
    server.Handler.do_POST(h)
    assert {"clear-cancelled", "clear-continued"} <= set(h.response_json()["ids"])
    server.JOBS.pop("clear-cancelled", None)
    server.JOBS.pop("clear-continued", None)
    return "失败任务可重试且旧记录移除；等待/运行中记录可停止并删除；已完成批内记录可直接删除"

check("failed task retry and delete stuck records", _stuck_task_cleanup_contract)


def _slot_contract():
    uid = 7014
    ready, release, ran = threading.Event(), threading.Event(), threading.Event()
    def waiting(job, params):
        with server._yield_slot(job):
            ready.set()
            assert release.wait(6)
    def follow(job, params):
        ran.set()
    with patch.object(server,"heavy_limit",return_value=1), patch.object(server,"job_slot_kind",return_value="heavy"):
        ids = [server.new_job("extract", title, uid) for title in ("a","b")]
        try:
            server.submit_job(ids[0], waiting, {})
            assert ready.wait(3)
            server.submit_job(ids[1], follow, {})
            assert ran.wait(3)
        finally:
            release.set()
        assert all(j["ok"] for j in _await_jobs(ids, uid))
check("single worker releases quota during user interaction", _slot_contract)

def _streaming_listing():
    doc = "7z\r\n----------\r\nPath = 图像\r\nFolder = +\r\n\r\nPath = 图像/a.png\r\nSize = 7"
    raw = doc.encode()
    for step in (1, 7, len(raw)):
        parser = server._ListingParser()
        for pos in range(0, len(raw), step):
            parser.feed(raw[pos:pos+step])
        parser.finish()
        rows = server._finish_listing(parser.entries)
        assert rows == server.parse_7z_listing(doc) and rows[0]["Size"] == 7
check("streaming listing preserves split UTF-8, folders and pending lines", _streaming_listing)


def _interruption_contract():
    uid = 8127
    with patch.object(server, "_active_file", os.path.join(ROOT, "active.json")):
        jid = server.new_job("extract", "sensitive-name", uid, {"password": "secret-data"})
        server._checkpoint()
        raw = Path(server._active_file).read_text()
        assert jid in raw and "sensitive-name" not in raw and "secret-data" not in raw
        server.JOBS.pop(jid)
        server._restore_interrupted()
        (view,) = server.list_jobs(uid, True)
        assert view["done"] and view["state"] == "interrupted" and not view["ok"]
        assert server.job_view(view["id"], uid + 1) is None
        assert not os.path.exists(server._active_file)
check("restart reports interruption without replaying or keeping parameters", _interruption_contract)


def _volume_reservation():
    a, b = job(), job()
    a["_slot"] = b["_slot"] = "heavy"
    with patch.object(server.os, "statvfs") as vfs:
        vfs.return_value.f_bavail = server.EXTRACT_FREE_MARGIN + 1000
        vfs.return_value.f_frsize = 1
        try:
            server._check_free_space(ROOT, 700, a)
            raises(server.ExtractLimitExceeded, lambda: server._check_free_space(ROOT, 400, b))
            server._release_space(a)
            server._check_free_space(ROOT, 400, b)
        finally:
            server._release_space(a)
            server._release_space(b)
check("concurrent extraction reserves and releases space by device", _volume_reservation)


def _failed_member():
    folder = Path(fresh_dir(os.path.join(ROOT, "failed-member")))
    folder.mkdir()
    (folder / "bad").write_bytes(b"bad")
    error = server._inspect_7z_errors("ERROR: CRC Failed in encrypted file. Wrong password? : bad")
    assert error["has_pw_hint"] and error["failed"] == ["bad"]
    assert not server._successful_files(str(folder), error["failed"])
    (folder / "ok").write_bytes(b"a")
    assert server._successful_files(str(folder), error["failed"]) == 1
check("failed password must not count a damaged staged member", _failed_member)

server._AUTO_PWD_CACHE.clear()
def _safety_duplicates():
    root = Path(ROOT, "dup-new")
    path = make_zip(str(root / "same.zip"), [("x",b"first"),("./x",b"last"),("safe",b"ok")])
    uid = 8021
    settings(uid, recursiveExtract=True, cleanupNested=True, deleteOriginal=True)
    for params in ({}, {"codepage":"gbk","threads":2,"overwrite":True}, {"threads":1,"autoRename":True}):
        raises(ValueError, lambda: server.do_extract(job(), dict(uid=uid,path=path,**params)), "路径重复")
    assert Path(path).exists() and not (root / "same").exists()
    server.do_extract(job(), dict(uid=uid, path=path, members=["safe"]))
    assert (root / "same/safe").read_bytes() == b"ok" and Path(path).exists()
    outer = make_zip(str(root / "outer.zip"), [("inner.zip", Path(path).read_bytes())])
    r = server.do_extract(job(), dict(uid=uid,path=outer))
    assert Path(outer).exists() and (root / "outer/inner.zip").exists() and not r["originalDeleted"]
check("duplicate targets: full, selected, nested, both originals retained", _safety_duplicates)


def _new_api(path, data, uid=8022, status=200):
    h = _FakeHandler("/api/" + path, data, str(uid))
    server.Handler.do_POST(h)
    assert h.code == status, (h.code, str(h.response_json())[:200])
    return h.response_json()


def _verify_pages():
    root = Path(ROOT, "paged")
    path = make_zip(str(root / "many.zip"), [("dir/%04d" % i,b"x") for i in range(3102)])
    first = _new_api("list",dict(path=path,paged=True))
    assert first["paged"] and len(first["entries"]) == 200 and first["matched"] == 3102
    args = dict(path=path,listingId=first["listingId"])
    second = _new_api("list-page",dict(args,offset=200))
    assert second["entries"][0]["memberId"] == 200
    only = _new_api("list-page",dict(args,query="dir/30",only=True,ids=[3001],exclude=True))
    assert only["matched"] == 99 and not any(e["memberId"] == 3001 for e in only["entries"])
    _new_api("list-page",args,8023,400)
    (root / "dir").mkdir()
    for name in ("0000","0001"):
        (root / "dir" / name).write_text("old")
    spec = dict(id=first["listingId"],ids=[1],exclude=True)
    r = _new_api("preview",dict(path=path,selection=spec))
    assert r["count"] == 1 and r["paths"] == [str(root / "dir/0000")], r
    assert (root / "dir/0000").read_text() == "old"
    Path(path).write_bytes(b"changed")
    _new_api("list-page",args,status=400)
    _new_api("extract",args,status=400)
check("server pages, query, exclusions, preview, UID and changed archive", _verify_pages)


def _recovery_case():
    from yuzip_server import commit
    root = Path(ROOT, "recovery-case")
    dst = root / "result"
    src = root / "stage"
    src.mkdir(parents=True)
    dst.mkdir()
    target = dst / "a.txt"
    target.write_text("old")
    (src / "a.txt").write_text("new")
    def race(source, dest, **kwargs):
        Path(dest).write_text("concurrent")
        raise FileExistsError("race")
    with patch.object(os,"link",race):
        raises(RuntimeError,lambda: server._commit_stage(dict(final=str(dst),single=False), str(src),
                                                      dict(job(),uid="8022"),True),"未完全恢复")
    item, = commit.recoveries(8022)
    assert commit.recoveries(8023) == [] and item["count"] == 1
    _new_api("recover",dict(id=item["id"]),8023,400)
    assert target.read_text() == "concurrent"
    with open(Path(commit._registry()) / item["id"], "a") as out:
        out.write('["torn')
    r = _new_api("recover",dict(id=item["id"]))
    assert target.read_text() == "concurrent" and Path(r["paths"][0]).read_text() == "old"
    assert commit.recoveries(8022) == []
check("recovery owner, exclusive alternate path and registry cleanup",_recovery_case)


def _mixed_candidates():
    uid = 8024
    settings(uid,autoPassword=True)
    for secret in ("bad\r\nline","hdrpass"):
        server.vault_remember(uid,secret)
    params = dict(path=ROOT + "/hdr.7z",uid=uid,dest=ROOT+"/mixed-out")
    log = job()
    res,_ = server.auto_list_with_password(log, params)
    assert res["autoPassword"]["used"]
    assert server.do_test_archive(job(),params)["note"]
    assert server.do_extract(log,params)["files"] > 0
    assert "hdrpass" not in str(log["log"]) and "bad" not in str(log["log"])
check("CR/LF vault entry cannot block later valid 7z password", _mixed_candidates)


def _special_aes():
    from yuzip_server import runner
    import io
    uid = 8026
    settings(uid, autoPassword=True)
    root = Path(ROOT, "special-aes")
    root.mkdir()
    (root / "secret").write_bytes(b"verified")
    path = str(root / "old.zip")
    password = "legacy\r\ncase"
    server.do_archive(job(),dict(uid=uid,fmt="zip",sources=[str(root / "secret")],output=path,password=password))
    server.vault_remember(uid,password)
    params = dict(path=path,uid=uid)
    assert server.do_test_archive(job(),params)["note"]
    assert not (root / "old").exists()
    server.do_extract(job(),params)
    assert (root / "old/secret").read_bytes()==b"verified"
    j = job()
    result = runner._pump_pipeline(j, [], stream=io.BytesIO(b"private\n"), collect=True, parse_percent=True)
    assert "private" in result and not j["log"]
check("legacy AES ZIP newline password, read-only verification, silent pipeline",_special_aes)


def _saturated_wait():
    from yuzip_server import jobs
    ran = threading.Event()
    uid = 8025
    with patch.object(jobs,"_waiters",32), patch.object(server,"heavy_limit",return_value=1):
        jid = server.new_job("extract","independent",uid)
        server.submit_job(jid, lambda j,p: ran.set(), dict(uid=uid))
        assert ran.wait(3)
        assert _await_jobs([jid],uid)[0]["ok"]
        assert server.job_queue_info()["effectiveMax"] == 1
check("32 interactive waits do not block independent work",_saturated_wait)


def _cancel_budget():
    from yuzip_server import jobs, http_server
    ready = threading.Event()
    def pending(paths, **kw):
        ready.set()
        assert kw["cancel"].wait(3)
        return dict(ok=True)
    with patch.object(server,"precheck_batch",pending):
        t = threading.Thread(target=_new_api,args=("batch-precheck",dict(paths=["x"],id="cancel-1")))
        t.start()
        assert ready.wait(2)
        _new_api("cancel-precheck",dict(id="cancel-1"),8023)
        assert not http_server._prechecks[("8022","cancel-1")].is_set()
        _new_api("cancel-precheck",dict(id="cancel-1"))
        t.join(2)
        assert not t.is_alive() and not http_server._prechecks
    with jobs.sync_slot():
        assert server.job_queue_info()["syncRunning"] == 1
    with patch.dict(os.environ,{"YUZIP_PARALLEL_ADMINS":"8023"}), patch.object(server,"_dev_no_acl",return_value=False):
        _new_api("parallel",dict(action="set",max=10,uid=8023),8022,403)
        assert http_server._can_set_parallel("8023")
        # 飞牛管理员由网关注入的 X-Trim-Isadmin 头确认，不依赖 uid 0 或环境变量名单。
        old_max = server.job_queue_info()["max"]
        with patch.object(server, "PARALLEL_FILE", ROOT + "/var/parallel.json"):
            h = _FakeHandler("/api/parallel", {"action": "set", "max": 7}, "8022")
            server.Handler.do_POST(h)
            assert h.code == 403, h.response_json()
            h = _FakeHandler("/api/parallel", {"action": "set", "max": 7}, "8022")
            h.headers["X-Trim-Isadmin"] = "true"
            server.Handler.do_POST(h)
            assert h.code == 200 and h.response_json()["max"] == 7, h.response_json()
            g = _FakeHandler("/api/config", uid="8022")
            server.Handler.do_GET(g)
            assert g.response_json()["canSetParallel"] is False, g.response_json().get("canSetParallel")
            g = _FakeHandler("/api/config", uid="8022")
            g.headers["X-Trim-Isadmin"] = "true"
            server.Handler.do_GET(g)
            assert g.response_json()["canSetParallel"] is True, g.response_json().get("canSetParallel")
            server.set_parallel(old_max)
    _new_api("settings",dict(foldedSettings=7))
    assert server.get_settings(8022)["foldedSettings"] == 7 and server.get_settings(8023)["foldedSettings"] == 24
check("precheck cancellation, concurrency permission and fold isolation",_cancel_budget)


def _grant_gateway():
    import socketserver
    from http.server import BaseHTTPRequestHandler
    from yuzip_server import acl, config
    root = Path(_real, "grants")
    personal = str(root / "docs")
    shared = str(root / "shared")
    for folder in (personal, shared, personal + "-other"):
        Path(folder).mkdir(parents=True)
    child = Path(personal, "a.txt")
    child.write_text("test")
    Path(personal, "link").symlink_to(personal + "-other")
    grants = {8022: [personal], 8023: [personal + "-other"]}
    shared_paths = [shared, str(root / "hidden")]
    calls = []

    class Gateway(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            assert self.path == "/api/v1/trimapp" and self.headers["Authorization"] == "Bearer test"
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert req["appName"] == config.APP_NAME and req["reqId"]
            data = req["data"]
            uid = data.get("uid")
            calls.append((req["req"], uid))
            if req["req"] == "trim.file.getSharedAccessibleFolders":
                assert data == {}
                reply = {"paths": shared_paths}
            elif req["req"] == "trim.file.delSharedAccessibleFolder":
                assert list(data) == ["path"]
                shared_paths.remove(data["path"])
                reply = {"suc": True}
            elif req["req"] == "trim.file.getUserAccessibleFolders":
                reply = {"paths": grants[uid]}
            elif req["req"] == "trim.file.delUserAccessibleFolder":
                grants[uid].remove(data["path"])
                reply = {"suc": True}
            else:
                assert req["req"] == "trim.file.checkUserACL"
                reply = [{"readable": data["path"] != str(root / "hidden"),
                          "writable": True, "deletable": False}]
            body = json.dumps({"code": 0, "data": reply}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with tempfile.TemporaryDirectory(dir="/tmp") as td, \
            patch.dict(os.environ, {"TRIM_API_TOKEN":"test", "TRIM_PKGVAR":td,
                                    "TRIM_DATA_ACCESSIBLE_PATHS":shared + ":" + str(root / "hidden"),
                                    "TRIM_DATA_SHARE_PATHS":""}), \
            patch.object(config, "API_SOCKET", td + "/gateway"), \
            socketserver.UnixStreamServer(config.API_SOCKET, Gateway) as gateway:
        thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        thread.start()
        try:
            result = _new_api("authorizations", {"uid":8023})
            assert result["available"] and result["items"] == [
                {"path":personal,"personal":True}, {"path":shared,"personal":False}], result
            assert all(uid in (8022, None) for _, uid in calls)
            assert not acl.acl_denied(str(child), "8022")
            assert acl.acl_denied(personal + "-other", "8022")
            assert acl.acl_denied(personal + "/link", "8022")
            assert not acl.acl_denied(personal + "/new", 8022, "write")
            assert acl.acl_denied(personal, 8022, "delete")
            assert acl.acl_denied(personal, 8023)
            assert not acl.acl_denied(personal + "-other", 8023)
            assert len(_new_api("browse", {"path":personal})["entries"]) == 1
            _new_api("browse", {"path":str(root)}, status=400)
            for bad in (shared, personal + "/..", personal + "-other", str(child), None):
                _new_api("authorizations", dict(action="revoke", path=bad, uid=8023), status=400)
            _new_api("authorizations", dict(action="grant", path=shared), status=400)
            result = _new_api("authorizations", dict(action="revoke", path=personal, uid=8023))
            assert result["items"] == [{"path":shared,"personal":False}]
            assert grants == {8022:[], 8023:[personal + "-other"]} and child.exists()
            assert acl.acl_denied(str(child), 8022) and not acl.acl_denied(shared, 8022)
            grants[8022].append(personal)
            assert _new_api("authorizations", {})["available"]
            assert not acl.acl_denied(str(child), 8022)
            grants[8022].clear()
            assert acl.acl_denied(personal, 8022, "write")
            _new_api("authorizations", {"action":"revoke-shared","admin":True,"path":shared}, status=403)
            h = _FakeHandler("/api/authorizations", {"action":"revoke-shared","path":shared}, "8022")
            h.headers["X-Trim-Isadmin"] = "true"
            server.Handler.do_POST(h)
            assert h.code == 200 and h.response_json()["admin"] and shared not in shared_paths
            assert acl.acl_denied(shared, 8022), "启动时授权快照不应覆盖已撤销的共享目录"
        finally:
            gateway.shutdown()
            thread.join()


def _grant_failures():
    from yuzip_server import acl
    path = str(Path(_real, "grant-failure"))
    with patch.dict(os.environ, {"TRIM_API_TOKEN":"test"}), \
            patch.object(acl, "_authorized_roots", return_value=[]), \
            patch.object(acl, "check_acl", return_value=True), \
            patch.object(acl, "_app_roots", return_value=((), False)), \
            patch.object(acl, "_trim_file", return_value={"paths":[path]}) as request:
        assert _new_api("authorizations", {})["available"]
        assert not acl.acl_denied(path, 8022)
        _new_api("authorizations", {"action":"revoke", "path":path}, status=400)
        request.return_value = {"paths":"wrong type"}
        assert not _new_api("authorizations", {})["available"]
        assert acl.acl_denied(path, 8022)
        request.side_effect = ValueError("unavailable")
        assert acl.acl_denied(path, 8022, "write")
        _new_api("authorizations", {"action":"revoke", "path":path}, status=400)
    _new_api("settings", {"foldedSettings":63})
    assert server.get_settings(8022)["foldedSettings"] == 63


def _file_grants():
    from yuzip_server import acl
    import struct
    folder = Path(_real, "single-file")
    folder.mkdir()
    arc = make_zip(str(folder / "solo.zip"), [("data.txt", b"test")])
    sibling = folder / "other.zip"
    sibling.write_bytes(b"other")
    with patch.dict(os.environ, {"TRIM_API_TOKEN":"test"}), \
            patch.object(acl, "_trim_file", return_value={"paths":[]}), \
            patch.object(acl, "check_acl", return_value=True) as user_acl, \
            patch.object(os, "geteuid", return_value=12345), \
            patch.object(os, "getxattr", return_value=b"", create=True) as attrs:
        def verify():
            return _new_api("authorizations", dict(action="verify", paths=[arc], uid=8023))["files"]
        assert not verify() and acl.acl_denied(arc, 8022)
        attrs.return_value = struct.pack("<IHHI", 2, 2, 4, 12345)
        user_acl.return_value = False
        assert not verify()
        user_acl.return_value = True
        assert verify() == [arc]
        assert not acl.acl_denied(arc, 8022)
        assert acl.acl_denied(arc, 8023) and acl.acl_denied(arc, 8022, "write")
        # 手动路径/文件管理器打开走 check-files：同样完成单文件 ACL 验证并登记
        with acl._FILE_LOCK:
            acl._FILE_GRANTS.clear()
        assert acl.acl_denied(arc, 8022)
        check = _new_api("authorizations", dict(action="check-files", paths=[arc], uid=8023))["files"]
        assert check == [arc] and not acl.acl_denied(arc, 8022)
        # fnOS 1.2+ 使用 system.trim_acl（无 POSIX ACL xattr）时按内核实际读权限放行
        with acl._FILE_LOCK:
            acl._FILE_GRANTS.clear()
        def no_posix_trim_acl(path, name, follow_symlinks=False):
            if name == "system.posix_acl_access":
                raise OSError("no posix acl")
            return b"trim-acl"
        attrs.side_effect = no_posix_trim_acl
        assert verify() == [arc] and not acl.acl_denied(arc, 8022)
        attrs.side_effect = None
        assert acl.acl_denied(str(folder), 8022) and acl.acl_denied(str(sibling), 8022)
        assert _new_api("list", {"path":arc})["entries"]
        attrs.return_value = b""
        assert acl.acl_denied(arc, 8022)
        attrs.return_value = struct.pack("<IHHI", 2, 2, 4, 12345)
        os.replace(sibling, arc)
        assert acl.acl_denied(arc, 8022)
    with patch.dict(os.environ, {"TRIM_API_TOKEN":"test"}), \
            patch.object(acl, "_trim_file", side_effect=acl._UnsupportedScope("old")), \
            patch.object(acl, "_authorized_roots", return_value=[str(folder)]), \
            patch.object(acl, "check_acl", return_value=True):
        data = _new_api("authorizations", {})
        assert not data["sharedAvailable"] and not data["available"]
        assert not acl.acl_denied(arc, 8022) and acl.acl_denied(str(folder.parent), 8022)


def _delete_permissions():
    from yuzip_server import acl
    uid = 8126
    settings(uid, deleteOriginal=True)
    folder = Path(_real, "delete-permissions")
    arc = make_zip(str(folder / "in.zip"), [("data.txt", b"test")])
    params = dict(path=arc, dest=str(folder / "out"), uid=uid)
    with patch.object(acl, "_dev_no_acl", return_value=False), \
            patch.object(acl, "_app_roots", return_value=([str(folder)], True)), \
            patch.object(acl, "check_acl") as access:
        for failed in ("write","delete"):
            access.side_effect = lambda p, u, mode="read": not (p == arc and mode == failed)
            _new_api("authorizations", dict(action="check-delete", paths=[arc]), uid, 400)
            try:
                server.do_extract(job(), params)
            except ValueError as e:
                assert "原包" in str(e)
            else:
                raise AssertionError("未在解压前拦截")
            assert os.path.exists(arc) and not os.path.exists(params["dest"])
        kept = server.do_extract(job(), dict(params,options={"keepOriginal":True}))
        assert kept["files"] and os.path.isfile(arc)
    with patch.object(acl, "may_remove_original", side_effect=[True,False]) as check_remove:
        result = server.do_extract(job(), dict(params,dest=str(folder / "again")))
        assert result["files"] and not result["originalDeleted"] and os.path.isfile(arc)
        assert check_remove.call_count == 2


check("single file ACL, file replacement, isolation and legacy grants", _file_grants)
check("original write and delete permissions before extraction and before removal", _delete_permissions)


def _split_original_cleanup():
    """分卷压缩包解压成功后删除原始压缩包应清理整组 001/002…，无法确认边界时整组保留。"""
    uid = 8127
    for fmt in ("7z", "zip"):
        base = Path(fresh_dir(ROOT + "/splitdel-" + fmt))
        base.mkdir(parents=True)
        src = base / "data.bin"
        src.write_bytes(os.urandom(180 * 1024))
        out = str(base / ("vol." + fmt))
        server.do_archive(job(), {"sources": [str(src)], "output": out, "fmt": fmt,
                                  "volume": "50k", "level": 1})
        parts = sorted(base.glob("vol." + fmt + ".*"))
        assert len(parts) >= 2, parts
        settings(uid, recursiveExtract=False, deleteOriginal=True, pairVolumes=False)
        dest = str(base / "out")
        result = server.do_extract(job(), {"path": str(parts[0]), "dest": dest, "uid": uid})
        assert result.get("originalDeleted") is True, (fmt, result.get("note"), result)
        assert result.get("originalVolumesDeleted") == len(parts), result
        assert not any(p.exists() for p in parts), (fmt, [p.name for p in parts if p.exists()])
        assert "已删除原始压缩包" in (result.get("note") or ""), result
        names = [os.path.basename(os.path.join(r, n)) for r, _d, fs in os.walk(result["dest"]) for n in fs]
        assert "data.bin" in names, names
        if fmt == "7z":
            # 追加多余尾卷后无法确认归档边界，应保留全部原卷。
            extra = Path(str(parts[-1])[:-3] + "%03d" % (len(parts) + 1))
            extra.write_bytes(b"extra-volume")
            assert server._original_volume_identities(str(parts[0])) == []
    return "分卷原包整组清理，未知尾卷保留整组"

check("split original volumes deleted as a whole", _split_original_cleanup)


def _nested_split_cleanup():
    """嵌套解压内部数字分卷按整组清理；多余尾卷无法确认边界时保留整组。"""
    uid = 8128
    for fmt in ("7z", "zip"):
        base = Path(fresh_dir(ROOT + "/nestsplit-" + fmt))
        base.mkdir(parents=True)
        src = base / "data.bin"
        src.write_bytes(os.urandom(180 * 1024))
        out = str(base / ("inner." + fmt))
        server.do_archive(job(), {"sources": [str(src)], "output": out, "fmt": fmt,
                                  "volume": "50k", "level": 1})
        parts = sorted(base.glob("inner." + fmt + ".*"))
        assert len(parts) >= 2, parts
        outer = make_zip(str(base / "outer.zip"),
                         [("top.txt", b"top")] + [(p.name, p.read_bytes()) for p in parts])
        settings(uid, recursiveExtract=True, recursiveDepth=3, cleanupNested=True,
                 deleteOriginal=False, pairVolumes=False)
        dest = str(base / "out")
        result = server.do_extract(job(), {"path": outer, "dest": dest, "uid": uid})
        files = list_files(dest)
        assert any(f.endswith("data.bin") for f in files), files
        assert not any((".%s." % fmt) in f for f in files), (fmt, files)
        assert result.get("nestedCleaned") == 1, (fmt, result.get("note"), result)
        assert os.path.exists(outer)
        tail = base / ("inner." + fmt + ".%03d" % (len(parts) + 1))
        tail.write_bytes(b"extra-volume")
        extra = [(p.name, p.read_bytes()) for p in parts] + [(tail.name, tail.read_bytes())]
        outer2 = make_zip(str(base / "outer-extra.zip"), [("top.txt", b"top")] + extra)
        dest2 = str(base / "out-extra")
        result2 = server.do_extract(job(), {"path": outer2, "dest": dest2, "uid": uid})
        files2 = list_files(dest2)
        assert any(f.endswith("data.bin") for f in files2), files2
        assert not result2.get("nestedCleaned"), (fmt, result2.get("note"), result2)
        kept = sorted(os.path.basename(f) for f in files2 if ".%s." % fmt in f)
        assert kept == [p.name for p in parts] + [tail.name], (fmt, kept)
    return "嵌套数字分卷整组清理，多余尾卷保留整组"
check("nested split volumes cleaned as a whole and extra tails retained", _nested_split_cleanup)
check("fnOS socket, grant ownership, app roots, symlinks, revoke and browse", _grant_gateway)
check("invalid grants, unconfirmed revoke, gateway failure and folds", _grant_failures)



def _vault_encoding_contract():
    uid = 3301
    assert server.vault_remember(uid, "中文密码", "GBK条目", encoding="gbk") is True
    assert server.vault_remember(uid, "中文密码", "UTF8条目", encoding="") is True
    assert server.vault_remember(uid, "中文密码", "重复GBK", encoding="GBK") is False
    items = server.vault_list(uid)
    assert [(it["label"], it["encoding"]) for it in items] == [
        ("GBK条目", "gbk"), ("UTF8条目", "utf-8")], items
    s = settings(uid, autoPassword=True)
    cands = server.password_candidates(uid, "", "", s)
    assert [(c["password"], c["encoding"], c["source"]) for c in cands] == [
        ("中文密码", "gbk", "vault"), ("中文密码", "utf-8", "vault")], cands
    cands2 = server.password_candidates(uid, "中文密码", "gbk", s)
    assert [(c["encoding"], c["source"]) for c in cands2] == [
        ("gbk", "input"), ("utf-8", "vault")], cands2
    gbk = server.vault_match(uid, "中文密码", "gbk")
    utf = server.vault_match(uid, "中文密码", "")
    assert gbk and gbk["encoding"] == "gbk" and utf and utf["encoding"] == "utf-8" and gbk["id"] != utf["id"]
    assert server.vault_match(uid, "中文密码", "big5") is None
    raises(ValueError, lambda: server.vault_remember(uid, "abc", encoding="bogus"))
    raises(ValueError, lambda: server.vault_remember(uid, "😀", encoding="gbk"))
    assert server.vault_remember(uid, "改密码", "待改", encoding="gbk")
    target = [it for it in server.vault_list(uid) if it["label"] == "待改"][0]
    assert server.vault_update(uid, target["id"], "改密码", "改后", encoding="utf-8")
    assert server.vault_match(uid, "改密码", "gbk") is None
    matched = server.vault_match(uid, "改密码", "utf-8")
    assert matched and matched["id"] == target["id"]
    # /api/vault：列表带编码不带密码、按组合匹配、保存/修改/导入/查看携带编码
    h = _FakeHandler("/api/vault", dict(action="list"), str(uid))
    server.Handler.do_POST(h)
    data = h.response_json()
    assert data["ok"] and all("encoding" in it and "password" not in it for it in data["items"]), data
    h = _FakeHandler("/api/vault", dict(action="match", password="中文密码", encoding="gbk"), str(uid))
    server.Handler.do_POST(h)
    assert h.response_json()["item"]["encoding"] == "gbk"
    h = _FakeHandler("/api/vault", dict(action="save", password="api-big5", label="API", encoding="big5"), str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200 and any(it["encoding"] == "big5" for it in server.vault_list(uid))
    h = _FakeHandler("/api/vault", dict(action="save", password="x", encoding="bogus"), str(uid))
    server.Handler.do_POST(h)
    assert h.code == 400
    imported = [{"label": "导入GBK", "password": "导入密码", "encoding": "gbk"},
                {"label": "导入默认", "password": "导入默认"}]
    h = _FakeHandler("/api/vault", dict(action="import", items=imported), str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200
    got = {it["label"]: it["encoding"] for it in server.vault_list(uid)}
    assert got.get("导入GBK") == "gbk" and got.get("导入默认") == "utf-8", got
    api_item = [it for it in server.vault_list(uid) if it["label"] == "API"][0]
    h = _FakeHandler("/api/vault", dict(action="update", id=api_item["id"], password="api-big5",
                                       label="API改", encoding="gb18030"), str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200
    h = _FakeHandler("/api/vault", dict(action="reveal", id=api_item["id"]), str(uid))
    server.Handler.do_POST(h)
    rev = h.response_json()
    assert rev["password"] == "api-big5" and rev["encoding"] == "gb18030", rev
    return "per-entry encoding, combo dedupe, match/API encoding and raw-byte candidates"


def _auto_vault_gbk_and_vaultid():
    uid = 3302
    settings(uid, autoPassword=True, autoPasswordCache=False, recursiveExtract=False, deleteOriginal=False)
    d = fresh_dir(ROOT + "/vault_gbk_auto")
    os.makedirs(d)
    path = d + "/gbk_pwd.zip"
    server.do_archive(job(), {"sources": [ROOT + "/src/hello.txt"], "output": path,
                              "fmt": "zip", "password": "中文密码", "passwordEncoding": "gbk"})
    server.vault_remember(uid, "中文密码", "GBK库", encoding="gbk")
    server._AUTO_PWD_CACHE.clear()
    out = fresh_dir(ROOT + "/out_vault_gbk_auto")
    result = server.do_extract(job(), {"path": path, "dest": out, "uid": uid})
    assert result["files"] >= 1 and result["autoPassword"]["source"] == "密码库" \
        and result["autoPassword"]["encoding"] == "gbk", result
    assert any(f.endswith("hello.txt") for f in list_files(out)), list_files(out)
    item = [it for it in server.vault_list(uid) if it["encoding"] == "gbk"][0]
    h = _FakeHandler("/api/list", {"path": path, "uid": uid, "password": {"vaultId": item["id"]}}, str(uid))
    server.Handler.do_POST(h)
    body = h.response_json()
    assert h.code == 200 and body.get("ok") and body.get("entries"), (h.code, body)
    return "GBK vault entry auto-extracts; vaultId applies stored encoding"
check("vault per-entry encoding API and candidates", _vault_encoding_contract)
check("auto extract with GBK vault entry and vaultId encoding", _auto_vault_gbk_and_vaultid)


def _vault_time_labels():
    uid = 3303
    pattern = r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}( \(\d+\))?$"
    assert server.vault_remember(uid, "无名甲") is True
    assert server.vault_remember(uid, "无名乙", "") is True
    items = server.vault_list(uid)
    labels = [it["label"] for it in items]
    assert all(re.match(pattern, lb) and lb != "未命名" for lb in labels), labels
    assert server.vault_update(uid, items[0]["id"], "无名甲", "") is True
    updated = [it for it in server.vault_list(uid) if it["id"] == items[0]["id"]][0]
    assert re.match(pattern, updated["label"]) and updated["label"] != "未命名", updated
    # 旧版本遗留的多条「未命名/空备注」迁移为互不相同的时间命名。
    data = server._vault_load()
    data["3304"] = [
        {"id": "legacy1", "password": "旧密码1", "label": "未命名", "encoding": "utf-8"},
        {"id": "legacy2", "password": "旧密码2", "label": "", "encoding": "utf-8"},
    ]
    server._vault_save(data)
    migrated = [it["label"] for it in server.vault_list(3304)]
    assert len(migrated) == 2 and len(set(migrated)) == 2, migrated
    assert all(re.match(pattern, lb) and lb != "未命名" for lb in migrated), migrated
    h = _FakeHandler("/api/vault", dict(action="import", items=[
        {"label": "", "password": "导入无名", "encoding": "utf-8"}]), str(uid))
    server.Handler.do_POST(h)
    assert h.code == 200
    imported = [it for it in server.vault_list(uid) if it["password"] == "导入无名"][0]
    assert re.match(pattern, imported["label"]) and imported["label"] != "未命名", imported
    return "empty labels become time labels; legacy unnamed entries migrate uniquely"


check("vault time labels and legacy migration", _vault_time_labels)


def _vault_key_protection_contract():
    """密钥损坏或缺失但库内仍有密文时拒绝静默重建（避免已存密码全部失效），无密文空库仍可初始化。"""
    uid = 7017
    base = fresh_dir(ROOT + "/vault-key")
    os.makedirs(base, exist_ok=True)
    saved = (server.VAULT_FILE, server.VAULT_KEY_FILE, server._VAULT_KEY)
    try:
        server.VAULT_FILE = base + "/passwords.json"
        server.VAULT_KEY_FILE = server.VAULT_FILE + ".key"
        server._VAULT_KEY = None
        assert server.vault_remember(uid, "keepme", "保留") is True
        assert os.path.exists(server.VAULT_KEY_FILE)
        raw = json.loads(Path(server.VAULT_FILE).read_text(encoding="utf-8"))
        assert raw[str(uid)][0]["password"].startswith("enc:")
        assert "keepme" not in json.dumps(raw)
        # 密钥损坏 + 有密文：拒绝重建，备份损坏密钥，密码库文件原样保留。
        with open(server.VAULT_KEY_FILE, "wb") as fh:
            fh.write(b"short")
        server._VAULT_KEY = None
        raises(server.VaultKeyError, lambda: server.vault_list(uid), "密钥")
        raises(server.VaultKeyError, lambda: server.vault_remember(uid, "newpass", "x"), "密钥")
        # 拒绝重建时不改动/不删除损坏密钥，也不覆盖密码库。
        assert not [n for n in os.listdir(base) if ".corrupt-" in n], os.listdir(base)
        assert Path(server.VAULT_KEY_FILE).read_bytes() == b"short"
        raw2 = json.loads(Path(server.VAULT_FILE).read_text(encoding="utf-8"))
        assert raw2[str(uid)][0]["password"].startswith("enc:")
        # 密钥缺失 + 有密文：同样拒绝静默重建。
        os.unlink(server.VAULT_KEY_FILE)
        server._VAULT_KEY = None
        raises(server.VaultKeyError, lambda: server.vault_list(uid), "密钥")
        assert not os.path.exists(server.VAULT_KEY_FILE), "拒绝重建时不应生成新密钥"
        # 无加密条目的新库允许生成密钥；旧密钥损坏时备份后重建。
        server.VAULT_FILE = base + "/fresh.json"
        server.VAULT_KEY_FILE = server.VAULT_FILE + ".key"
        server._VAULT_KEY = None
        key = server._vault_key_bytes()
        assert isinstance(key, bytes) and len(key) >= 32 and os.path.exists(server.VAULT_KEY_FILE)
        with open(server.VAULT_KEY_FILE, "wb") as fh:
            fh.write(b"bad")
        server._VAULT_KEY = None
        key2 = server._vault_key_bytes()
        assert len(key2) >= 32
        assert any(n.startswith("fresh.json.key.corrupt-") for n in os.listdir(base)), os.listdir(base)
    finally:
        server.VAULT_FILE, server.VAULT_KEY_FILE, server._VAULT_KEY = saved
    return "密钥损坏/缺失且含密文时拒绝重建并备份，空库仍可初始化"

check("vault key protection", _vault_key_protection_contract)


def _preview_claim_contract():
    """只读预览不占用输出目录认领；随后真实解压仍可认领同一名称。"""
    from yuzip_server import archive as archive_mod
    uid = 7018
    base = fresh_dir(ROOT + "/preview-claim")
    container = base + "/out"
    os.makedirs(container, exist_ok=True)
    Path(container, "archive").write_bytes(b"occupied")
    layout = server._smart_layout(base + "/archive.zip", {"autoRename": False}, container,
                                  [{"Path": "only.txt", "Folder": ""}], None)
    target = os.path.realpath(layout["final"])
    assert layout["final"].endswith("/archive_1"), layout
    assert target not in archive_mod._CLAIMED_OUTPUTS, layout
    j = job()
    assert server._claim_extract_name(layout["final"], j) is True and j.get("_claim") == target
    assert server._claim_extract_name(layout["final"], job()) is False
    archive_mod._CLAIMED_OUTPUTS.discard(target)
    return "预览不写认领集合，真实解压可正常认领"

check("preview does not claim output name", _preview_claim_contract)

print("\n%d pass, %d fail" % (len(ok), len(fail)))
if fail:
    for name, err in fail:
        print(" -", name, err)
    sys.exit(1)
