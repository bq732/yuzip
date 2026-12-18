"""卸载脚本回归测试（无需 fnOS，直接在本机 bash 跑 template/cmd 下两个脚本）。

    python3 tests-uninstall.py

覆盖：
- 卸载前脚本把 keep/delete 选择写到所有候选目录（单点丢失修复）
- 回调在向导变量缺失时能从残留标记读到 delete
- delete 清理 TRIM_PKGTMP 与 APPDEST 回退密码库、并行设置
- is_app_dir 对目录名/父目录忽略大小写，且不会误删非应用目录
- keep/delete 覆盖旧版和各账号设置、密码库及其密钥
- keep 保留密码库；运行态 socket/PID（含自定义 SOCKET_PATH）一律清理
"""
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
INIT = os.path.join(HERE, os.pardir, "template", "cmd", "uninstall_init")
CALLBACK = os.path.join(HERE, os.pardir, "template", "cmd", "uninstall_callback")
ok, fail = [], []


def check(name, fn):
    try:
        result = fn()
        if result is False:
            raise AssertionError("check returned False")
        ok.append(name)
        print("PASS", name, "" if result is None else str(result)[:120])
    except Exception as e:
        fail.append((name, repr(e)))
        print("FAIL", name, "->", repr(e)[:300])


def run(script, **env):
    # 最小环境白名单：仅注入 PATH 与用例变量，避免宿主 TRIM_*/代理变量干扰。
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    e.update({k: str(v) for k, v in env.items()})
    p = subprocess.run(["bash", script], env=e, capture_output=True, text=True)
    assert p.returncode == 0, "脚本退出码 %s: %s" % (p.returncode, p.stderr)
    return p


@contextmanager
def tmpdir():
    """建临时目录，退出时清理；替代每个测试重复的 mkdtemp + try/finally。"""
    root = tempfile.mkdtemp(prefix="yuzip-uninst-")
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def d(path):
    os.makedirs(path, exist_ok=True)
    return path


def touch(path, content="x"):
    with open(path, "w") as f:
        f.write(content)
    return path


def test_delete_choice_survives_etc_wipe():
    with tmpdir() as root:
        etc = d(root + "/@appconf/com.yu.yuzip")
        var = d(root + "/@appdata/com.yu.yuzip")
        tmp = d(root + "/@apptemp/com.yu.yuzip")
        touch(var + "/passwords.json")
        touch(tmp + "/stale.tmp")
        run(INIT, wizard_uninstall_action="delete", TRIM_PKGETC=etc,
            TRIM_PKGVAR=var, TRIM_PKGTMP=tmp)
        mark = ".YuZip-uninstall-action"
        assert all(os.path.exists(os.path.join(p, mark)) for p in (etc, var, tmp)), \
            "选择标记必须写到所有候选目录"
        # 模拟回调前清空 etc 标记且未注入向导变量。
        os.unlink(etc + "/" + mark)
        run(CALLBACK, TRIM_PKGETC=etc, TRIM_PKGVAR=var, TRIM_PKGTMP=tmp)
        assert not os.path.exists(var + "/passwords.json"), "delete 必须清密码库"
        assert not os.path.exists(tmp + "/stale.tmp"), "delete 必须清 PKGTMP"
        assert not os.path.exists(etc + "/" + mark), "标记本身必须清掉"
        return "多点标记 + PKGTMP 清理 + 向导变量缺失时回退"


check("delete choice survives etc wipe", test_delete_choice_survives_etc_wipe)


def test_keep_preserves_data_but_cleans_runtime():
    with tmpdir() as root:
        var = d(root + "/@appdata/com.yu.yuzip")
        dest = d(root + "/cmd") # 包内 cmd 的父目录非应用系统目录。
        touch(var + "/passwords.json")
        touch(var + "/info.log")
        touch(var + "/app.pid")
        touch(var + "/app.sock")
        custom_socket = touch(root + "/custom.sock")
        run(INIT, wizard_uninstall_action="keep", TRIM_PKGVAR=var)
        run(CALLBACK, wizard_uninstall_action="keep", TRIM_PKGVAR=var,
            TRIM_APPDEST=dest, SOCKET_PATH=custom_socket)
        assert os.path.exists(var + "/passwords.json"), "keep 必须保留密码库"
        assert os.path.exists(var + "/info.log"), "keep 必须保留日志"
        assert not os.path.exists(var + "/app.pid"), "PID 文件必须清理"
        assert not os.path.exists(var + "/app.sock"), "socket 必须清理"
        assert not os.path.exists(custom_socket), "自定义 SOCKET_PATH 必须清理"
        return "keep 保留数据、清理运行态"


check("keep preserves data but cleans runtime", test_keep_preserves_data_but_cleans_runtime)


def test_feature_data_lifecycle():
    with tmpdir() as root:
        var = d(root + "/@appdata/com.yu.yuzip")
        etc = d(root + "/@appconf/com.yu.yuzip")
        paths = {
            "settings.json": '{"recursiveDepth":2}',
            "settings-1000.json": '{"autoPassword":true,"autoStartFromOpen":true}',
            "settings-1001.json": '{"recursiveExtract":true,"detectHiddenArchives":true,"keepHiddenCarriers":true,"recursiveLimit":333,"cleanupNested":true,"deleteOriginal":true}',
            "passwords.json": "encrypted-vault",
            "passwords.json.key": "vault-key",
            "downloads-1000.json": "monitor rules",
            "download-login-1000/session": "CLI state",
            "parallel.json": "5",
            "recovery/registry-id": "file stamps",
        }
        d(var + "/download-login-1000")
        d(var + "/recovery")
        for name, data in paths.items():
            touch(os.path.join(var, name), data)
        other = touch(root + "/settings-1000.json")
        env = dict(TRIM_PKGVAR=var, TRIM_PKGETC=etc)
        for action in ("keep", "delete"):
            run(INIT, wizard_uninstall_action=action, **env)
            run(CALLBACK, **env)  # 回调仅从本次卸载标记恢复选择
            for name, data in paths.items():
                path = os.path.join(var, name)
                if action == "keep":
                    with open(path) as fh:
                        assert fh.read() == data, name
                else:
                    assert not os.path.exists(path), name
            assert os.path.exists(other), "不可清理应用目录外的同名文件"
            assert not os.path.exists(var + "/.YuZip-uninstall-action")


check("keep/delete legacy and per-user settings, encrypted vault and key", test_feature_data_lifecycle)


def test_app_dir_case_insensitive_and_safe():
    with tmpdir() as root:
        mixed = d(root + "/@APPDATA/COM.YU.YUZIP")
        foreign = d(root + "/mydata/com.yu.yuzip")
        touch(mixed + "/passwords.json")
        touch(foreign + "/passwords.json")
        run(CALLBACK, wizard_uninstall_action="delete", TRIM_PKGVAR=mixed,
            TRIM_PKGETC=foreign)
        assert not os.path.exists(mixed + "/passwords.json"), \
            "目录名/父目录大小写不同也应识别为应用目录"
        assert os.path.exists(foreign + "/passwords.json"), \
            "父目录不是应用系统目录时绝不能删用户文件"
        return "is_app_dir 忽略大小写且不误删用户目录"


check("app dir case-insensitive and safe", test_app_dir_case_insensitive_and_safe)


def test_appdest_fallback_vault_cleaned():
    with tmpdir() as root:
        dest = d(root + "/@appdata/com.yu.yuzip")
        touch(dest + "/passwords.json")
        touch(dest + "/parallel.json")
        touch(dest + "/settings-1000.json")
        run(CALLBACK, wizard_uninstall_action="delete", TRIM_APPDEST=dest)
        assert not os.path.exists(dest + "/passwords.json"), \
            "PKGVAR 未注入时回落到 APPDEST 的密码库必须清理"
        assert not os.path.exists(dest + "/parallel.json"), "并行设置必须清理"
        assert not os.path.exists(dest + "/settings-1000.json"), "回退用户配置必须清理"
        return "APPDEST 回退文件清理（含并行设置）"


check("appdest fallback vault cleaned", test_appdest_fallback_vault_cleaned)


def test_init_writes_remaining_dirs_when_first_unwritable():
    with tmpdir() as root:
        etc_file = touch(root + "/etc_blocked") # 非目录，mkdir -p 会失败。
        var = d(root + "/@appdata/com.yu.yuzip")
        tmp = d(root + "/@apptemp/com.yu.yuzip")
        run(INIT, wizard_uninstall_action="delete", TRIM_PKGETC=etc_file,
            TRIM_PKGVAR=var, TRIM_PKGTMP=tmp)
        mark = ".YuZip-uninstall-action"
        assert os.path.exists(var + "/" + mark) and os.path.exists(tmp + "/" + mark), \
            "第一处不可写时仍应在其余目录落标记"
        return "首目录不可写时其余目录仍落标记"


check("init writes remaining dirs when first unwritable",
      test_init_writes_remaining_dirs_when_first_unwritable)


def test_missing_env_defaults_no_root_cleanup():
    """最小环境真实执行回调：set -u 下不崩，且变量缺失也不会清空当前目录。"""
    with tmpdir() as root:
        cbdir = os.path.join(root, "cmd")
        d(cbdir)
        cb = os.path.join(cbdir, "uninstall_callback")
        shutil.copy(CALLBACK, cb)
        sentinel = os.path.join(root, "keep.txt")
        with open(sentinel, "w", encoding="utf-8") as fh:
            fh.write("keep")
        # 最小 env → 默认 keep、SELF_DIR=root；${TRIM_*} 缺 :- 默认值会在 set -u 下失败。
        run(cb)
        assert os.path.exists(sentinel), "缺失环境变量导致误删了非应用目录内容"
    return "缺失环境变量: set -u 下不崩且不误删"


check("missing env defaults", test_missing_env_defaults_no_root_cleanup)

print("\n%d pass, %d fail" % (len(ok), len(fail)))
for n, e in fail:
    print(" -", n, e)
sys.exit(1 if fail else 0)
