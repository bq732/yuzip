"""密码库（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# 密码库
import tempfile as _tf
_VTMP = _tf.mkdtemp(prefix="YuZip-vault-")
atexit.register(shutil.rmtree, _VTMP, True)  # 退出即删，别在 TMPDIR 堆一地残留目录
server.VAULT_FILE = os.path.join(_VTMP, "passwords.json")
server.VAULT_KEY_FILE = server.VAULT_FILE + ".key"
server._VAULT_KEY = None
server.vault_remember(1000, "s3cret", "公司资料包")
# 头信息加密的 7z：没有密码就无法列出内容。
subprocess.run([server.SEVENZ, "a", "-t7z", "-p" + "hdrpass", "-mhe=on",
                        ROOT + "/enc.7z", ROOT + "/src"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

def _vault_count():
    return len(server.vault_list(1000))
check("vault save", lambda: positive(_vault_count(), '密码库条目数'))
def _vault_dedupe():
    # 重复保存同一密码不新建，也不覆盖原备注。
    old = [it for it in server.vault_list(1000) if it.get("password") == "s3cret"]
    old_label = old[0]["label"] if old else None
    is_new = server.vault_remember(1000, "s3cret", "时间戳备注")
    assert is_new is False, "重复保存应返回 False"
    items = [it for it in server.vault_list(1000) if it.get("password") == "s3cret"]
    assert len(items) == 1, "重复保存不应新增条目"
    if old_label is not None:
        assert items[0]["label"] == old_label, "重复保存不应覆盖原有备注"
    return "dedupe keeps original label"
check("vault dedupe", _vault_dedupe)

def _list_enc_hdr_prompts():
    try:
        server.do_list(job(), {"path": ROOT + "/enc.7z", "uid": 1000})
    except server.PasswordRequired as exc:
        return "prompted: " + str(exc)[:36]
    raise AssertionError("expected PasswordRequired for header-encrypted zip")
check("list header-encrypted 7z -> PasswordRequired", _list_enc_hdr_prompts)

def _extract_enc_wrong():
    # 同时校验异常类型（调用方靠它触发重输密码）与文案，取代旧的纯文案检测，避免同一操作跑两遍。
    try:
        server.do_extract(job(), {"path": ROOT + "/p.7z", "dest": ROOT + "/out_enc_bad",
                                  "password": "nope"})
    except server.PasswordRequired as exc:
        assert "密码错误" in str(exc), "错密码文案应含「密码错误」: %r" % exc
        return "PasswordRequired: " + str(exc)[:40]
    raise AssertionError("expected PasswordRequired")
check("extract wrong pw raises PasswordRequired", _extract_enc_wrong)

def _extract_wrong_pw_no_partials():
    # 密码错时 7-Zip 会按成员先建出 0 字节空文件再报错；失败必须按快照清掉，避免用户看到一堆 0b 残留。
    zpath = ROOT + '/zc-wrong.zip'
    if not os.path.exists(zpath):
        subprocess.run([server.SEVENZ, 'a', '-tzip', '-p' + 'rightpw', '-mem=AES256',
                        zpath, ROOT + '/src'],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    dest = new_dir(ROOT + '/out_zc_wrong')
    before = set(os.listdir(dest))
    try:
        server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': 'badpw'})
        raise AssertionError('wrong password did not raise PasswordRequired')
    except server.PasswordRequired:
        pass
    leftover = sorted(set(os.listdir(dest)) - before)
    assert not leftover, '错误密码解压后残留: %s' % leftover
    return '无残留'
check("extract wrong pw leaves no partial files", _extract_wrong_pw_no_partials)

def _extract_no_pw_prompts():
    # 无密码时必须要求输入或从库选择。
    try:
        server.do_extract(job(), {"path": ROOT + "/p.7z", "dest": ROOT + "/out_enc_novault", "uid": 1000})
    except server.PasswordRequired:
        return "prompted for password"
    raise AssertionError("extract did not prompt for password")
check("extract without password prompts", _extract_no_pw_prompts)

def _vault_update():
    items = server.vault_list(1000)
    target = [it for it in items if it.get("password") == "s3cret"][0]
    old_id = target["id"]
    assert server.vault_update(1000, old_id, "newpass", "改过的备注"), "update failed"
    items = server.vault_list(1000)
    updated = [it for it in items if it.get("id") == old_id][0]
    assert updated["password"] == "newpass" and updated["label"] == "改过的备注", updated
    assert len(items) == 1, "update should not duplicate entry"
    assert server.vault_update(1000, "not-exist", "x", "y") is False, "unknown id must fail"
    assert server.vault_update(1000, old_id, "", "y") is False, "empty password must fail"
    # 改成与另一条相同的密码时合并重复条目。
    server.vault_remember(1000, "otherpass", "另一条")
    items = server.vault_list(1000)
    other = [it for it in items if it.get("password") == "otherpass"][0]
    assert server.vault_update(1000, old_id, "otherpass", "改过的备注"), "merge update failed"
    items = server.vault_list(1000)
    dup = [it for it in items if it.get("password") == "otherpass"]
    assert len(dup) == 1, "update must merge duplicate passwords"
    return "changed password + label, no duplicate, merges on conflict"
check("vault update by id", _vault_update)

def _vault_forget():
    items = server.vault_list(1000)
    updated = [it for it in items if it.get("label") == "改过的备注"][0]
    server.vault_forget(1000, updated["id"])
    assert _vault_count() == 0, _vault_count()
    return "deleted"
check("vault delete", _vault_forget)

def _vault_isolated():
    other = server.vault_list(2000)
    assert other == [], other
    return "per-user isolation ok"
check("vault per-user isolation", _vault_isolated)
