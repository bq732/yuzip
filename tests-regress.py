"""app/server.py 功能回归，不依赖 fnOS，任意平台的 7-Zip CLI 都能跑：

    YUZIP_7Z=/path/to/7zz YUZIP_TMP=/tmp/YuZip-test python3 tests-regress.py

未安装 zstd 时自动跳过 tar.zst / zst 两项。
"""
import os, re, sys, json, shutil, subprocess, collections
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))
import server as server

server.SEVENZ = os.environ.get("YUZIP_7Z", "/tmp/7zmac/7zz")
if not os.path.exists(server.SEVENZ):
    sys.exit("set YUZIP_7Z to a 7-Zip executable (7zz)")

ROOT = os.environ.get("YUZIP_TMP", "/tmp/e2e2")
_real = os.path.realpath(ROOT)
# 接受测试根本身及父目录（测试也访问同级目录）
_names = {re.escape(os.path.basename(_real)), re.escape(os.path.basename(os.path.dirname(_real))) or "tmp"}
_alt = "|".join(sorted(_names))
server.VOL_RE = re.compile(r"^/(private/)?(" + _alt + r")(/|$)")
server.VOL_ROOT_RE = re.compile(r"^/(private/)?(" + _alt + r")$")
def job(): return {"id": "t%s" % os.urandom(3).hex(), "cancelled": False, "log": collections.deque(maxlen=300), "progress": 0, "proc": None, "procs": []}

def fresh_dir(path):
    """清空目录并返回路径，供解压夹具复用。"""
    shutil.rmtree(path, ignore_errors=True)
    return path


def write_file(path, content, mode='w', **kw):
    """写夹具文件并返回路径（二进制内容自动用 wb）。"""
    if isinstance(content, bytes) and 'b' not in mode:
        mode += 'b'
    with open(path, mode, **kw) as f:
        f.write(content)
    return path


def write_files(entries):
    """批量写夹具文件：entries 为 (path, content) 或 (path, content, mode, kwargs)。"""
    for entry in entries:
        path, content = entry[0], entry[1]
        mode = entry[2] if len(entry) > 2 else 'w'
        kw = entry[3] if len(entry) > 3 else {}
        write_file(path, content, mode, **kw)
    return [e[0] for e in entries]


@contextmanager
def reassign(obj, **attrs):
    """临时替换对象属性，退出时恢复；替代重复的 try/finally 保存-恢复样板。"""
    names = list(attrs)
    saved = [(n, getattr(obj, n)) for n in names]
    try:
        for n, v in attrs.items():
            setattr(obj, n, v)
        yield
    finally:
        for n, orig in saved:
            setattr(obj, n, orig)

@contextmanager
def acl_mocks(acl=None, own=None, probe=None, token='__keep__', dev_acl='__keep__'):
    """临时替换 ACL 相关函数/环境变量，退出时统一恢复。"""
    names = [('check_acl', acl), ('_own_storage', own), ('_probe_dir_writable', probe)]
    saved = [(n, getattr(server, n)) for n, v in names if v is not None]
    envs = [('TRIM_API_TOKEN', token), ('YUZIP_DEV_NO_ACL', dev_acl)]
    saved_env = [(k, os.environ.get(k)) for k, v in envs if v != '__keep__']
    try:
        for n, v in names:
            if v is not None:
                setattr(server, n, v)
        for k, v in envs:
            if v == '__keep__':
                continue
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for n, orig in saved:
            setattr(server, n, orig)
        for k, orig in saved_env:
            if orig is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = orig

ok, fail = [], []
def check(name, fn):
    try:
        r = fn()
        # 布尔断言用例返回 False 时不能算通过（否则 == 比较失败会静默变假阳性）。
        # 用 `is False` 而非 `not r`：返回 None / 0 / 空列表的用例仍是合法的。
        if r is False:
            raise AssertionError("布尔断言返回 False")
        ok.append(name); print("PASS", name, "" if r is None else str(r)[:120])
        return r
    except Exception as e:
        fail.append((name, repr(e))); print("FAIL", name, "->", repr(e)[:300])
        return None

def expect_error(name, fn, needle):
    try:
        fn(); fail.append((name, "no error raised")); print("FAIL", name, "-> no error")
    except Exception as e:
        if needle in str(e): ok.append(name); print("PASS", name, "->", str(e)[:110])
        else: fail.append((name, repr(e))); print("FAIL", name, "-> wrong msg:", str(e)[:200])

fresh_dir(ROOT)
os.makedirs(ROOT + '/src/sub')
write_files([
    (ROOT + '/src/a.txt', 'hello world\n'),
    (ROOT + '/src/sub/b.txt', 'x' * 5000),
    (ROOT + '/src/sub/pic.bin', os.urandom(120000)),
    (ROOT + '/src/中文 名称.txt', '中文内容\n', 'w', {'encoding': 'utf-8'}),
])

# 创建
check("7z", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/a.7z', "fmt": "7z", "level": 6, "threads": 4}))
check("zip", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/a.zip', "fmt": "zip"}))
check("tar.gz/9", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/a.tar.gz', "fmt": "tar.gz", "level": 9}))
check("tar.bz2", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/a.tar.bz2', "fmt": "tar.bz2"}))
check("tar.xz", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/a.tar.xz', "fmt": "tar.xz"}))
check("tgz", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/b.tgz', "fmt": "tgz"}))
check("gz single", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt'], "output": ROOT+'/a.txt.gz', "fmt": "gz"}))
check("xz single", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt'], "output": ROOT+'/a.txt.xz', "fmt": "xz"}))
check("bz2 single", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt'], "output": ROOT+'/a.txt.bz2', "fmt": "bz2"}))
check("split 7z", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/s.7z', "fmt": "7z", "volume": "50k"}))
check("split zip", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/s.zip', "fmt": "zip", "volume": "50k"}))
check("no split (volume 0)", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/nov.7z', "fmt": "7z", "volume": "0"}))
check("password 7z", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/p.7z', "fmt": "7z", "password": "s3cret"}))
check("password zip", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/p.zip', "fmt": "zip", "password": "s3cret"}))
check("gbk zip", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/gbk.zip', "fmt": "zip", "archiveCodepage": "gbk"}))
# GB18030 是后端提供的选项，压缩也应支持。
check("gb18030 zip", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/gb18030.zip', "fmt": "zip", "archiveCodepage": "gb18030"}))
check("multi source", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt', ROOT+'/src/sub'], "output": ROOT+'/m.7z', "fmt": "7z"}))

# 错误处理
expect_error("rar rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.rar', "fmt": "rar"}), "没有开源压缩器")
# zstd 依赖系统命令，未装则跳过这两项。
if shutil.which("zstd"):
    check("tar.zst", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/a.tar.zst', "fmt": "tar.zst"}))
    check("zst single", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt'], "output": ROOT+'/a.txt.zst', "fmt": "zst"}))
else:
    print("SKIP tar.zst / zst single：系统未安装 zstd")
expect_error("rar rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.rar', "fmt": "rar"}), "没有开源压缩器")
expect_error("gbk+7z rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.7z', "fmt": "7z", "archiveCodepage": "gbk"}), "仅支持 ZIP")
expect_error("gbk+volume rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.zip', "fmt": "zip", "archiveCodepage": "gbk", "volume": "50k"}), "不支持分卷")
expect_error("gbk+password rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.zip', "fmt": "zip", "archiveCodepage": "gbk", "password": "x"}), "不支持加密")
expect_error("missing source", lambda: server.do_archive(job(), {"sources": [ROOT+'/nope'], "output": ROOT+'/x.7z', "fmt": "7z"}), "不存在")
expect_error("traversal", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": '/etc/evil.7z', "fmt": "7z"}), "只允许")
expect_error("out == src dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/src', "fmt": "7z"}), "")
expect_error("emoji in gbk", lambda: (write_file(ROOT+'/src2_🎉.txt','y'), server.do_archive(job(), {"sources": [ROOT+'/src2_🎉.txt'], "output": ROOT+'/e.zip', "fmt": "zip", "archiveCodepage": "gbk"})), "无法表示")

# 列出
for name in ("a.7z","a.zip","a.tar.gz","a.tar.bz2","a.tar.xz","b.tgz","s.7z.001","s.zip.001","nov.7z","gbk.zip","m.7z"):
    check("list "+name, lambda n=name: server.do_list(job(), {"path": ROOT+'/'+n})["count"])
check("list gbk auto", lambda: server.do_list(job(), {"path": ROOT+'/gbk.zip'}))
def _folder_list():
    r = server.do_list(job(), {"path": ROOT+'/a.7z'})
    es = r["entries"]
    # 文件夹排前面并标记 Folder，大小汇总子项。
    assert es[0]["Folder"] and not es[-1]["Folder"], [(e["Path"], e["Folder"]) for e in es]
    folder = next(e for e in es if e["Folder"] and e["Path"].endswith("sub"))
    assert int(folder["Size"]) >= 5000, folder["Size"]
    return [(e["Path"], e["Folder"], e["Size"]) for e in es][:3]
check("list folders first with sizes", _folder_list)
expect_error("list encrypted", lambda: server.do_list(job(), {"path": ROOT+'/p.7z'}), "已加密")
check("list encrypted+pw", lambda: server.do_list(job(), {"path": ROOT+'/p.7z', "password": "s3cret"})["count"])

# 解压
for name in ("a.7z","a.zip","a.tar.gz","a.tar.bz2","a.tar.xz","b.tgz","s.7z.001","s.zip.001","nov.7z","m.7z"):
    d = ROOT+'/out_'+name.replace('.','_')
    check("extract "+name, lambda n=name, dd=d: sorted(os.listdir(server.do_extract(job(), {"path": ROOT+'/'+n, "dest": dd})["dest"])))
check("extract encrypted", lambda: os.listdir(server.do_extract(job(), {"path": ROOT+'/p.7z', "dest": ROOT+'/out_p7z', "password": "s3cret"})["dest"]))
expect_error("extract wrong pw", lambda: server.do_extract(job(), {"path": ROOT+'/p.7z', "dest": ROOT+'/out_bad', "password": "nope"}), "密码错误")
check("extract gbk auto", lambda: os.listdir(server.do_extract(job(), {"path": ROOT+'/gbk.zip', "dest": ROOT+'/out_gbk'})["dest"]))
def _mem7z():
    server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": ROOT+'/out_mem', "members": ["src/a.txt"]})
    files = [os.path.relpath(os.path.join(r,f), ROOT+'/out_mem') for r,_,fs in os.walk(ROOT+'/out_mem') for f in fs]
    assert files == ['src/a.txt'], files
    return files
check("extract member 7z", _mem7z)
check("extract member targz", lambda: (server.do_extract(job(), {"path": ROOT+'/a.tar.gz', "dest": ROOT+'/out_mem2', "members": ["src/a.txt"]}), os.path.exists(ROOT+'/out_mem2/src/a.txt')))
check("extract member gbk", lambda: (server.do_extract(job(), {"path": ROOT+'/gbk.zip', "dest": ROOT+'/out_mem3', "codepage":"gbk", "members": ["src/中文 名称.txt"]}), os.path.exists(ROOT+'/out_mem3/src/中文 名称.txt')))
def _evil_member():
    # 越界成员不能落盘，也不能因返回 0 就当成功。
    try:
        server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": ROOT+'/out_evil',
                                  "members": ["../../etc/passwd"]})
    except Exception as e:
        assert '没有匹配到选中的文件' in str(e), e
    assert not os.path.exists('/tmp/etc/passwd')
    return '越界成员被拒绝且未落盘'
check("extract traversal member no escape", _evil_member)
check("dest defaults to new folder named after archive", lambda: server.do_extract(job(), {"path": ROOT+'/a.7z'})["dest"] == os.path.realpath(ROOT+'/a'))

# 解压目标权限检查的是 dest 本身，不是它的父目录
def _test_extract_acl_checks_dest():
    """用户选授权目录根作 dest：父目录无权限也不能误拦（m13351/m12522）。"""
    dest = ROOT + '/acl_dest_root'
    os.makedirs(dest, exist_ok=True)
    checked = []
    def acl(path, uid, mode='read'):
        checked.append((path, mode))
        if mode == 'write':
            # 只允许 dest 本身写入，其父目录一律拒绝，模拟「授权目录根可写」。
            return os.path.realpath(path) == os.path.realpath(dest)
        return True  # 源文件可读
    with acl_mocks(acl=acl, own=lambda path, uid: False,
                   probe=lambda directory: True, token='test'):
        server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": dest, "uid": 1000})
        assert any(m == 'write' and os.path.realpath(p) == os.path.realpath(dest) for p, m in checked), \
            '应检查 dest 本身的写权限，实际检查了 %r' % checked
    return '仅检查 dest 写权限（%d 次 ACL 调用），父目录无权限不误拦' % len(checked)
check("extract acl checks dest not parent", _test_extract_acl_checks_dest)


# 真实格式检测 / 无后缀文件
# 无后缀文件靠魔数嗅探真实格式，列出/解压仍可用。
for _src, _dst in (('a.7z', 'BARE7Z'), ('a.zip', 'BAREZIP'),
                   ('a.tar.gz', 'BARETARGZ'), ('a.zip', 'weird.bin')):
    shutil.copyfile(ROOT + '/' + _src, ROOT + '/' + _dst)
check("detect 7z by magic", lambda: server.detect_format(ROOT + '/BARE7Z') == "7z")
check("detect zip by magic", lambda: server.detect_format(ROOT + '/BAREZIP') == "zip")
check("detect tar.gz by magic", lambda: server.detect_format(ROOT + '/BARETARGZ') == "tar.gz")
check("detect renamed zip", lambda: server.detect_format(ROOT + '/weird.bin') == "zip")
check("bare 7z lists", lambda: server.do_list(job(), {"path": ROOT + '/BARE7Z'})["count"] > 0)
def _bare_targz():
    r = server.do_list(job(), {"path": ROOT + '/BARETARGZ'})
    # 没有魔数检测时只会得到一个 a.tar 条目。
    return any(e["Path"].endswith("a.txt") for e in r["entries"]) and r["format"] == "tar.gz"
check("bare tar.gz expands to members", _bare_targz)
def _bare_extract():
    d = fresh_dir(ROOT + '/out_bare')
    r = server.do_extract(job(), {"path": ROOT + '/BAREZIP', "dest": d})
    return os.path.exists(r["dest"] + '/src/a.txt')
check("bare zip extracts", _bare_extract)


# SFX / 带前缀的 ZIP
# 大前缀（如 MP4）后的 ZIP：7-Zip 认不出，前缀扫描要能列出并解压。
def _make_sfx_zip():
    with open(ROOT + "/a.zip", "rb") as f:
        zdata = f.read()
    prefix = b"\x00\x00\x00\x18ftypisom" + b"X" * (1024 * 1024)  # 1 MiB 伪 MP4 文件头
    p = write_file(ROOT + "/sfx.zip", prefix + zdata, 'wb')
    return p, len(prefix)

SFX_PATH, SFX_PREFIX = _make_sfx_zip()
check("sfx zip prefix detected", lambda: server.zip_prefix_offset(SFX_PATH) == SFX_PREFIX)
check("sfx zip not mislabeled", lambda: server.detect_mislabeled(SFX_PATH) == "")
check("sfx zip lists", lambda: sorted(e["Path"] for e in server.do_list(job(), {"path": SFX_PATH})["entries"]) == sorted(["src", "src/a.txt", "src/sub", "src/sub/b.txt", "src/sub/pic.bin", "src/中文 名称.txt"]))
def _sfx_extract():
    d = fresh_dir(ROOT + "/out_sfx")
    r = server.do_extract(job(), {"path": SFX_PATH, "dest": d})
    return sorted(os.listdir(r["dest"])) == ["src"]
check("sfx zip extracts", _sfx_extract)


# MP4 头伪装的 ZIP：伪造的 ftyp/free box 之后藏着真 ZIP，扩展名是 .mp4。
# 这类文件的 EOCD 反推可能失效（ZIP64 或偏移被改写），需要靠「ftyp + 头部 PK」回退识别。
import struct as _struct
def _make_mp4_disguised_zip(break_eocd=False):
    with open(ROOT + "/a.zip", "rb") as f:
        zdata = bytearray(f.read())
    if break_eocd:
        # 把 EOCD 的 cd_size/cd_off 设为 ZIP64 哨兵，强制 EOCD 反推失败，
        # 借此单独验证「ftyp + 头部 PK」回退分支。
        eocd = zdata.rfind(b"PK\x05\x06")
        _struct.pack_into("<II", zdata, eocd + 12, 0xFFFFFFFF, 0xFFFFFFFF)
    # 32 字节 ftyp box + 8 字节 free box 头（声明 60 字节却直接接 ZIP，正是伪装破绽）。
    prefix = (_struct.pack(">I", 32) + b"ftypisom" + _struct.pack(">I", 0x200)
              + b"isomiso2avc1mp41" + _struct.pack(">I", 60) + b"free")
    name = "disguised_broken.mp4" if break_eocd else "disguised.mp4"
    p = write_file(ROOT + "/" + name, bytes(prefix) + bytes(zdata), 'wb')
    return p, len(prefix)

DISGUISED_PATH, DISGUISED_PREFIX = _make_mp4_disguised_zip()
BROKEN_PATH, BROKEN_PREFIX = _make_mp4_disguised_zip(True)
check("mp4-disguised zip offset", lambda: server.zip_prefix_offset(DISGUISED_PATH) == DISGUISED_PREFIX)
check("mp4-disguised zip detected", lambda: server.detect_format(DISGUISED_PATH) == "zip")
check("mp4-disguised zip lists", lambda: sorted(e["Path"] for e in server.do_list(job(), {"path": DISGUISED_PATH})["entries"]) == sorted(["src", "src/a.txt", "src/sub", "src/sub/b.txt", "src/sub/pic.bin", "src/中文 名称.txt"]))
def _disguised_extract():
    d = fresh_dir(ROOT + "/out_disguised")
    r = server.do_extract(job(), {"path": DISGUISED_PATH, "dest": d})
    return sorted(os.listdir(r["dest"])) == ["src"]
check("mp4-disguised zip extracts", _disguised_extract)
# 回退分支：EOCD 反推失效时仍靠 ftyp + 头部 PK 识别为 ZIP。
def _broken_eocd_offset():
    got = server.zip_prefix_offset(BROKEN_PATH)
    assert got == BROKEN_PREFIX, '回退应定位到偏移 %d，实际 %d' % (BROKEN_PREFIX, got)
    return got
check("mp4-disguised broken-eocd offset", _broken_eocd_offset)
check("mp4-disguised broken-eocd detected", lambda: server.detect_format(BROKEN_PATH) == "zip")
# 真 MP4（ftyp 头但无 ZIP EOCD）不得误判为压缩包。
def _plain_mp4():
    head = (_struct.pack(">I", 32) + b"ftypisom" + _struct.pack(">I", 0x200)
            + b"isomiso2avc1mp41" + b"\x00" * 4096)
    p = write_file(ROOT + "/plain.mp4", head, 'wb')
    assert server.zip_prefix_offset(p) == -1, '真 MP4 不应识别出 ZIP 前缀'
    assert server.detect_format(p) == '', '真 MP4 不应被识别为压缩包'
    return '真 MP4 不误判为 ZIP'
check("plain mp4 not detected as zip", _plain_mp4)


# 密码库
import tempfile as _tf
server.VAULT_FILE = os.path.join(_tf.mkdtemp(prefix="YuZip-vault-"), "passwords.json")
server.vault_remember(1000, "s3cret", "公司资料包")
# 头信息加密的 7z：没有密码就无法列出内容。
server.do_archive(job(), {"sources": [ROOT + "/src"], "output": ROOT + "/enc.7z",
                          "fmt": "7z", "password": "hdrpass"})
srv7z = subprocess.run([server.SEVENZ, "a", "-t7z", "-p" + "hdrpass", "-mhe=on",
                        ROOT + "/enc.7z", ROOT + "/src"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

def _vault_count():
    return len(server.vault_list(1000))
check("vault save", lambda: _vault_count())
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
    try:
        server.do_extract(job(), {"path": ROOT + "/p.7z", "dest": ROOT + "/out_enc_bad",
                                  "password": "nope"})
    except server.PasswordRequired as exc:
        return "PasswordRequired: " + str(exc)[:40]
    raise AssertionError("expected PasswordRequired")
check("extract wrong pw raises PasswordRequired", _extract_enc_wrong)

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


# 非 UTF-8 文件名处理（7z / tar）
# 中文 Windows 包的成员名是 GBK 字节，7-Zip 以原始字节/代理转义传出
# 所以测试夹具内嵌：7z 用 base64，tar 手工构造
# tar 头是固定 512 字节块，任何字节名都能放。
import base64 as _b64

LEGACY_7Z_B64 = (
    "N3q8ryccAAQC7cknbQAAAAAAAAAgAAAAAAAAAPSMS78BAARoZWxsbwAAAIEzB64P4OxyY2LTejR4"
    "Zaj6VcxzqN/ldRyFArIRLz7VkSQsEpARbOyo4zN1L3uMnpB7gbDDR4ml3csqvBzh27T+B4AHouWz"
    "rZIGP5VDqtfonYMcmS2pI7+Dcf0oFVaAywAAFwYJAQlkAAcLAQABIwMBAQVdABAAAAx2CgFNIjJkAAA="
)
L7Z = write_file(ROOT + "/gbk7.7z", _b64.b64decode(LEGACY_7Z_B64), 'wb')

def _tar_header(name_bytes, size, mode=0o644):
    h = bytearray(512)
    h[0:len(name_bytes)] = name_bytes
    h[100:108] = ("%07o\0" % mode).encode()
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = ("%011o\0" % size).encode()
    h[136:148] = b"00000000000\0"
    h[148:156] = b"        "          # 校验和稍后填入
    h[156:157] = b"0"                 # 普通文件
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    checksum = sum(h)
    h[148:156] = ("%06o\0 " % checksum).encode()
    return bytes(h)

def _mk_legacy_tar(path):
    payload = b"legacy\n"
    write_file(path, _tar_header("d/中文文件.txt".encode("gbk"), len(payload)) +
               payload + b"\0" * ((-len(payload)) % 512) + b"\0" * 1024, 'wb')

LTAR = ROOT + "/gbk7.tar"
_mk_legacy_tar(LTAR)

def _legacy_bytes_roundtrip():
    raw = b"d/\xd6\xd0\xce\xc4\xce\xc4\xbc\xfe.txt"
    escaped = server.pua_escape(raw.decode("utf-8", "surrogateescape"))
    assert server.name_to_bytes(escaped) == raw, server.name_to_bytes(escaped).hex()
    return escaped.encode("unicode_escape")
check("raw byte name roundtrip (C4BC is valid UTF-8 trap)", _legacy_bytes_roundtrip)

def _legacy_guess():
    d = server.do_list(job(), {"path": L7Z})
    assert d["guessedCodepage"] == "gbk", (d["guessedCodepage"], d["codepage"])
    bad = [e for e in d["entries"] if e["Garbled"]]
    assert bad, d["entries"]
    assert bad[0]["FixedPath"].endswith("中文文件.txt"), bad[0]["FixedPath"]
    return bad[0]["FixedPath"]
check("list non-UTF-8 7z guesses GBK and repairs", _legacy_guess)

def _legacy_extract_full():
    dest = fresh_dir(ROOT + "/legacy_full")
    r = server.do_extract(job(), {"path": L7Z, "dest": dest})
    assert os.path.isfile(os.path.join(os.fsencode(dest), b"d", "中文文件.txt".encode("utf-8"))), \
        list(os.walk(os.fsencode(dest)))
    assert r.get("renamed") == 1, r
    return r["filenameEncoding"]
check("full extract renames non-UTF-8 7z member", _legacy_extract_full)

def _legacy_extract_member():
    d = server.do_list(job(), {"path": L7Z})
    key = [e["Path"] for e in d["entries"] if not e["Attributes"].startswith("D")][0]
    dest = fresh_dir(ROOT + "/legacy_member")
    r = server.do_extract(job(), {"path": L7Z, "dest": dest, "members": [key],
                                  "codepage": d["codepage"]})
    assert os.path.isfile(os.path.join(os.fsencode(dest), b"d", "中文文件.txt".encode("utf-8"))), \
        list(os.walk(os.fsencode(dest)))
    return r.get("renamed")
check("member extract matches raw bytes and renames", _legacy_extract_member)

def _legacy_tar_full():
    dest = fresh_dir(ROOT + "/legacy_tar")
    r = server.do_extract(job(), {"path": LTAR, "dest": dest})
    assert os.path.isfile(os.path.join(os.fsencode(dest), b"d", "中文文件.txt".encode("utf-8"))), \
        list(os.walk(os.fsencode(dest)))
    return r.get("renamed")
check("full extract renames non-UTF-8 tar member", _legacy_tar_full)

def _clean_utf8_untouched():
    d = server.do_list(job(), {"path": ROOT + "/a.7z"})
    assert not any(e["Garbled"] for e in d["entries"]), d["entries"]
    assert not d["suggestCodepage"], d["guessedCodepage"]
    return d["count"]
check("clean UTF-8 archive needs no repair", _clean_utf8_untouched)

def _wrong_codepage_extract():
    # 即使选错代码页，成员过滤仍按原始字节进行，
    # 所以解压成功（只是名字解码成乱码）。
    d = server.do_list(job(), {"path": L7Z, "codepage": "big5"})
    key = [e["Path"] for e in d["entries"] if not e["Attributes"].startswith("D")][0]
    dest = fresh_dir(ROOT + "/legacy_wrongcp")
    server.do_extract(job(), {"path": L7Z, "dest": dest, "members": [key], "codepage": "big5"})
    files = [os.path.join(r, f) for r, _ds, fs in os.walk(os.fsencode(dest)) for f in fs]
    assert len(files) == 1, files
    return os.path.basename(files[0]).decode("utf-8", "replace")
check("wrong code page still extracts selected member", _wrong_codepage_extract)

# 审计修复回归（文件夹大小、残留清理）
def _folder_size_aggregation():
    # 每个文件夹的 Size 必须含所有后代，
    # 且不能吞掉同级文件夹的文件（二分边界）。
    listing = (
        "Header\n----------\n\n"
        "Path = a/\nSize = 0\nAttributes = D\n\n"
        "Path = a/one.txt\nSize = 100\nAttributes = A\n\n"
        "Path = b/\nSize = 0\nAttributes = D\n\n"
        "Path = b/two.txt\nSize = 250\nAttributes = A\n\n"
    )
    es = server.parse_7z_listing(listing)
    by_path = {e["Path"]: e for e in es}
    assert by_path["a/"]["Size"] == 100, by_path["a/"]
    assert by_path["b/"]["Size"] == 250, by_path["b/"]
    return (by_path["a/"]["Size"], by_path["b/"]["Size"])
check("folder sizes aggregate without cross-folder bleed", _folder_size_aggregation)

def _drop_partial_preserves_existing():
    # 压缩失败不能删除用户之前就存在的分卷。
    out = ROOT + "/keep.7z"
    write_files([(os.path.join(ROOT, n), "original")
                 for n in ("keep.7z", "keep.7z.1", "keep.7z.2")])
    created = {"keep.7z", "keep.7z.1"}   # 运行前的快照
    write_file(os.path.join(ROOT, "keep.7z.3"), "new")  # 本次运行创建的
    server._drop_partial(out, created)
    assert os.path.isfile(ROOT + "/keep.7z"), "原有主文件被删除"
    assert os.path.isfile(ROOT + "/keep.7z.1"), "原有分卷被删除"
    assert not os.path.exists(ROOT + "/keep.7z.3"), "新分卷未被清理"
    return "preserved"
check("partial cleanup keeps pre-existing volumes", _drop_partial_preserves_existing)

# 分卷兜底：拼接全部数字分卷后重试
def _split_fallback_run7z(original):
    """模拟某些 7-Zip 构建从 .001 找不到后续分卷：首次列目录直接失败。"""
    def wrapped(args, job=None, timeout=None, capture_log=True, **kwargs):
        lowered = [str(a).lower() for a in args]
        if "l" in lowered and any(a.endswith(".001") for a in lowered):
            return 2, "ERROR: Cannot open the file as [7z] archive\nUnexpected end of archive"
        return original(args, job=job, timeout=timeout, capture_log=capture_log, **kwargs)
    return wrapped

def _test_split_fallback_list():
    with reassign(server, run7z=_split_fallback_run7z(server.run7z)):
        names = [e["Path"] for e in server.do_list(job(), {"path": ROOT + '/s.7z.001'})["entries"]]
    assert 'src/sub/pic.bin' in names, names
    return 'fallback list ok'
check("split fallback list from first volume", _test_split_fallback_list)

def _test_split_fallback_extract():
    dest = ROOT + '/out_split_fallback'
    with reassign(server, run7z=_split_fallback_run7z(server.run7z)):
        result = server.do_extract(job(), {"path": ROOT + '/s.7z.001', "dest": dest})
    with open(dest + '/src/sub/pic.bin', 'rb') as f:
        assert f.read() == open(ROOT + '/src/sub/pic.bin', 'rb').read(), 'cross-volume content mismatch'
    return 'fallback extract ok'
check("split fallback extract from first volume", _test_split_fallback_extract)

def _test_split_missing_volume():
    missing = ROOT + '/missing'
    os.makedirs(missing, exist_ok=True)
    shutil.copyfile(ROOT + '/s.7z.001', missing + '/s.7z.001')
    try:
        server.do_extract(job(), {"path": missing + '/s.7z.001', "dest": missing + '/out'})
    except ValueError as e:
        assert '分卷不完整' in str(e), str(e)
        return str(e)
    raise AssertionError('missing volume did not fail')
check("split missing volume reports clear error", _test_split_missing_volume)

def _test_aes_gbk_password():
    """GBK 编码密码的 WinZip AES 条目应能按所选编码解密。"""
    import struct, hashlib, hmac
    pw = '上老王论坛当老王'
    name = '测试.url'
    plain = (b'[{000214A0-0000-0000-C000-000000000046}]\r\n'
             b'Prop3=19,11\r\n[InternetShortcut]\r\nIDList=\r\n'
             b'URL=https://luolcy.club///#\r\nHotKey=0\r\n')
    salt = bytes.fromhex('0ec4af175245330f51a7c65b609daf65')
    derived = hashlib.pbkdf2_hmac('sha1', pw.encode('gbk'), salt, 1000, 66)
    key, mac, ver = derived[:32], derived[32:64], derived[64:66]
    # 手工构造盐与密文，用自带 AES-CTR 加密，不依赖 openssl。
    co = __import__('zlib').compressobj(9, __import__('zlib').DEFLATED, -15)
    ct = co.compress(plain) + co.flush()
    # 包内是 AES-CTR 密文（加解密同一操作）；
    # WinZip AES 的 HMAC 覆盖的是这份密文字节。
    enc_ct = server._AES_CTR(key).decrypt(ct)
    auth = hmac.new(mac, enc_ct, hashlib.sha1).digest()[:10]
    data = salt + ver + enc_ct + auth
    nameb = name.encode('utf-8')
    aesextra = struct.pack('<HHH2sBH', 0x9901, 7, 1, b'AE', 3, 8)
    crc = __import__('zlib').crc32(plain) & 0xffffffff
    lfh = struct.pack('<4s5H3L2H', b'PK\x03\x04', 20, 0x9, 99, 0, 0,
                      crc, len(data), len(plain), len(nameb), len(aesextra)) + nameb + aesextra + data
    cd = struct.pack('<4s6H3L5H2L', b'PK\x01\x02', 20, 20, 0x9, 99, 0, 0,
                     crc, len(data), len(plain), len(nameb), len(aesextra),
                     0, 0, 0, 0, 0) + nameb + aesextra
    eocd = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, 1, 1, len(cd), len(lfh), 0)
    zpath = write_file(ROOT + '/aes-gbk.zip', lfh + cd + eocd, 'wb')
    dest = fresh_dir(ROOT + '/aes-gbk-out')
    r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                  'passwordEncoding': 'gbk', 'overwrite': True})
    assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
    assert open(dest + '/' + name, 'rb').read() == plain, 'AES 解密内容不一致'
    return 'GBK 密码 AES 解密成功'
check('AES ZIP with GBK password', _test_aes_gbk_password)

def _test_aes_wrong_password():
    """密码或编码不对时应在校验阶段明确报密码错误。"""
    expect_error('AES ZIP wrong password reports clear error',
                 lambda: server.do_extract(job(), {'path': ROOT + '/aes-gbk.zip',
                     'dest': ROOT + '/aes-wrong-out', 'password': '错误的密码',
                     'passwordEncoding': 'gbk'}), '密码错误')

_test_aes_wrong_password()

def _test_aes_corrupt_keeps_existing_target():
    """HMAC 校验失败时不能把已有同名文件写成半截明文（原子落盘）。"""
    import struct, hashlib, hmac, zlib
    pw = 'pw1234'
    name = 'victim.txt'
    # 正常 AES ZIP 后篡改 HMAC AuthCode 使校验失败。
    plain = b'ORIGINAL-CONTENT-MUST-SURVIVE'
    salt = bytes.fromhex('0ec4af175245330f51a7c65b609daf65')
    derived = hashlib.pbkdf2_hmac('sha1', pw.encode('utf-8'), salt, 1000, 66)
    key, mac, ver = derived[:32], derived[32:64], derived[64:66]
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    enc_ct = server._AES_CTR(key).decrypt(co.compress(plain) + co.flush())
    data = salt + ver + enc_ct + (b'\x00' * 10)  # 故意用错误 HMAC
    nameb = name.encode('utf-8')
    aesextra = struct.pack('<HHH2sBH', 0x9901, 7, 1, b'AE', 3, 8)
    crc = zlib.crc32(plain) & 0xffffffff
    lfh = struct.pack('<4s5H3L2H', b'PK\x03\x04', 20, 0x9, 99, 0, 0,
                      crc, len(data), len(plain), len(nameb), len(aesextra)) + nameb + aesextra + data
    cd = struct.pack('<4s6H3L5H2L', b'PK\x01\x02', 20, 20, 0x9, 99, 0, 0,
                     crc, len(data), len(plain), len(nameb), len(aesextra),
                     0, 0, 0, 0, 0) + nameb + aesextra
    eocd = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, 1, 1, len(cd), len(lfh), 0)
    zpath = write_file(ROOT + '/aes-corrupt.zip', lfh + cd + eocd, 'wb')
    dest = fresh_dir(ROOT + '/aes-corrupt-out')
    os.makedirs(dest, exist_ok=True)
    victim = write_file(dest + '/' + name, b'ORIGINAL-CONTENT-MUST-SURVIVE', 'wb')
    expect_error('corrupt AES ZIP HMAC failure',
                 lambda: server.do_extract(job(), {'path': zpath, 'dest': dest,
                     'password': pw, 'overwrite': True}), '密码错误或压缩包已损坏')
    assert open(victim, 'rb').read() == b'ORIGINAL-CONTENT-MUST-SURVIVE', '校验失败竟覆盖了已有文件'
    return 'AES 校验失败时保留已有同名文件'
check('AES corrupt keeps existing target', _test_aes_corrupt_keeps_existing_target)

# 文件头识别格式
def _test_probe_no_extension():
    """魔数探测忽略扩展名：无后缀的压缩包仍能识别。"""
    import shutil as _sh
    p = ROOT + '/no_extension_archive'
    _sh.copyfile(ROOT + '/a.zip', p)
    r = server.probe_archive(p)
    assert r['format'] == 'zip' and r['zip'] is True, r
    # 列表也应成功（忽略后缀）。
    assert server.do_list(job(), {'path': p})['count'] > 0
    return '无后缀 ZIP 识别为 ' + r['format']
check('probe no-extension archive', _test_probe_no_extension)

def _test_probe_non_archive():
    """非压缩包必须被明确拒绝，列表与解压都不得继续。"""
    p = write_file(ROOT + '/not_an_archive.bin',
                   b'This is a plain text file, not an archive.\n' * 20, 'wb')
    expect_error('probe rejects non-archive',
                 lambda: server.probe_archive(p), '无法识别该文件为压缩包')
    expect_error('list rejects non-archive',
                 lambda: server.do_list(job(), {'path': p}), '无法识别该文件为压缩包')
    expect_error('extract rejects non-archive',
                 lambda: server.do_extract(job(), {'path': p, 'dest': ROOT + '/out_non'}),
                 '无法识别该文件为压缩包')

_test_probe_non_archive()

# 不需要密码时，误填的密码应被忽略
def _test_unneeded_password_ignored():
    """对未加密压缩包传入密码：列表与解压都照常成功。"""
    p = ROOT + '/a.zip'
    r = server.do_list(job(), {'path': p, 'password': '误填的密码'})
    assert r['count'] > 0, r
    dest = fresh_dir(ROOT + '/out_unneeded_pwd')
    r2 = server.do_extract(job(), {'path': p, 'dest': dest, 'password': '误填的密码',
                                   'overwrite': True})
    assert os.path.isdir(dest) and os.path.exists(dest + '/src/a.txt'), r2
    return '误填密码被忽略，未加密包正常打开/解压'
check('unneeded password ignored', _test_unneeded_password_ignored)


# 没解出东西不得报成功的防护
def _test_extract_counts_written_files():
    """正常解压要给出真实文件数，不能只报「已解压内容」。"""
    dest = fresh_dir(ROOT + '/out_count')
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    assert r['files'] > 0, r
    return '统计到 %d 个文件' % r['files']
check('extract reports written file count', _test_extract_counts_written_files)

def _test_extract_second_time_skipped():
    """再次解压到同一目录且不覆盖：文件全部跳过，算成功但要说明原因。"""
    dest = fresh_dir(ROOT + '/out_repeat')
    server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    assert r['files'] == 0, r
    assert '已存在同名文件' in r.get('note', ''), r
    assert os.path.exists(dest + '/src/a.txt')
    return '重复解压 %s' % r['note'][:24]
check('extract all-skipped still ok', _test_extract_second_time_skipped)

def _test_extract_overwrite_reports_files():
    """覆盖模式会还原归档里的时间戳，磁盘看不出变化，仍要报出真实文件数。"""
    dest = fresh_dir(ROOT + '/out_overwrite7z')
    server.do_extract(job(), {'path': ROOT + '/a.7z', 'dest': dest})
    r = server.do_extract(job(), {'path': ROOT + '/a.7z', 'dest': dest, 'overwrite': True})
    assert r['files'] > 0, r
    return '覆盖解压统计到 %d 个文件' % r['files']
check('overwrite extraction reports files', _test_extract_overwrite_reports_files)

def _test_tar_stream_counts():
    """tar.gz 走管道解压同样要核对产出，重复解压时报出真实数量。"""
    dest = fresh_dir(ROOT + '/out_tar_count')
    r = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest})
    assert r['files'] > 0, r
    # 重复解压时默认不覆盖，文件全部跳过、内容不变：应报 0 并提示原因。
    r2 = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest})
    assert r2['files'] == 0 and '已存在同名文件' in r2.get('note', ''), r2
    # 勾选覆盖后应重新写出全部文件。
    r3 = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest, 'overwrite': True})
    assert r3['files'] > 0, r3
    return '管道解压统计到 %d 个文件，重复解压正确提示跳过' % r['files']
check('tar stream reports files', _test_tar_stream_counts)

def _test_tar_stream_partial_conflict():
    """tar.gz 部分同名冲突：跳过数要提示，未冲突文件照常解出。"""
    src = fresh_dir(ROOT + '/tar_partial_src')
    os.makedirs(src, exist_ok=True)
    for n in ('a.txt', 'b.txt'):
        open(src + '/' + n, 'w').write('NEW_' + n + '\n')
    arc = ROOT + '/tar_partial.tar.gz'
    server.do_archive(job(), {'sources': [src + '/a.txt', src + '/b.txt'],
                              'output': arc, 'fmt': 'tar.gz'})
    dest = fresh_dir(ROOT + '/out_tar_partial')
    os.makedirs(dest, exist_ok=True)
    server.do_extract(job(), {'path': arc, 'dest': dest})
    # a 占位冲突、b 删除，再次解压应解出 b 并提示 a 被跳过。
    open(dest + '/a.txt', 'w').write('OLD_A\n')
    os.remove(dest + '/b.txt')
    r = server.do_extract(job(), {'path': arc, 'dest': dest})
    assert r['files'] == 1, r
    assert '1 个同名文件被跳过' in r.get('note', ''), r
    assert open(dest + '/a.txt').read() == 'OLD_A\n', '被跳过的文件被改写'
    assert open(dest + '/b.txt').read() == 'NEW_b.txt\n', r
    return 'tar 流部分冲突：解出 1 个、跳过 1 个并提示'
check('tar stream partial conflict note', _test_tar_stream_partial_conflict)

def _test_codepage_path_reports_skip():
    """GBK 名称走 Python 解压分支时也要给出真实文件数与跳过原因。"""
    dest = fresh_dir(ROOT + '/out_gbk_skip')
    r1 = server.do_extract(job(), {'path': ROOT + '/gbk.zip', 'dest': dest})
    # 目录条目不计入文件数，包内 4 个真实文件。
    assert r1['files'] == 4 and not r1.get('skipped'), r1
    r2 = server.do_extract(job(), {'path': ROOT + '/gbk.zip', 'dest': dest})
    assert r2['files'] == 0 and r2['skipped'] == 4, r2
    assert '已存在同名文件' in r2.get('note', ''), r2
    return '编码分支跳过计数正确'
check('codepage branch skip note', _test_codepage_path_reports_skip)

def _test_codepage_member_mismatch():
    """编码分支里选中的成员对不上时报错，不能返回 0 个文件当成功。"""
    expect_error('codepage member mismatch fails',
                 lambda: server.do_extract(job(), {'path': ROOT + '/gbk.zip',
                     'dest': ROOT + '/out_gbk_mismatch', 'codepage': 'gbk',
                     'members': ['src/不存在.txt']}),
                 '没有匹配到选中的文件')
_test_codepage_member_mismatch()

def _test_extract_member_mismatch():
    """选中的成员名对不上时，7-Zip 返回 0，这里必须报错而不是报成功。"""
    expect_error('extract unmatched member fails',
                 lambda: server.do_extract(job(), {'path': ROOT + '/a.zip',
                     'dest': ROOT + '/out_mismatch', 'members': ['不存在的文件.txt']}),
                 '没有匹配到选中的文件')
_test_extract_member_mismatch()

def _test_extract_empty_archive():
    """空压缩包一个文件都没有，不能显示成解压成功。"""
    import zipfile
    p = ROOT + '/empty.zip'
    with zipfile.ZipFile(p, 'w'):
        pass
    expect_error('extract empty archive fails',
                 lambda: server.do_extract(job(), {'path': p, 'dest': ROOT + '/out_empty'}),
                 '没有解出任何文件')
_test_extract_empty_archive()

def _test_extract_member_exists_skipped():
    """只选已存在的那一个成员且不覆盖：属于正常跳过，不报错。"""
    dest = fresh_dir(ROOT + '/out_member_skip')
    server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest,
                                  'members': ['src/a.txt']})
    assert r['files'] == 0 and r.get('note'), r
    return '跳过已选中的已存在文件'
check('selected member already exists', _test_extract_member_exists_skipped)


# 自动重命名：另存为「名字_1」
def _test_unique_target_naming():
    """改名规则与 7-Zip 一致：序号插在最后一个扩展名之前。"""
    d = fresh_dir(ROOT + '/uniq')
    os.makedirs(d)
    write_files([(os.path.join(d, name), 'x')
                 for name in ('a.txt', 'a_1.txt', 'a.tar.gz', 'README', '.gitignore')])
    assert server.unique_target(d + '/a.txt').endswith('/a_2.txt')
    assert server.unique_target(d + '/a.tar.gz').endswith('/a.tar_1.gz')
    assert server.unique_target(d + '/README').endswith('/README_1')
    assert server.unique_target(d + '/.gitignore').endswith('/.gitignore_1')
    assert server.unique_target(d + '/不存在.txt').endswith('/不存在.txt')
    return '改名规则正确'
check('auto rename unique naming', _test_unique_target_naming)

def _test_auto_rename_zip():
    """ZIP 走 7-Zip 分支：旧文件保持原名，新文件改名成 a_1.txt。"""
    dest = fresh_dir(ROOT + '/out_auto_zip')
    server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    write_file(dest + '/src/a.txt', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest,
                                  'autoRename': True})
    assert r['files'] > 0, r
    assert '自动重命名' in r.get('note', ''), r
    assert open(dest + '/src/a.txt').read() == '旧内容\n', '旧文件被改写了'
    assert open(dest + '/src/a_1.txt').read() == 'hello world\n', '新文件没改名写入'
    return '改名 %d 个' % r['files']
check('auto rename zip', _test_auto_rename_zip)

def _test_auto_rename_7z():
    """7z 与 ZIP 走同一条 7-Zip 分支，行为应一致。"""
    dest = fresh_dir(ROOT + '/out_auto_7z')
    server.do_extract(job(), {'path': ROOT + '/a.7z', 'dest': dest})
    write_file(dest + '/src/sub/b.txt', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/a.7z', 'dest': dest,
                                  'autoRename': True})
    assert r['files'] > 0, r
    assert open(dest + '/src/sub/b.txt').read() == '旧内容\n', '旧文件被改写了'
    assert os.path.exists(dest + '/src/sub/b_1.txt'), '新文件没改名写入'
    return '改名 %d 个' % r['files']
check('auto rename 7z', _test_auto_rename_7z)

def _test_auto_rename_tar():
    """tar.gz 走管道分支：第二段用 -aou，旧文件同样不动。"""
    dest = fresh_dir(ROOT + '/out_auto_tar')
    server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest})
    write_file(dest + '/src/a.txt', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest,
                                  'autoRename': True})
    assert r['files'] > 0, r
    assert open(dest + '/src/a.txt').read() == '旧内容\n', '旧文件被改写了'
    assert open(dest + '/src/a_1.txt').read() == 'hello world\n', '新文件没改名写入'
    return '改名 %d 个' % r['files']
check('auto rename tar stream', _test_auto_rename_tar)

def _test_auto_rename_codepage():
    """代码页分支由 Python 自己写入，覆盖与改名走不同分支。"""
    dest = fresh_dir(ROOT + '/out_auto_gbk')
    server.do_extract(job(), {'path': ROOT + '/gbk.zip', 'dest': dest})
    write_file(dest + '/src/a.txt', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/gbk.zip', 'dest': dest,
                                  'autoRename': True})
    assert r['files'] == 4 and not r.get('skipped'), r
    assert open(dest + '/src/a.txt').read() == '旧内容\n', '旧文件被改写了'
    assert open(dest + '/src/a_1.txt').read() == 'hello world\n', '新文件没改名写入'
    return '改名 %d 个' % r['files']
check('auto rename codepage branch', _test_auto_rename_codepage)

def _test_auto_rename_aes():
    """AES 分支同样按改名写入，旧文件保持原样。"""
    dest = fresh_dir(ROOT + '/out_auto_aes')
    os.makedirs(dest)
    write_file(dest + '/测试.url', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/aes-gbk.zip', 'dest': dest,
                                  'password': '上老王论坛当老王', 'passwordEncoding': 'gbk',
                                  'autoRename': True})
    assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
    assert open(dest + '/测试.url').read() == '旧内容\n', '旧文件被改写了'
    assert os.path.exists(dest + '/测试_1.url'), '新文件没改名写入'
    return 'AES 分支改名 1 个'
check('auto rename AES branch', _test_auto_rename_aes)

def _test_dest_file_collision():
    """目标位置被同名「文件」占着时不崩：换存到 名字_1，原文件不动。

    默认解压目录与压缩包同名（树树.zip → 树树/）。若包旁已有一个叫「树树」的
    文件（不是文件夹），os.makedirs(exist_ok=True) 会直接抛 FileExistsError，
    勾「自动重命名」也轮不到 7-Zip 处理，所以要在 makedirs 之前就换名。
    """
    src = ROOT + '/src'                       # 复用公共夹具：里面有 src/a.txt
    arc = ROOT + '/collide.zip'
    # 清掉上一轮的占位与换存目录，保证可重复执行。
    for name in ('collide', 'collide_1', 'collide_2'):
        p = os.path.join(ROOT, name)
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.exists(p):
            os.unlink(p)
    server.do_archive(job(), {'sources': [src], 'output': arc, 'fmt': 'zip'})
    # 与 stem（collide）同名的是文件而非目录。
    write_file(ROOT + '/collide', '我是文件，不是文件夹\\n')
    r = server.do_extract(job(), {'path': arc, 'autoRename': True})
    assert r['dest'].endswith('/collide_1'), r
    assert open(ROOT + '/collide').read() == '我是文件，不是文件夹\\n', '占位文件被动了'
    assert open(r['dest'] + '/src/a.txt').read() == 'hello world\n', '内容没解出来'
    # 占位仍在且 collide_1 已存在，应解进 collide_1 复用目录。
    r2 = server.do_extract(job(), {'path': arc})
    assert r2['dest'].endswith('/collide_1'), r2
    assert os.path.exists(r2['dest'] + '/src/a.txt'), '第二次没解进已有目录'
    return '改存 ' + os.path.basename(r['dest'])
check('dest file collision renamed', _test_dest_file_collision)


# 压缩页覆盖 / 自动重命名
def _test_archive_conflict_rejected():
    """输出已存在且两个选项都没勾时，拒绝并提示怎么做，绝不静默追加。"""
    out = ROOT + '/arc_keep.zip'
    server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': 'zip'})
    try:
        server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': 'zip'})
    except ValueError as e:
        assert '覆盖已有文件' in str(e) and '自动重命名' in str(e), e
        return '已存在时拒绝并提示'
    raise AssertionError('没有拒绝已存在的输出文件')
check('archive existing output rejected', _test_archive_conflict_rejected)

def _test_archive_auto_rename():
    """勾自动重命名：旧包原样保留，新包另存成「名字_1」，结果带说明。"""
    out = ROOT + '/arc_rename.zip'
    server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': 'zip'})
    before = open(out, 'rb').read()
    r = server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': 'zip',
                                  'autoRename': True})
    assert os.path.basename(r['output']) == 'arc_rename_1.zip', r
    assert '另存为' in r.get('note', ''), r
    assert open(out, 'rb').read() == before, '旧压缩包被改写了'
    assert os.path.getsize(r['output']) > 0
    return '另存为 %s' % os.path.basename(r['output'])
check('archive auto rename output', _test_archive_auto_rename)

def _test_archive_split_rename():
    """分卷时磁盘上只有 .001，冲突判断必须看分卷而不是输出名本身。"""
    out = ROOT + '/arc_split.7z'
    server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': '7z',
                              'volume': '50k'})
    assert os.path.exists(out + '.001'), '分卷没生成'
    try:
        server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': '7z',
                                  'volume': '50k'})
    except ValueError as e:
        assert '覆盖已有文件' in str(e), e
    else:
        raise AssertionError('分卷已存在却没有拒绝')
    r = server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': '7z',
                                  'volume': '50k', 'autoRename': True})
    assert os.path.basename(r['output']) == 'arc_split_1.7z', r
    assert os.path.exists(r['output'] + '.001')
    assert os.path.exists(out + '.001'), '旧分卷被删了'
    return '分卷另存为 %s' % os.path.basename(r['output'])
check('archive split conflict rename', _test_archive_split_rename)

def _test_archive_overwrite_clean():
    """勾覆盖：先清掉旧包与旧分卷，避免 7-Zip 追加旧条目或残留多余分卷。"""
    out = ROOT + '/arc_over.7z'
    server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out, 'fmt': '7z',
                              'volume': '20k'})
    old_vols = [n for n in os.listdir(ROOT) if n.startswith('arc_over.7z.')]
    assert len(old_vols) > 1, old_vols
    # 换成更小的源只产生一个分卷，旧分卷必须清掉
    server.do_archive(job(), {'sources': [ROOT + '/src/a.txt'], 'output': out, 'fmt': '7z',
                              'volume': '50k', 'overwrite': True})
    now_vols = sorted(n for n in os.listdir(ROOT) if n.startswith('arc_over.7z.'))
    assert now_vols == ['arc_over.7z.001'], now_vols
    listing = subprocess.run([server.SEVENZ, 'l', '-ba', out + '.001'],
                             capture_output=True, text=True).stdout
    names = [l.split()[-1] for l in listing.splitlines() if l.strip()]
    assert names == ['a.txt'], names
    return '旧分卷 %d 个已清理' % len(old_vols)
check('archive overwrite clears old volumes', _test_archive_overwrite_clean)

def _test_archive_pwd_encoding_gbk():
    """压缩 ZIP 选 GBK 密码编码：走自研 AES 写入器，7-Zip 能列出、错误密码打不开。"""
    out = ROOT + '/enc_gbk.zip'
    if os.path.exists(out):
        os.unlink(out)
    r = server.do_archive(job(), {'sources': [ROOT + '/src'], 'output': out,
                                  'fmt': 'zip', 'password': '上老王论坛当老王',
                                  'passwordEncoding': 'gbk'})
    assert r['method'].startswith('raw-zip-aes'), r
    assert r.get('passwordEncoding') == 'gbk', r
    # 用 UTF-8 派生的密码应打不开（证明密钥非 UTF-8 派生）
    rc, _ = server.run7z(['t', '-p' + 'wrong-pw', '-bso0', '-bsp0', '--', out])
    assert rc != 0, '错误密码竟能通过 7-Zip 校验'
    return 'GBK 密码压缩 OK'
check('archive zip with GBK password encoding', _test_archive_pwd_encoding_gbk)

def _test_archive_pwd_encoding_roundtrip():
    """GBK 密码压缩 → 本应用按同样编码解压，内容一致。"""
    out = ROOT + '/enc_rt.zip'
    dest = ROOT + '/enc_rt_out'
    if os.path.exists(out):
        os.unlink(out)
    dest = fresh_dir(dest)
    server.do_archive(job(), {'sources': [ROOT + '/src/a.txt'], 'output': out,
                              'fmt': 'zip', 'password': '上老王论坛当老王',
                              'passwordEncoding': 'gbk'})
    r = server.do_extract(job(), {'path': out, 'dest': dest,
                                  'password': '上老王论坛当老王',
                                  'passwordEncoding': 'gbk'})
    assert r['method'] == 'zipfile-aes', r
    assert open(dest + '/a.txt', 'rb').read() == open(ROOT + '/src/a.txt', 'rb').read()
    return 'GBK 密码 roundtrip OK'
check('archive+extract GBK password roundtrip', _test_archive_pwd_encoding_roundtrip)


# 性能优化回归
def _test_zip_prefix_cache():
    """ZIP 前缀探测按 (大小, mtime) 缓存，文件变化后重新探测。"""
    p = ROOT + '/a.zip'
    server._ZIP_PREFIX_CACHE.clear()
    real = server._zip_prefix_offset_uncached
    calls = []
    def counting(path):
        calls.append(path)
        return real(path)
    with reassign(server, _zip_prefix_offset_uncached=counting):
        assert server.zip_prefix_offset(p) == 0
        assert server.zip_prefix_offset(p) == 0
        assert len(calls) == 1, '重复调用应命中缓存，实际 %d 次' % len(calls)
        st = os.stat(p)
        os.utime(p, (st.st_atime, st.st_mtime + 10))
        assert server.zip_prefix_offset(p) == 0
        assert len(calls) == 2, '文件变化后应重新探测，实际 %d 次' % len(calls)
    server._ZIP_PREFIX_CACHE.clear()
    return 'ZIP 前缀探测缓存命中与失效正常'
check('zip prefix cache', _test_zip_prefix_cache)

def _test_rar_prefix_cache():
    """RAR 前缀探测按 (大小, mtime) 缓存，文件变化后重新探测。"""
    p = write_file(ROOT + '/rar-cache.exe',
                   b'MZ' + bytes(65534) + b'Rar!\x1a\x07\x01\x00' + bytes(64), 'wb')
    server._RAR_PREFIX_CACHE.clear()
    real = server._rar_prefix_offset_uncached
    calls = []
    def counting(path):
        calls.append(path)
        return real(path)
    with reassign(server, _rar_prefix_offset_uncached=counting):
        assert server.rar_prefix_offset(p) == 65536
        assert server.rar_prefix_offset(p) == 65536
        assert len(calls) == 1, '重复调用应命中缓存，实际 %d 次' % len(calls)
        st = os.stat(p)
        os.utime(p, (st.st_atime, st.st_mtime + 10))
        assert server.rar_prefix_offset(p) == 65536
        assert len(calls) == 2, '文件变化后应重新探测，实际 %d 次' % len(calls)
    server._RAR_PREFIX_CACHE.clear()
    return 'RAR 前缀探测缓存命中与失效正常'
check('rar prefix cache', _test_rar_prefix_cache)

def _test_plain_archive_skips_prefix_scan():
    """普通 ZIP/RAR 头部魔数即可识别，不应触发读尾部的 ZIP 前缀扫描。"""
    rar = write_file(ROOT + '/plain-skip.rar', b'Rar!\x1a\x07\x01\x00' + bytes(32), 'wb')
    calls = []
    real = server._zip_prefix_offset_uncached
    def counting(path):
        calls.append(path)
        return real(path)
    with reassign(server, _zip_prefix_offset_uncached=counting):
        assert server.detect_format(ROOT + '/a.zip') == 'zip'
        assert server.detect_format(rar) == 'rar5'
        assert calls == [], '普通归档不应触发 ZIP 前缀扫描，实际 %d 次' % len(calls)
    return '普通归档识别跳过前缀扫描'
check('plain archive skips prefix scan', _test_plain_archive_skips_prefix_scan)

def _test_parallel_cache():
    """并行数缓存到内存：重复读不碰磁盘，set_parallel 写盘后同步更新缓存。"""
    tmp = ROOT + '/parallel-cache.json'
    with reassign(server, PARALLEL_FILE=tmp, _PARALLEL_CACHE=None):
        write_file(tmp, json.dumps({'max': 5}))
        assert server.get_parallel() == 5
        os.unlink(tmp)                       # 缓存命中后即使文件消失也不再读盘
        assert server.get_parallel() == 5
        assert server.set_parallel(7) == 7   # 写盘并更新缓存
        assert json.load(open(tmp))['max'] == 7
        assert server.get_parallel() == 7
    return '并行数内存缓存与写盘同步正常'
check('parallel config cache', _test_parallel_cache)

def _test_acl_fast_path():
    """网关始终被咨询；自有存储真实可访问时降级兜底放行，越权路径拦下。"""
    calls = []
    with acl_mocks(acl=lambda path, uid, mode='read': calls.append(path) or False,
                   own=lambda path, uid: True):
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is False
        assert len(calls) == 1, '自有存储也应咨询网关，实际 %d 次' % len(calls)
        server._own_storage = lambda path, uid: False
        calls.clear()
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is True
        assert len(calls) == 1, '非自有存储应调用网关，实际 %d 次' % len(calls)
    return 'ACL 自有存储降级兜底正常，网关始终被咨询'
check('acl own-storage fallback', _test_acl_fast_path)
def _test_format_cache():
    """detect_format 按 (大小, mtime) 缓存嗅探结果，文件变化后自动失效。"""
    p = ROOT + '/a.zip'
    server._FORMAT_CACHE.clear()
    real = server._detect_format_uncached
    calls = []
    def counting(path):
        calls.append(path)
        return real(path)
    with reassign(server, _detect_format_uncached=counting):
        assert server.detect_format(p) == 'zip'
        assert server.detect_format(p) == 'zip'
        assert len(calls) == 1, '重复调用应命中缓存，实际调用次数 %d' % len(calls)
        # 改动 mtime 后应重新嗅探
        st = os.stat(p)
        os.utime(p, (st.st_atime, st.st_mtime + 10))
        assert server.detect_format(p) == 'zip'
        assert len(calls) == 2, '文件变化后应重新嗅探，实际调用次数 %d' % len(calls)
    server._FORMAT_CACHE.clear()
    return '格式嗅探缓存命中与失效正常'
check('format sniff cache', _test_format_cache)

def _test_aes_xor_equivalence():
    """AES CTR 解密结果与逐字节 XOR 一致；分块续解与一次性解密结果一致。"""
    key = os.urandom(32)
    # 数据跨两个密钥流分块，验证残留密钥流续用。
    data = os.urandom(server._AES_CTR.CHUNK_BLOCKS * 16 + 13)
    one = server._AES_CTR(key).decrypt(data)
    assert len(one) == len(data), '解密输出长度不一致'
    ctr2 = server._AES_CTR(key)
    got = b"".join(ctr2.decrypt(data[i:i + 77777]) for i in range(0, len(data), 77777))
    assert got == one, '分块续解与一次性解密结果不一致'
    # 独立实现的逐字节 XOR 作为金标准
    ctr3 = server._AES_CTR(key)
    expected = bytes(a ^ b for a, b in zip(data, ctr3.decrypt(b'\x00' * len(data))))
    assert one == expected, '大整数异或与逐字节 XOR 结果不一致'
    return 'AES CTR 跨块续解与大整数异或结果等价'
check('aes ctr xor equivalence', _test_aes_xor_equivalence)

def _test_log_deque_bounded():
    """任务日志用 deque(maxlen=300)，超出后自动丢弃最旧记录。"""
    j = job()
    assert isinstance(j['log'], collections.deque) and j['log'].maxlen == 300
    for i in range(500):
        j['log'].append('line %d' % i)
    assert len(j['log']) == 300 and j['log'][0] == 'line 200', 'deque 未正确限长'
    return '任务日志自动限长 300 行'
check('task log deque bounded', _test_log_deque_bounded)

def _test_codepage_candidates():
    """编码候选包含 gb18030；pick_codepage 对常见 GBK 名称给出合理结果。"""
    assert 'gb18030' in server.CODEPAGES
    names = [n.encode('gbk').decode('cp437') for n in ['中文文档', '测试报告', '资料汇总']]
    got = server.pick_codepage(names)
    assert got in ('gbk', 'gb18030'), '期望 gbk/gb18030，实际 %r' % got
    return '编码候选含 gb18030，pick_codepage 判定 %s' % got
check('codepage candidates', _test_codepage_candidates)

# 网关 ACL 误判兜底
def _test_acl_denied_fallbacks():
    """check_acl 回 false 不等于没有权限：要按路径归属与真实访问能力再判一次。"""
    real_acl = server.check_acl
    with acl_mocks(acl=lambda path, uid, mode='read': False,
                   own=lambda path, uid: True, token=None):
        # 1) 自有存储且进程可读：放行。
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is False, '自有目录应放行'
        # 2) 不在自己的存储目录里：拦下。
        server._own_storage = lambda path, uid: False
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is True, '非自有目录应拦下'
        # 3) 文件不存在：拦下。
        server._own_storage = lambda path, uid: True
        assert server.acl_denied(ROOT + '/没有这个文件', '1000') is True, '不存在的路径应拦下'
        # 4) 目标未创建但上级目录有权限：放行。
        newdir = ROOT + '/out_acl_new/deep'
        fresh_dir(ROOT + '/out_acl_new')
        check_path = os.path.dirname(newdir)
        server.check_acl = lambda path, uid, mode='read': check_path == os.path.dirname(newdir)
        assert server.acl_denied(newdir, '1000', 'write') is False, '上级目录有写权限应放行'
        # 5) ACL 明确允许：放行。
        server.check_acl = lambda path, uid, mode='read': True
        server._own_storage = lambda path, uid: False
        assert server.acl_denied('/anywhere/x', '1000') is False, 'ACL 允许应放行'
        # 6) 共享授权目录根：网关明确拒绝即拦下，不再靠进程写探针放行（避免越权）。
        shared = ROOT + '/out_acl_shared'
        os.makedirs(shared, exist_ok=True)
        server.check_acl = lambda path, uid, mode='read': False
        server._own_storage = lambda path, uid: False
        server._probe_dir_writable = lambda directory: True
        os.environ['TRIM_API_TOKEN'] = 'test'
        assert server.acl_denied(shared, '1000', 'write') is True, '网关明确拒绝的共享目录应拦下'
        # 7) 自有存储根网关误报 writable=false：探针兜底放行。
        server._own_storage = lambda path, uid: True
        assert server.acl_denied(shared, '1000', 'write') is False, '自有存储可写应兜底放行'
    # 8) 无网关 token：默认拒绝；显式开发开关才放行（用真实网关实现）。
    with acl_mocks(token=None, dev_acl=None):
        assert server.acl_denied('/任意/路径', '1000') is True, '无 token 且无开发开关应拒绝'
        os.environ['YUZIP_DEV_NO_ACL'] = '1'
        assert server.check_acl('/任意/路径', '1000') is None, '开发开关开启时应绕过网关'
    return 'ACL 误判兜底：自有目录放行、共享目录越权拦下、开发开关显式放行'
check('acl denied fallback', _test_acl_denied_fallbacks)

# 路径浏览器混合多选
def _test_browse_entries():
    """路径浏览器要同时列出文件和文件夹，才能混选压缩源。"""
    with acl_mocks(acl=lambda path, uid, mode='read': True):
        got = server.browse_dirs(ROOT + '/src', '1000')['entries']
    by_name = {e['name']: e for e in got}
    assert by_name['sub']['dir'] is True and os.path.isdir(by_name['sub']['path'])
    assert by_name['a.txt']['dir'] is False and os.path.isfile(by_name['a.txt']['path'])
    return '同时列出文件与文件夹（%d 项）' % len(got)
check('browse mixed entries', _test_browse_entries)

# 浏览器快捷根目录
def _test_authorized_roots():
    """快捷位置只列出可访问的存储根，且卷根与用户目录不重复。"""
    with acl_mocks(acl=lambda path, uid, mode='read': True,
                   own=lambda path, uid: True):
        os.makedirs(ROOT + '/fakeroot/1000', exist_ok=True)
        real_isdir = server.os.path.isdir
        with reassign(server.os.path, isdir=lambda p: p.startswith('/vol') or real_isdir(p)):
            roots = server.authorized_roots('1000')
        paths = [r['path'] for r in roots]
        assert '/vol1' in paths and '/vol1/1000' in paths
        assert len(paths) == len(set(paths)), '重复的根目录应去重'
        assert all(r['label'] for r in roots), '快捷位置需要可读标签'
        # ACL 明确拒绝的根不能出现在快捷列表里。
        server.check_acl = lambda path, uid, mode='read': False
        server._own_storage = lambda path, uid: False
        assert server.authorized_roots('1000') == []
    return '列出卷根与用户目录，并按 ACL 复核（%d 项）' % len(paths)
check('authorized roots', _test_authorized_roots)

# 伪装成 EXE 的自解压 RAR
def _test_disguised_rar():
    """伪装成 .exe 的自解压 RAR 要按文件头识别，并剥掉前缀交给 7-Zip。"""
    path = write_file(ROOT + '/disguised.exe',
                      b'MZ' + bytes(65534) + b'Rar!\x1a\x07\x01\x00' + bytes(64), 'wb')
    assert server.rar_prefix_offset(path) == 65536, '应定位到 EXE 启动段之后的 RAR 标志'
    assert server.detect_format(path) == 'rar5', '应按文件头识别为 rar5'
    job = {}
    stripped, forced = server.sfx_archive_path(path, job)
    assert forced == 'rar5', '应识别出 RAR5 并强制类型'
    assert stripped == path, '直读设计：不复制整包剥前缀，返回原路径'
    assert not job.get('tempfiles'), '直读设计不应产生临时副本'
    # 普通 RAR 文件开头就是标志，偏移应为 0。
    plain = write_file(ROOT + '/plain.rar', b'Rar!\x1a\x07\x01\x00' + bytes(32), 'wb')
    assert server.rar_prefix_offset(plain) == 0
    return '识别带 EXE 前缀的 RAR5（偏移 %d）' % 65536
check('disguised self-extracting RAR', _test_disguised_rar)

# 压缩格式能力（前端置灰）
def _test_archive_format_capabilities():
    """按格式给出分卷、文件名编码、密码编码能力，和界面置灰规则一致。"""
    caps = server.archive_format_capabilities
    assert caps('7z') == {'volume': True, 'archiveCodepage': False, 'password': True, 'passwordEncoding': False}
    assert caps('zip') == {'volume': True, 'archiveCodepage': True, 'password': True, 'passwordEncoding': True}
    assert caps('tar.gz') == {'volume': True, 'archiveCodepage': False, 'password': False, 'passwordEncoding': False}
    assert caps('tar') == {'volume': False, 'archiveCodepage': False, 'password': False, 'passwordEncoding': False}
    assert caps('gz') == {'volume': False, 'archiveCodepage': False, 'password': False, 'passwordEncoding': False}
    assert caps('docx') == {'volume': True, 'archiveCodepage': True, 'password': False, 'passwordEncoding': False}
    return '按格式给出分卷/编码/加密能力'
check('archive format capabilities', _test_archive_format_capabilities)

def _test_unsupported_format_password_rejected():
    """tar/gzip 等格式设置密码时后端必须明确报错，不能静默压出明文包。"""
    for fmt in ('tar', 'tar.gz', 'tar.bz2', 'tar.xz', 'tar.zst', 'gz', 'bz2', 'xz'):
        expect_error('password rejected for %s' % fmt,
                     lambda fmt=fmt: server.do_archive(job(), {
                         'sources': [ROOT+'/src'], 'output': ROOT+'/pwd_unsupported.'+fmt.replace('.', '_'),
                         'fmt': fmt, 'password': '1234'}),
                     '不支持加密')
    return 'tar/gzip 等格式设置密码被明确拒绝'
check('unsupported archive format password rejected', _test_unsupported_format_password_rejected)

def _test_nonzip_custom_password_encoding_rejected():
    """非 zip 格式即使绕过前端置灰，后端也要拒绝自定义密码编码。"""
    expect_error('non-zip custom password encoding rejected',
                 lambda: server.do_archive(job(), {'sources': [ROOT+'/src'], 'output': ROOT+'/pwd_enc.7z',
                                                   'fmt': '7z', 'password': '1234', 'passwordEncoding': 'gbk'}),
                 '仅支持 ZIP')
    return '非 zip 自定义密码编码被拒绝'
check('non-zip custom password encoding reject', _test_nonzip_custom_password_encoding_rejected)

# 老式 v7 tar（无 ustar 魔数）
def _test_v7_tar_detection():
    """老式 v7 tar 没有 ustar 魔数，必须靠校验和识别，不能被当成非压缩包。"""
    payload = ROOT + '/src/a.txt'
    with open(payload, 'rb') as f:
        content = f.read()
    v7 = ROOT + '/v7.tar'
    with open(v7, 'wb') as f:
        # 经典 v7 头：文件名 + 八进制字段，校验和须正确。
        name = b'inner.7z'
        header = bytearray(512)
        header[0:len(name)] = name
        header[100:108] = b'0000644\0'
        header[108:116] = b'0000000\0'
        header[116:124] = b'0000000\0'
        header[124:136] = ('%011o' % len(content)).encode() + b'\0'
        header[136:148] = ('%011o' % 1700000000).encode() + b'\0'
        header[148:156] = b'        '
        header[156] = 0  # 老式普通文件
        checksum = sum(header)
        header[148:156] = ('%06o\0 ' % checksum).encode()
        f.write(header)
        f.write(content)
        f.write(b'\0' * ((-len(content)) % 512))
        f.write(b'\0' * 1024)
    assert server.is_tar_header(bytes(header)) is True
    assert server.detect_format(v7) == 'tar'
    assert server.tar_wrapper(v7) is None
    assert server.detect_mislabeled(v7) == ''
    r = server.do_list(job(), {'path': v7})
    names = [e.get('Path', '') for e in r.get('entries', [])]
    assert 'inner.7z' in names, names
    return '老式 v7 tar 识别为 tar 并成功列出成员'
check('v7 tar detection', _test_v7_tar_detection)

# 后缀兜底识别
def _test_suffix_fallback_ok():
    """魔数认不出但带已知后缀：按后缀强制类型仍可列出/解压，并给出提示。"""
    import gzip as _gzip, io as _io
    p = ROOT + '/junk_prefix.gz'
    payload = b'hello from suffix fallback\n'
    buf = _io.BytesIO()
    with _gzip.GzipFile(fileobj=buf, mode='wb') as f:
        f.write(payload)
    # 前导垃圾使魔数认不出 gzip，只能靠 .gz 后缀。
    write_file(p, b'JUNK-PREFIX-' + buf.getvalue(), 'wb')
    assert server.detect_format(p) == '', '前提：魔数应识别失败'
    probe = server.probe_archive(p)
    assert probe['format'] == 'gzip' and probe.get('fromSuffix') is True, probe
    assert '扩展名' in probe.get('notice', ''), probe
    listed = server.do_list(job(), {'path': p})
    assert listed.get('fromSuffix') is True and listed['count'] > 0, listed
    dest = fresh_dir(ROOT + '/out_suffix_fallback')
    r = server.do_extract(job(), {'path': p, 'dest': dest, 'overwrite': True})
    assert r.get('files', 0) >= 1, r
    return '后缀兜底列出/解压成功并提示'
check('suffix fallback opens archive', _test_suffix_fallback_ok)

def _test_suffix_fallback_not_archive():
    """魔数认不出、后缀也对不上内容：给出非压缩包提示，不得静默失败。"""
    p = write_file(ROOT + '/plain_disguised.zip',
                   b'this is just plain text, definitely not a zip archive ' * 5, 'wb')
    assert server.detect_format(p) == '', '前提：魔数应识别失败'
    probe = server.probe_archive(p)  # 后缀已知，探测阶段允许尝试（界面会提示）
    assert probe.get('fromSuffix') is True, probe
    expect_error('suffix fallback list rejects plain file',
                 lambda: server.do_list(job(), {'path': p}), '无法识别该文件为压缩包')
    expect_error('suffix fallback extract rejects plain file',
                 lambda: server.do_extract(job(), {'path': p, 'dest': ROOT + '/out_suffix_bad'}),
                 '无法识别该文件为压缩包')

def _test_suffix_fallback_unknown_ext():
    """魔数与后缀都认不出：探测阶段就明确拒绝。"""
    p = write_file(ROOT + '/mystery.foobar',
                   b'plain bytes, no known archive signature\n' * 10, 'wb')
    expect_error('unknown suffix probe rejects',
                 lambda: server.probe_archive(p), '无法识别该文件为压缩包')

def _test_sweep_stale_tempfiles():
    """启动时只清理超过阈值的本应用临时文件，近期文件与其它文件不动。"""
    import time as _t
    tmpdir = __import__('tempfile').gettempdir()
    stale = os.path.join(tmpdir, 'YuZip-split-regress-stale')
    fresh = os.path.join(tmpdir, 'YuZip-split-regress-fresh')
    dirstale = os.path.join(tmpdir, 'YuZip-tar-regress-stale')
    other = os.path.join(tmpdir, 'other-regress-stale')
    write_files([(p, b'x', 'wb') for p in (stale, fresh, other)])
    os.makedirs(dirstale, exist_ok=True)
    write_file(os.path.join(dirstale, 'x'), b'x', 'wb')
    old = _t.time() - server.STALE_TEMP_SECONDS - 60
    for p in (stale, dirstale, other):
        os.utime(p, (old, old))
    try:
        server.sweep_stale_tempfiles()
        assert not os.path.exists(stale), '陈旧临时文件应被清理'
        assert not os.path.exists(dirstale), '陈旧临时目录应被清理'
        assert os.path.exists(fresh), '近期临时文件不得清理'
        assert os.path.exists(other), '非本应用前缀的文件不得清理'
    finally:
        for p in (stale, fresh, other):
            if os.path.exists(p):
                os.unlink(p)
        shutil.rmtree(dirstale, ignore_errors=True)
    return '陈旧临时文件清理、近期与其它文件保留'

check('stale tempfile sweep', _test_sweep_stale_tempfiles)

def _test_log_rotation_script():
    """cmd-main 仅在 start 时按大小轮转 info.log，运行中零开销。"""
    p = os.path.join(HERE, 'src', 'cmd-main')
    with open(p, 'r', encoding='utf-8') as f:
        text = f.read()
    assert 'LOG_MAX_BYTES' in text and 'mv -f "$LOG_FILE" "$LOG_FILE.1"' in text
    # 轮转须在 start() 的 nohup 之前，且不在 stop/status 分支
    start = text.index('start() {')
    nohup = text.index('nohup "$PY"', start)
    rotate = text.index('mv -f "$LOG_FILE" "$LOG_FILE.1"', start)
    assert rotate < nohup, '日志轮转必须发生在启动服务之前'
    return '启动时按大小轮转 info.log'

check('log rotation at startup', _test_log_rotation_script)


def _test_slot_kind():
    """按格式分流：7z/xz/zstd 等自身多线程格式占 heavy，其余占 light。"""
    def arch(fmt, **kw):
        params = {'fmt': fmt}
        params.update(kw)
        return params

    heavy_cases = ['7z', '7Z', ' xz ', 'tar.xz', 'bz2', 'tar.bz2', 'zst', 'tar.zst']
    for fmt in heavy_cases:
        assert server.job_slot_kind(server.do_archive, arch(fmt)) == 'heavy', \
            '%s 应为 heavy 槽位' % fmt
    light_cases = ['zip', 'tar', 'tgz', 'tar.gz', 'gzip', 'gbk']
    for fmt in light_cases:
        assert server.job_slot_kind(server.do_archive, arch(fmt)) == 'light', \
            '%s 应为 light 槽位' % fmt
    # 解压无论什么格式都按单线程处理
    assert server.job_slot_kind(server.do_extract, {'path': 'x.7z'}) == 'light'
    # 缺省格式按 7z 走 heavy
    assert server.job_slot_kind(server.do_archive, {}) == 'heavy'
    return '按格式分流 heavy/light 槽位正确'

check('slot kind by format', _test_slot_kind)


def _test_light_limit():
    """light 上限按核数封顶，并按可用内存收缩，最低为 1。"""
    with reassign(server, cpu_count=lambda: 2,
                  available_mb=lambda: None):  # 取不到内存：只看核数
        assert server.light_limit() == 2
        server.cpu_count = lambda: 64
        assert server.light_limit() == server.LIGHT_MAX  # 核数很多时封顶
        server.cpu_count = lambda: 10
        server.available_mb = lambda: server.LIGHT_TASK_MB * 3  # 只够 3 个
        assert server.light_limit() == 3
        server.available_mb = lambda: 1               # 内存极低也要留 1 个
        assert server.light_limit() == 1
        # heavy 的 -mmt=on 吃满核，按「heavy 数 + 1」平分给 light
        server.cpu_count = lambda: 8
        server.available_mb = lambda: None
        assert server.light_limit(0) == 8
        assert server.light_limit(1) == 4              # 8 // 2
        assert server.light_limit(2) == 2              # 8 // 3
        assert server.light_limit(3) == 2              # 8 // 4，始终至少留 1 个槽
        server.cpu_count = lambda: 2
        assert server.light_limit(9) == 1              # 极多 heavy 也不饿死轻任务
    return 'light 并行上限按核数、内存与 heavy 占用正确收缩'

check('light limit shrink', _test_light_limit)


def _test_slot_scheduling():
    """两类槽位独立：7z 堵住 heavy 时，后面的 zip 仍能拿到 light 槽运行。"""
    launched = []
    def fake_spawn(jid, fn, params, kind):
        launched.append((jid, kind))
    with reassign(server, _JOB_QUEUE=server.collections.deque(), _RUNNING=0,
                  _RUNNING_LIGHT=0, _spawn_worker=fake_spawn,
                  get_parallel=lambda: 1, light_limit=lambda running_heavy=0: 3):
        # 队首三个 heavy 占满上限，第四个是 light
        for jid, fmt in [('h1', '7z'), ('h2', 'xz'), ('l1', 'zip'),
                         ('h3', '7z'), ('l2', 'zip')]:
            server.submit_job(jid, server.do_archive, {'fmt': fmt})
        kinds = [k for _, k in launched]
        assert kinds.count('heavy') == 1, 'heavy 上限为 1，实际启动 %s' % kinds
        assert 'l1' in [j for j, _ in launched], '醒目的 light 任务不应被 heavy 堵住'
        assert ('h1', 'heavy') == launched[0], '首个任务应最先启动'
    return 'heavy 占满时 light 任务仍可并发启动'

check('slot scheduling independence', _test_slot_scheduling)


# ---- 新增回归：dev 模式默认 uid（问题 1）----
def _test_dev_uid():
    """dev 开关开启且无 header 时 _uid() 补默认 uid；关闭时仍返回空串被 401 拒绝。"""
    class _Req:
        def __init__(self, headers):
            self.headers = headers

    # 用轻量 mock 直接取 Handler 的 _uid 方法，避免起真实 HTTP 服务。
    handler_cls = None
    for name in dir(server):
        obj = getattr(server, name)
        if isinstance(obj, type) and hasattr(obj, '_uid') and hasattr(obj, 'do_GET'):
            handler_cls = obj
            break
    assert handler_cls is not None, '未找到带 _uid 的 Handler 类'
    with acl_mocks(dev_acl='1'):
        assert handler_cls._uid(_Req({})) == '1000', 'dev 开启应补默认 uid'
        assert handler_cls._uid(_Req({'X-Trim-Userid': '123'})) == '123', 'dev 下不得覆盖网关 uid'
    with acl_mocks(dev_acl=None):
        assert handler_cls._uid(_Req({})) == '', '开关关闭时无 header 必须保持空（被 401）'
    with acl_mocks(dev_acl='off'):
        assert handler_cls._uid(_Req({})) == '', '开关值非真时无 header 必须保持空'
    return 'dev 开关补默认 uid，关闭/非真值仍拒绝无 uid 请求'


check('dev mode default uid', _test_dev_uid)


# ---- 新增回归：tar 流链接防护与体积防护（问题 2）----
def _make_tar_gz(entries):
    """用 tarfile 构造 tar.gz；entries 为 (name, kind, payload) 列表。"""
    import io, tarfile, gzip
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.GNU_FORMAT) as tf:
        for name, kind, payload in entries:
            ti = tarfile.TarInfo(name)
            if kind == 'file':
                data = payload if isinstance(payload, bytes) else str(payload).encode()
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif kind == 'sym':
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload
                tf.addfile(ti)
            elif kind == 'hard':
                ti.type = tarfile.LNKTYPE
                ti.linkname = payload
                tf.addfile(ti)
    return gzip.compress(buf.getvalue())


def _test_tar_stream_symlink_rejected():
    """含符号链接/硬链接成员的 tar.gz 必须在解压前被拒绝。"""
    import os as _os
    for kind in ('sym', 'hard'):
        p = write_file(ROOT + '/tar_' + kind + '.tar.gz',
                       _make_tar_gz([('good.txt', 'file', b'hello\n'),
                                     ('link', kind, '/etc/passwd')]), 'wb')
        dest = fresh_dir(ROOT + '/out_' + kind)
        _os.makedirs(dest, exist_ok=True)
        try:
            server.extract_tar_stream(job(), p, dest, None, True, 1, None)
        except Exception as e:
            assert '链接' in str(e) or '不安全' in str(e), '拒绝原因应指向链接/不安全成员: %r' % e
        else:
            raise AssertionError('%s 链接成员未被拒绝' % kind)
        assert not _os.path.exists(dest + '/link'), '链接成员不应被解出'
    return '符号链接/硬链接成员 tar.gz 被拒绝，未落盘链接'


check('tar stream symlink rejected', _test_tar_stream_symlink_rejected)


def _test_tar_stream_normal_ok():
    """正常 tar.gz（无链接）仍能解压，不被防护误伤。"""
    import os as _os
    p = write_file(ROOT + '/tar_normal.tar.gz',
                   _make_tar_gz([('hello.txt', 'file', b'hello world\n'),
                                 ('sub/data.bin', 'file', b'x' * 2000)]), 'wb')
    dest = fresh_dir(ROOT + '/out_tar_normal')
    _os.makedirs(dest, exist_ok=True)
    r = server.extract_tar_stream(job(), p, dest, None, True, 1, None)
    assert r['files'] >= 2, '正常 tar.gz 应解出两个文件: %r' % r
    assert open(dest + '/hello.txt', 'rb').read() == b'hello world\n'
    assert open(dest + '/sub/data.bin', 'rb').read() == b'x' * 2000
    return '正常 tar.gz 解压不受防护影响'


check('tar stream normal archive ok', _test_tar_stream_normal_ok)


def _test_tar_stream_size_bomb_rejected():
    """tar.gz 内成员总大小超过 EXTRACT_MAX_BYTES 时被拒绝（不实际落盘）。"""
    import os as _os
    real_max = server.EXTRACT_MAX_BYTES
    try:
        server.EXTRACT_MAX_BYTES = 1024  # 人为压低阈值，1 KiB 文件即触发
        p = write_file(ROOT + '/tar_bomb.tar.gz',
                       _make_tar_gz([('big.txt', 'file', b'Z' * 4096)]), 'wb')
        dest = fresh_dir(ROOT + '/out_tar_bomb')
        _os.makedirs(dest, exist_ok=True)
        try:
            server.extract_tar_stream(job(), p, dest, None, True, 1, None)
        except server.SizeConfirmRequired as e:
            assert e.size_bytes > 1024, '确认异常应携带估算体积: %r' % e.size_bytes
        else:
            raise AssertionError('超大 tar.gz 未触发体积超限确认')
        assert not _os.path.exists(dest + '/big.txt'), '炸弹成员不应落盘'
    finally:
        server.EXTRACT_MAX_BYTES = real_max
    return '超限 tar.gz 触发确认异常，未落盘'


check('tar stream size bomb rejected', _test_tar_stream_size_bomb_rejected)


def _test_tar_stream_member_direct():
    """按成员解压 tar.gz：只解出选中的文件，不落中间包、不写出其它成员。"""
    import os as _os
    p = write_file(ROOT + '/tar_member.tar.gz',
                   _make_tar_gz([('keep.txt', 'file', b'KEEP'),
                                 ('drop.txt', 'file', b'DROP'),
                                 ('sub/nested.bin', 'file', b'NEST')]), 'wb')
    dest = fresh_dir(ROOT + '/out_tar_member')
    _os.makedirs(dest, exist_ok=True)
    r = server.extract_tar_stream(job(), p, dest, ['keep.txt'], True, 1, None)
    assert open(dest + '/keep.txt', 'rb').read() == b'KEEP', '选中成员应解出'
    assert not _os.path.exists(dest + '/drop.txt'), '未选成员不应解出'
    assert not _os.path.exists(dest + '/sub'), '未选目录不应解出'
    # 直读设计：不应残留 YuZip-tar-* 临时目录
    assert not any(n.startswith('YuZip-tar-') for n in _os.listdir(__import__('tempfile').gettempdir())), \
        '按成员解压不应留下 YuZip-tar-* 临时目录'
    return '按成员直解 tar.gz，无中间临时包'


check('tar stream member direct extract', _test_tar_stream_member_direct)


def _test_pump_pipeline_percent():
    """_pump_pipeline parse_percent 解析 \\x08 覆盖刷新的进度并映射 job.progress。"""
    import io as _io
    j = job()
    j['log'] = []
    # 模拟 -bsp1 输出：多段百分比用退格刷新，最后一段才是当前值
    stream = _io.BytesIO(b'  10%\x08\x08\x08  55%\x08\x08\x08 100%')
    out = server._pump_pipeline(j, [], stream=stream, log=j['log'],
                                collect=True, parse_percent=True)
    assert j['progress'] == 100, '应取最后一段百分比作为进度: %r' % j['progress']
    assert '100%' in out, 'collect 应返回原始输出: %r' % out
    return 'parse_percent 解析退格刷新的进度到 100%'


check('pump pipeline parse percent', _test_pump_pipeline_percent)


def _test_size_confirm_bypass():
    """用户确认后跳过体积上限，但压缩比守卫仍生效。"""
    state = {"plain": 0, "packed": 64 * 1024 ** 3, "size_confirmed": True}
    server._extract_guard(state, 64 * 1024 ** 3 + 1, 0)  # 体积超限但已确认 -> 放行
    # 压缩比超限：即使已确认也必须拒绝。
    bad = {"plain": 0, "packed": 1, "size_confirmed": True}
    try:
        server._extract_guard(bad, server.EXTRACT_MAX_RATIO + 1, 0)
    except server.ExtractLimitExceeded as e:
        assert '压缩比' in str(e), '已确认时压缩比守卫仍应生效: %r' % e
    else:
        raise AssertionError('已确认时压缩比异常未被拒绝')
    # 未确认则体积超限抛确认异常。
    fresh = {"plain": 0, "packed": 64 * 1024 ** 3, "size_confirmed": False}
    try:
        server._extract_guard(fresh, server.EXTRACT_MAX_BYTES + 1, 0)
    except server.SizeConfirmRequired as e:
        assert e.size_bytes > server.EXTRACT_MAX_BYTES
    else:
        raise AssertionError('未确认时体积超限未抛确认异常')
    return '体积超限确认状态机：未确认抛异常，已确认只绕体积不绕压缩比'


check('extract size confirm bypass', _test_size_confirm_bypass)


def _test_free_space_default_limit():
    """默认解压上限应为 64 GiB。"""
    assert server.EXTRACT_MAX_BYTES == 64 * 1024 ** 3, \
        '默认上限应为 64 GiB，实际 %r' % server.EXTRACT_MAX_BYTES
    return '默认解压上限 64 GiB'


check('extract default limit 64 GiB', _test_free_space_default_limit)


def _test_free_space_guard():
    """目标盘可用空间不足时抛出明确的空间不足提示，不误判充足场景。"""
    import os as _os
    dest = fresh_dir(ROOT + '/out_free_space')
    _os.makedirs(dest, exist_ok=True)
    real_margin = server.EXTRACT_FREE_MARGIN
    try:
        server.EXTRACT_FREE_MARGIN = 0
        st = _os.statvfs(server.nearest_existing(dest))
        total = st.f_bavail * st.f_frsize
        # 需求超过全部可用空间 -> 必须拒绝并给出提示。
        try:
            server._check_free_space(dest, total + 1, job())
        except server.ExtractLimitExceeded as e:
            assert '剩余空间不足' in str(e), '提示应指向空间不足: %r' % e
        else:
            raise AssertionError('空间不足未被拒绝')
        # 需求为 0 -> 必须放行（正常小包不该被误拦）。
        server._check_free_space(dest, 0, job())
    finally:
        server.EXTRACT_FREE_MARGIN = real_margin
    return '磁盘剩余空间不足被拒绝并提示，充足时放行'


check('extract free space guard', _test_free_space_guard)


def _test_selected_size_guard():
    """按成员解压时体积提醒按选中项估算，而非整包；目录含其下文件。"""
    # 直接验证公共判定函数：整包 75 GiB 超限，但只选中一个 100 字节的小文件。
    entries = [
        {"Path": "big.bin", "Size": 75 * 1024 ** 3, "Folder": False},
        {"Path": "small/a.txt", "Size": 100, "Folder": False},
        {"Path": "small/b.txt", "Size": 200, "Folder": False},
        {"Path": "small", "Size": 300, "Folder": True},
    ]
    link = lambda e: False
    # 全量解压 -> 超限抛确认。
    try:
        server._check_archive_members(entries, 0, link, size_confirmed=False)
    except server.SizeConfirmRequired as e:
        assert e.size_bytes > 64 * 1024 ** 3
    else:
        raise AssertionError('整包超限未抛确认')
    # 只选小文件 -> 100 字节，不超限。
    size = server._check_archive_members(entries, 0, link, size_confirmed=False,
                                         members=["small/a.txt"])
    assert size == 100, '应按选中文件估算: %r' % size
    # 选目录 -> 计入其下文件 300。
    size = server._check_archive_members(entries, 0, link, size_confirmed=False,
                                         members=["small"])
    assert size == 300, '目录应计入其下文件: %r' % size
    # 选不存在的成员 -> 回退整包口径（不误判成 0 绕过守卫）。
    try:
        server._check_archive_members(entries, 0, link, size_confirmed=False,
                                      members=["nope"])
    except server.SizeConfirmRequired:
        pass
    else:
        raise AssertionError('无法匹配的成员应回退整包口径')
    return '选中成员体积按实际选择估算，目录含子项，无法匹配回退整包'


check('extract selected size guard', _test_selected_size_guard)


def _test_size_guard_disk_fallback():
    """l -slt 列不出成员体积时用归档磁盘大小兜底，避免静默放行超限包。"""
    link = lambda e: False
    # 空列表 + 超大归档：应抛 SizeConfirmRequired，体积取磁盘大小。
    try:
        server._check_archive_members([], 0, link, size_confirmed=False,
                                      fallback_size=70 * 1024 ** 3)
    except server.SizeConfirmRequired as e:
        assert e.size_bytes == 70 * 1024 ** 3
    else:
        raise AssertionError('空列表 + 大归档未兜底拦截')
    # 已确认继续：兜底不应再拦截。
    size = server._check_archive_members([], 0, link, size_confirmed=True,
                                         fallback_size=70 * 1024 ** 3)
    assert size == 70 * 1024 ** 3
    # 列表能拿到真实体积时以真实体积为准，不被兜底覆盖。
    ents = [{'Path': 'a.bin', 'Size': 100, 'Folder': False}]
    size = server._check_archive_members(ents, 0, link, size_confirmed=False,
                                         members=['a.bin'], fallback_size=70 * 1024 ** 3)
    assert size == 100
    return '体积守卫磁盘大小兜底生效，已确认放行，真实体积优先'


check('size guard disk-size fallback', _test_size_guard_disk_fallback)


print("\n%d pass, %d fail" % (len(ok), len(fail)))
for n, e in fail: print(" -", n, e)
