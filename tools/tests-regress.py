"""app/server.py 功能回归（无需 fnOS）：YUZIP_7Z=/path/to/7zz YUZIP_TMP=/tmp/YuZip-test python3 tools/tests-regress.py；zstd 优先 libzstd。"""
import os, re, sys, json, shutil, subprocess, collections
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("YUZIP_TMP", "/tmp/e2e2")
# 运行数据须在 import server 前隔离：vault/core 导入时即按 TRIM_PKGVAR 求值，晚设会写进真实环境。
_VAR_DIR = os.path.join(ROOT, "_acl_var")
os.environ["TRIM_PKGVAR"] = _VAR_DIR
os.environ["YUZIP_TEMP_JOURNAL"] = os.path.join(_VAR_DIR, "tempfiles.journal")
os.environ["YUZIP_VAULT"] = os.path.join(_VAR_DIR, "passwords.json")
os.environ["YUZIP_PARALLEL_FILE"] = os.path.join(_VAR_DIR, "parallel.json")
sys.path.insert(0, os.path.join(HERE, os.pardir, "src"))
import server as server
_orig_which = shutil.which # 保留原函数供「隐藏 zstd 命令」用例恢复

def _find_7z():
    """优先用显式 YUZIP_7Z，其次在 PATH 中找常见 7-Zip 名，最后回退历史默认路径。"""
    return os.environ.get("YUZIP_7Z") or next(
        (p for p in (shutil.which(n) for n in ("7zz", "7zzs", "7z", "7za")) if p),
        "/tmp/7zmac/7zz")

server.SEVENZ = _find_7z()
if not os.path.exists(server.SEVENZ):
    sys.exit("set YUZIP_7Z to a 7-Zip executable (7zz)")

_real = os.path.realpath(ROOT)
# 接受测试根本身及父目录（测试也访问同级目录）
_names = {re.escape(os.path.basename(_real)), re.escape(os.path.basename(os.path.dirname(_real))) or "tmp"}
_alt = "|".join(sorted(_names))
server.VOL_RE = re.compile(r"^/(private/)?(" + _alt + r")(/|$)")
server.VOL_ROOT_RE = re.compile(r"^/(private/)?(" + _alt + r")$")
def job(): return {"id": "t%s" % os.urandom(3).hex(), "cancelled": False, "log": collections.deque(maxlen=300), "progress": 0, "proc": None, "procs": [], "tempfiles": []}

def fresh_dir(path):
    """清空目录并返回路径，供解压夹具复用。"""
    real = os.path.realpath(path)
 # 只清测试目录内路径，防 YUZIP_TMP 指错。
    dangerous = real in ("/", os.path.expanduser("~"), os.path.dirname(_real))
    if dangerous or not (real == _real or real.startswith(_real + os.sep)):
        raise AssertionError("refuse to remove non-test path: %s" % path)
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
def acl_mocks(acl=None, token='__keep__', dev_acl='__keep__',
              accessible=None, share=None):
    """临时替换网关 ACL/环境变量，退出恢复；share 为冒号分隔授权根，默认 None 清空 env（无边界约束），显式传入测边界。"""
    names = [('check_acl', acl)]
    saved = [(n, getattr(server, n)) for n, v in names if v is not None]
    envs = [('TRIM_API_TOKEN', token), ('YUZIP_DEV_NO_ACL', dev_acl),
            ('TRIM_DATA_ACCESSIBLE_PATHS', accessible),
            ('TRIM_DATA_SHARE_PATHS', share)]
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

def reset_auth_roots_cache():
    """清空授权根缓存，保证用例间隔离。"""
    server._AUTH_ROOTS_CACHE['sig'] = None
    server._AUTH_ROOTS_CACHE['roots'] = None

@contextmanager
def raises(exc_type, needle=None):
    """断言 fn 抛指定异常且文案含 needle；用异常箱记录以便读属性，不抛则显式失败避免静默通过。"""
    box = []
    try:
        yield box
    except exc_type as e:
        if needle is not None:
            assert needle in str(e), '异常文案应含 %r，实际 %r' % (needle, e)
        box.append(e)
        return
    raise AssertionError('应抛 %s，实际未抛' % exc_type.__name__)


@contextmanager
def count_calls(obj, name):
    """把 obj.name 换成计数包装，yield 调用参数列表。"""
    calls = []
    real = getattr(obj, name)

    def counting(*a, **k):
        calls.append(a[0] if a else k)
        return real(*a, **k)

    with reassign(obj, **{name: counting}):
        yield calls


def new_dir(path):
    """清空并建好目录，供需要目录已存在的夹具使用。"""
    os.makedirs(fresh_dir(path), exist_ok=True)
    return path


def bump_mtime(path, seconds=10):
    """把文件修改时间往后推，用来验证缓存失效。"""
    st = os.stat(path)
    os.utime(path, (st.st_atime, st.st_mtime + seconds))


def positive(value, what='数量'):
    """断言数值为正并原样返回，避免 0 被当成通过。"""
    assert isinstance(value, int) and value > 0, '%s 应为正数，实际 %r' % (what, value)
    return value

def nonempty_dir(path):
    """解压目标必须真的产出内容：空目录不能算通过（listdir 空列表也是真值）。"""
    got = os.listdir(path)
    assert got, '%s 解压后目录为空' % path
    return got


ok, fail, skipped = [], [], []
def check(name, fn):
    try:
        r = fn()
        # 布尔断言返回 False 不算通过；用 is False 而非 not r（None/0/[] 是合法结果）。
        if r is False:
            raise AssertionError("布尔断言返回 False")
        if isinstance(r, str) and r.startswith("skip:"):
            skipped.append((name, r)); print("SKIP", name, "->", r)
            return None
        ok.append(name); print("PASS", name, "" if r is None else str(r)[:120])
        return r
    except Exception as e:
        fail.append((name, repr(e))); print("FAIL", name, "->", repr(e)[:300])
        return None

def expect_error(name, fn, needle, exc=ValueError):
    """断言 fn 抛出指定类型的异常且文案含 needle；类型不符/夹具断言失败都不算通过。"""
    try:
        fn()
    except AssertionError as e: # 夹具自身断言失败不能算「预期错误」
        fail.append((name, "fixture: %r" % e)); print("FAIL", name, "-> fixture:", repr(e)[:200]); return
    except exc as e:
        if needle in str(e):
            ok.append(name); print("PASS", name, "->", str(e)[:110])
        else:
            fail.append((name, repr(e))); print("FAIL", name, "-> wrong msg:", str(e)[:200])
        return
    except Exception as e:
        fail.append((name, repr(e))); print("FAIL", name, "-> wrong type:", type(e).__name__, str(e)[:200]); return
    fail.append((name, "no error raised")); print("FAIL", name, "-> no error")

fresh_dir(ROOT)
os.makedirs(ROOT + '/src/sub')
write_files([
    (ROOT + '/src/a.txt', 'hello world\n'),
    (ROOT + '/src/sub/b.txt', 'x' * 5000),
    (ROOT + '/src/sub/pic.bin', os.urandom(120000)),
    (ROOT + '/src/中文 名称.txt', '中文内容\n', 'w', {'encoding': 'utf-8'}),
])

# 创建
def make_archive(name, out, sources=None, **params):
    """创建类用例：既跑通 do_archive，又断言真实产物存在且非空（分卷查首卷）。"""
    def run():
        server.do_archive(job(), dict(sources=sources or [ROOT+'/src'], output=out, **params))
        vol = params.get("volume")
        p = out + ".001" if vol and vol not in ("0", "0b", "0k", "0m", "0g") else out
        assert os.path.exists(p) and os.path.getsize(p) > 0, '归档产物缺失或为空: %s' % p
        return '%s (%d B)' % (os.path.basename(p), os.path.getsize(p))
    check(name, run)

make_archive("7z", ROOT+'/a.7z', fmt="7z", level=6, threads=4)
make_archive("zip", ROOT+'/a.zip', fmt="zip")
make_archive("tar.gz/9", ROOT+'/a.tar.gz', fmt="tar.gz", level=9)
make_archive("tar.bz2", ROOT+'/a.tar.bz2', fmt="tar.bz2")
make_archive("tar.xz", ROOT+'/a.tar.xz', fmt="tar.xz")
make_archive("tgz", ROOT+'/b.tgz', fmt="tgz")
make_archive("gz single", ROOT+'/a.txt.gz', sources=[ROOT+'/src/a.txt'], fmt="gz")
make_archive("xz single", ROOT+'/a.txt.xz', sources=[ROOT+'/src/a.txt'], fmt="xz")
make_archive("bz2 single", ROOT+'/a.txt.bz2', sources=[ROOT+'/src/a.txt'], fmt="bz2")
expect_error("gz rejects dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/d.gz', "fmt": "gz"}), "只能压缩单个文件")
expect_error("xz rejects multi", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt', ROOT+'/src/sub/b.txt'], "output": ROOT+'/m.xz', "fmt": "xz"}), "只能压缩单个文件")
expect_error("bz2 rejects dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/d.bz2', "fmt": "bz2"}), "只能压缩单个文件")
make_archive("split 7z", ROOT+'/s.7z', fmt="7z", volume="50k")
make_archive("split zip", ROOT+'/s.zip', fmt="zip", volume="50k")
make_archive("no split (volume 0)", ROOT+'/nov.7z', fmt="7z", volume="0")
make_archive("password 7z", ROOT+'/p.7z', fmt="7z", password="s3cret")
make_archive("password zip", ROOT+'/p.zip', fmt="zip", password="s3cret")
make_archive("gbk zip", ROOT+'/gbk.zip', fmt="zip", archiveCodepage="gbk")
# GB18030 是后端提供的选项，压缩也应支持。
make_archive("gb18030 zip", ROOT+'/gb18030.zip', fmt="zip", archiveCodepage="gb18030")
make_archive("multi source", ROOT+'/m.7z', sources=[ROOT+'/src/a.txt', ROOT+'/src/sub'], fmt="7z")

# 错误处理
expect_error("rar rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.rar', "fmt": "rar"}), "没有开源压缩器")
# zstd 归档：优先 libzstd，缺失时退回 zstd 命令；两者都没有才跳过。
_HAVE_ZSTD = bool(getattr(server, "_load_libzstd", None) and server._load_libzstd() is not None) or bool(shutil.which("zstd"))
if _HAVE_ZSTD:
    make_archive("tar.zst", ROOT+'/a.tar.zst', fmt="tar.zst")
    make_archive("zst single", ROOT+'/a.txt.zst', sources=[ROOT+'/src/a.txt'], fmt="zst")
    def _test_libzstd_archive_without_cli():
        """libzstd 可用时，隐藏 PATH 中的 zstd 命令仍应能创建 tar.zst。"""
        if not (getattr(server, "_load_libzstd", None) and server._load_libzstd()):
            return "skip: no libzstd"
        out = ROOT + '/a.libzstd.tar.zst'
        with reassign(shutil, which=lambda name: None if name == "zstd" else _orig_which(name)):
            r = server.do_archive(job(), {"sources": [ROOT + '/src'], "output": out, "fmt": "tar.zst"})
        assert os.path.exists(out) and os.path.getsize(out) > 0
        assert r.get("method") == "libzstd", r
        return "libzstd without CLI"
    check("libzstd archive without zstd CLI", _test_libzstd_archive_without_cli)
else:
    for _n in ("tar.zst", "zst single", "libzstd archive without zstd CLI"):
        skipped.append((_n, "skip: 系统既无 libzstd 也无 zstd 命令"))
        print("SKIP", _n, "-> 系统既无 libzstd 也无 zstd 命令")
expect_error("gbk+7z rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.7z', "fmt": "7z", "archiveCodepage": "gbk"}), "仅支持 ZIP")
expect_error("gbk+volume rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.zip', "fmt": "zip", "archiveCodepage": "gbk", "volume": "50k"}), "不支持分卷")
expect_error("gbk+password rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.zip', "fmt": "zip", "archiveCodepage": "gbk", "password": "x"}), "不支持加密")
expect_error("missing source", lambda: server.do_archive(job(), {"sources": [ROOT+'/nope'], "output": ROOT+'/x.7z', "fmt": "7z"}), "不存在")
expect_error("traversal", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": '/outside-root/evil.7z', "fmt": "7z"}), "只允许")
expect_error("out == src dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/src', "fmt": "7z"}), "不能放在待压缩目录内部")
expect_error("emoji in gbk", lambda: (write_file(ROOT+'/src2_🎉.txt','y'), server.do_archive(job(), {"sources": [ROOT+'/src2_🎉.txt'], "output": ROOT+'/e.zip', "fmt": "zip", "archiveCodepage": "gbk"})), "无法表示")

# 列出：count 必须为正，返回 0 不能算通过。
for name in ("a.7z","a.zip","a.tar.gz","a.tar.bz2","a.tar.xz","b.tgz","s.7z.001","s.zip.001","nov.7z","gbk.zip","m.7z"):
    check("list "+name, lambda n=name: positive(server.do_list(job(), {"path": ROOT+'/'+n})["count"], '成员数'))
def _list_gbk_auto():
    # 须实际列出结构：count/entries 与 ZIP 格式都要断言，不能只看「没抛异常」。
    d = server.do_list(job(), {"path": ROOT + '/gbk.zip'})
    assert d["zip"] is True, d
    assert positive(d["count"], 'gbk.zip 成员数') >= 3, d["count"]
    assert len(d["entries"]) == d["count"], (len(d["entries"]), d["count"])
    # 结构断言：源文件确实进了包，且每个条目都有可用的 FixedPath。
    # 不断言具体成员名：src 下另有中文名，GBK 后为 PUA 乱码，写死会误报。
    paths = [e["Path"] for e in d["entries"]]
    assert any('a.txt' in p for p in paths), paths
    assert any('pic.bin' in p for p in paths), paths
    assert all(isinstance(e.get("FixedPath"), str) for e in d["entries"]), d["entries"]
    assert not d.get("notice"), d.get("notice")
    return d["count"]
check("list gbk auto", _list_gbk_auto)
def _folder_list():
    r = server.do_list(job(), {"path": ROOT+'/a.7z'})
    es = r["entries"]
    # 文件夹排前面并标记 Folder，大小汇总子项。
    assert es[0]["Folder"] and not es[-1]["Folder"], [(e["Path"], e["Folder"]) for e in es]
    folder = next(e for e in es if e["Folder"] and e["Path"].endswith("sub"))
    assert int(folder["Size"]) >= 5000, folder["Size"]
    return [(e["Path"], e["Folder"], e["Size"]) for e in es][:3]
check("list folders first with sizes", _folder_list)
expect_error("list encrypted", lambda: server.do_list(job(), {"path": ROOT+'/p.7z'}), "已加密", exc=server.PasswordRequired)
check("list encrypted+pw", lambda: positive(server.do_list(job(), {"path": ROOT+'/p.7z', "password": "s3cret"})["count"], '条目数'))

# 解压：目标目录必须真的产出内容（m.7z 是双源包，顶层不含 src）。
def _extract_into(n, dd):
    fresh_dir(dd)
    server.do_extract(job(), {"path": ROOT+'/'+n, "dest": dd})
    got = os.listdir(dd)
    assert got, '%s 解压后目录为空' % n
    if n != 'm.7z':
        assert 'src' in got, '%s 解压后缺少 src：%r' % (n, got)
    return got
for name in ("a.7z","a.zip","a.tar.gz","a.tar.bz2","a.tar.xz","b.tgz","s.7z.001","s.zip.001","nov.7z","m.7z"):
    d = ROOT+'/out_'+name.replace('.','_')
    check("extract "+name, lambda n=name, dd=d: _extract_into(n, dd))
check("extract encrypted", lambda: nonempty_dir(server.do_extract(job(), {"path": ROOT+'/p.7z', "dest": ROOT+'/out_p7z', "password": "s3cret"})["dest"]))
# 错密码检测统一由 _extract_enc_wrong 承担（校验类型与文案），此处不重复。
check("extract gbk auto", lambda: nonempty_dir(server.do_extract(job(), {"path": ROOT+'/gbk.zip', "dest": ROOT+'/out_gbk'})["dest"]))
def _mem7z():
    server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": ROOT+'/out_mem', "members": ["src/a.txt"]})
    files = [os.path.relpath(os.path.join(r,f), ROOT+'/out_mem') for r,_,fs in os.walk(ROOT+'/out_mem') for f in fs]
    assert files == ['src/a.txt'], files
    return files
check("extract member 7z", _mem7z)
def _mem_file(arc, dest, member, **kw):
    """成员解压：文件必须真的存在且非空，元组返回会把断言结果丢掉。"""
    fresh_dir(dest)
    server.do_extract(job(), dict({"path": ROOT+'/'+arc, "dest": dest, "members": [member]}, **kw))
    p = dest + '/' + member
    assert os.path.exists(p) and os.path.getsize(p) > 0, '未解出成员或为空: %r' % p
    return member
check("extract member targz", lambda: _mem_file('a.tar.gz', ROOT+'/out_mem2', 'src/a.txt'))
check("extract member gbk", lambda: _mem_file('gbk.zip', ROOT+'/out_mem3', 'src/中文 名称.txt', codepage='gbk'))
def _evil_member():
    # 用 raises 上下文：没抛异常即失败，避免「静默放行」被判通过。
    with raises(Exception, '没有匹配到选中的文件'):
        server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": ROOT+'/out_evil',
                                  "members": ["../../etc/passwd"]})
    # 越界路径可能拼到测试根上级，两个方向都要查且须为根内相对路径。
    for leaked in (ROOT + '/etc/passwd', os.path.dirname(ROOT) + '/etc/passwd'):
        assert not os.path.exists(leaked), '越界成员落盘: %s' % leaked
    return '越界成员被拒绝且未落盘'
check("extract traversal member no escape", _evil_member)
def _default_smart_folder():
    """智能解压：单顶层文件夹直接用它的名字，不再套一层包名文件夹。"""
    d = new_dir(ROOT + '/out_default')
    shutil.copyfile(ROOT + '/a.7z', d + '/pkg.7z')
    r = server.do_extract(job(), {"path": d + '/pkg.7z'})
    assert r["dest"] == os.path.realpath(d + '/src'), '应直接用顶层文件夹 src: %r' % r["dest"]
    assert os.path.exists(r["dest"] + '/a.txt'), '解出的文件不在顶层文件夹里'
    return '默认解压复用顶层文件夹 src，未再套包名'
check("default extract uses top folder when archive has single root", _default_smart_folder)

# 解压目标权限检查的是 dest 本身，不是它的父目录
def _test_extract_acl_checks_dest():
    """用户选授权目录根作 dest：父目录无权限也不能误拦（m13351/m12522）。"""
    dest = ROOT + '/acl_dest_root'
    os.makedirs(dest, exist_ok=True)
    checked = []
    def acl(path, uid, mode='read'):
        checked.append((path, mode))
        if mode == 'write':
            # 只允许 dest 本身写入，父目录拒绝，模拟「授权目录根可写」。
            return os.path.realpath(path) == os.path.realpath(dest)
        return True  # 源文件可读
    with acl_mocks(acl=acl, token='test'):
        server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": dest, "uid": 1000})
        assert any(m == 'write' and os.path.realpath(p) == os.path.realpath(dest) for p, m in checked), \
            '应检查 dest 本身的写权限，实际检查了 %r' % checked
    return '仅检查 dest 写权限（%d 次 ACL 调用），父目录无权限不误拦' % len(checked)
check("extract acl checks dest not parent", _test_extract_acl_checks_dest)

# 目标子文件夹没有单独授权时不能借容器的权限解压进去
def _test_extract_acl_checks_final_folder():
    """容器可写、但目标文件夹 src 被网关拒绝写入时必须中止。"""
    base = ROOT + '/acl_final_root'
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base + '/src', exist_ok=True)
    target = os.path.realpath(base + '/src')
    def acl(path, uid, mode='read'):
        if mode == 'write':
            return os.path.realpath(path) != target
        return True
    with acl_mocks(acl=acl, token='test'):
        try:
            server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": base, "uid": 1000})
        except ValueError as exc:
            assert '目标文件夹' in str(exc), exc
        else:
            raise AssertionError('目标子文件夹无写权限却解压成功')
    return '目标文件夹无单独授权时拒绝解压'
check("extract acl checks final target folder", _test_extract_acl_checks_final_folder)


# 真实格式检测 / 无后缀文件
# 无后缀靠魔数嗅探真实格式，列出/解压仍可用。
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
    assert r["dest"] == os.path.realpath(d + '/src'), '应直接用顶层文件夹 src: %r' % r["dest"]
    return os.path.exists(r["dest"] + '/a.txt')
check("bare zip extracts", _bare_extract)


# SFX / 带前缀的 ZIP
# 大前缀（如 MP4）后的 ZIP：7-Zip 认不出，前缀扫描须能列出并解压。
def _make_sfx_zip():
    with open(ROOT + "/a.zip", "rb") as f:
        zdata = f.read()
    prefix = b"\x00\x00\x00\x18ftypisom" + b"X" * (1024 * 1024) # 1 MiB 伪 MP4 头
    p = write_file(ROOT + "/sfx.zip", prefix + zdata, 'wb')
    return p, len(prefix)

SFX_PATH, SFX_PREFIX = _make_sfx_zip()
check("sfx zip prefix detected", lambda: server.zip_prefix_offset(SFX_PATH) == SFX_PREFIX)
check("sfx zip not mislabeled", lambda: server.detect_mislabeled(SFX_PATH) == "")
check("sfx zip lists", lambda: sorted(e["Path"] for e in server.do_list(job(), {"path": SFX_PATH})["entries"]) == sorted(["src", "src/a.txt", "src/sub", "src/sub/b.txt", "src/sub/pic.bin", "src/中文 名称.txt"]))
def _sfx_extract():
    d = fresh_dir(ROOT + "/out_sfx")
    r = server.do_extract(job(), {"path": SFX_PATH, "dest": d})
    assert r["dest"] == os.path.realpath(d + "/src"), '应直接用顶层文件夹 src: %r' % r["dest"]
    return sorted(os.listdir(r["dest"])) == ["a.txt", "sub", "中文 名称.txt"]
check("sfx zip extracts", _sfx_extract)


# 伪 ftyp/free box 后藏真 ZIP；EOCD 反推可能失效，靠「ftyp + 头部 PK」回退识别。
import struct as _struct
def _make_mp4_disguised_zip(break_eocd=False):
    with open(ROOT + "/a.zip", "rb") as f:
        zdata = bytearray(f.read())
    if break_eocd:
        # 把 cd_size/cd_off 设为 ZIP64 哨兵强制 EOCD 反推失败，单独验证回退分支。
        eocd = zdata.rfind(b"PK\x05\x06")
        _struct.pack_into("<II", zdata, eocd + 12, 0xFFFFFFFF, 0xFFFFFFFF)
    # 32 字节 ftyp box + 8 字节 free 头（声明 60 字节却直接接 ZIP，是伪装破绽）。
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
    assert r["dest"] == os.path.realpath(d + "/src"), '应直接用顶层文件夹 src: %r' % r["dest"]
    return sorted(os.listdir(r["dest"])) == ["a.txt", "sub", "中文 名称.txt"]
check("mp4-disguised zip extracts", _disguised_extract)
# 回退分支：EOCD 反推失效时仍靠 ftyp + 头部 PK 识别为 ZIP。
def _broken_eocd_offset():
    got = server.zip_prefix_offset(BROKEN_PATH)
    assert got == BROKEN_PREFIX, '回退应定位到偏移 %d，实际 %d' % (BROKEN_PREFIX, got)
    return got
check("mp4-disguised broken-eocd offset", _broken_eocd_offset)
check("mp4-disguised broken-eocd detected", lambda: server.detect_format(BROKEN_PATH) == "zip")
# 真 MP4（无 ZIP EOCD）不得误判为压缩包。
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
_VTMP = _tf.mkdtemp(prefix="YuZip-vault-")
import atexit as _atexit
_atexit.register(shutil.rmtree, _VTMP, True)  # 退出即删，别在 TMPDIR 堆一地残留目录
server.VAULT_FILE = os.path.join(_VTMP, "passwords.json")
server.VAULT_KEY_FILE = server.VAULT_FILE + ".key"
server._VAULT_KEY = None
server.vault_remember(1000, "s3cret", "公司资料包")
# 头信息加密的 7z：没有密码就无法列出内容。
server.do_archive(job(), {"sources": [ROOT + "/src"], "output": ROOT + "/enc.7z",
                          "fmt": "7z", "password": "hdrpass"})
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


# 非 UTF-8 文件名处理（7z / tar）
# 中文 Windows 包名是 GBK 字节，7-Zip 以原始字节/代理转义传出：7z 用 base64 内嵌，tar 手工构造（固定 512 字节块）。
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
    h[148:156] = b"        " # 校验和稍后填
    h[156:157] = b"0" # 普通文件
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

def _legacy_zip_cp437_names():
    """旧式 ZIP 成员名是原始 GBK 字节、无 UTF-8 标志；zipfile.writestr 写不出，须手工写本地头+数据+中央目录测 PUA 路径。"""
    import struct as _struct
    import binascii as _binascii
    path = ROOT + "/gbk_plain.zip"
    raw = "中文目录/中文文件.txt".encode("gbk")
    payload = b"hello"
    crc = _binascii.crc32(payload)
    # 本地文件头：版本 20、标志 0（无 UTF-8）、方法 0（存储）、名字为原始 GBK 字节。
    local = (_struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0,
                          crc, len(payload), len(payload), len(raw), 0)
             + raw + payload)
    # 中央目录头 + 结束记录。
    central = (_struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0,
                            crc, len(payload), len(payload), len(raw), 0, 0, 0, 0, 0, 0) + raw)
    end = _struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1,
                       len(central), len(local), 0)
    write_file(path, local + central + end, 'wb')
    d = server.do_list(job(), {"path": path})
    assert d["guessedCodepage"] == "gbk", (d["guessedCodepage"], d["entries"])
    assert d["codepage"] == "gbk", d["codepage"]
    e = d["entries"][0]
    assert e["Garbled"] is True, e
    assert e["FixedPath"] == "中文目录/中文文件.txt", e["FixedPath"]
    # 显式选 gbk 时同样修复（与自动猜测共用 fix_name）。
    e2 = server.do_list(job(), {"path": path, "codepage": "gbk"})["entries"][0]
    assert e2["FixedPath"] == "中文目录/中文文件.txt", e2["FixedPath"]
    return e["FixedPath"]
check("plain cp437 zip names guess GBK and repair", _legacy_zip_cp437_names)

def _wrong_codepage_extract():
    # 选错代码页仍能解压：成员过滤按原始字节；须验证解出的就是这个成员且内容正确。
    d = server.do_list(job(), {"path": L7Z, "codepage": "big5"})
    files_entries = [e for e in d["entries"] if not e["Attributes"].startswith("D")]
    assert len(files_entries) == 1, d["entries"]
    key = files_entries[0]["Path"]
    dest = fresh_dir(ROOT + "/legacy_wrongcp")
    r = server.do_extract(job(), {"path": L7Z, "dest": dest, "members": [key], "codepage": "big5"})
    files = [os.path.join(r, f) for r, _ds, fs in os.walk(os.fsencode(dest)) for f in fs]
    assert len(files) == 1, files
    # 解出的唯一文件必须是 d/中文文件.txt 的真实明文（hello）。
    with open(files[0], 'rb') as fh:
        assert fh.read() == b'hello', '选错成员或解出内容错误'
    assert positive(r.get('files', 0), '解压文件数') == 1
    return os.path.basename(files[0]).decode("utf-8", "replace")
check("wrong code page still extracts selected member", _wrong_codepage_extract)

# 审计修复回归（文件夹大小、残留清理）
def _folder_size_aggregation():
    # 文件夹 Size 须含所有后代，且不能吞同级文件夹文件（二分边界）。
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
    created = {"keep.7z", "keep.7z.1"} # 运行前快照
    write_file(os.path.join(ROOT, "keep.7z.3"), "new") # 本次新增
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

def _split_into_volumes(src, stem, size):
    """把 src 按 size 切成一串 .001/.002… 分卷（纯 Python，不依赖 split 命令）。"""
    base = os.path.basename(stem)
    for name in os.listdir(os.path.dirname(stem) or "."):
        if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
            os.remove(os.path.join(os.path.dirname(stem), name))
    with open(src, "rb") as f:
        data = f.read()
    count = 0
    for off in range(0, len(data), size):
        count += 1
        with open("%s.%03d" % (stem, count), "wb") as out:
            out.write(data[off:off + size])
    return count


def _no_merge_probe(fn):
    """断言执行期间没有调用 materialize_split_archive（即没有落地中转文件）。"""
    with count_calls(server, 'materialize_split_archive') as calls:
        result = fn()
    assert not calls, "分卷被合并成临时文件: %r" % (calls,)
    return result


def _test_split_zip_direct():
    """ZIP 分卷直接读各卷解压，不再合并成临时包。"""
    n = _split_into_volumes(ROOT + '/a.zip', ROOT + '/dz.zip', 8192)
    assert n > 1, n
    dest = fresh_dir(ROOT + '/out_dz')
    result = _no_merge_probe(
        lambda: server.do_extract(job(), {"path": ROOT + '/dz.zip.001', "dest": dest}))
    assert result['files'] == 4, result
    with open(dest + '/src/sub/pic.bin', 'rb') as f:
        assert f.read() == open(ROOT + '/src/sub/pic.bin', 'rb').read()
    return '%d 卷直读' % n
check("split zip reads volumes directly", _test_split_zip_direct)


def _test_split_zip_codepage():
    """GBK 名称的 ZIP 分卷走 SplitReader，同样不合并。"""
    n = _split_into_volumes(ROOT + '/gbk.zip', ROOT + '/dg.zip', 4096)
    assert n > 1, n
    dest = fresh_dir(ROOT + '/out_dg')
    result = _no_merge_probe(lambda: server.do_extract(
        job(), {"path": ROOT + '/dg.zip.001', "dest": dest, "filenameEncoding": "gbk"}))
    assert result.get('method') == 'zipfile-codepage', result
    assert os.path.exists(os.path.join(dest, 'src', '中文 名称.txt')), os.listdir(dest)
    return '%d 卷直读' % n
check("split zip codepage path without merge", _test_split_zip_codepage)


def _test_split_zip_list():
    """列表同样能直读 ZIP 分卷（中央目录可能落在末卷）。"""
    _split_into_volumes(ROOT + '/a.zip', ROOT + '/lz.zip', 8192)
    info = _no_merge_probe(lambda: server.do_list(job(), {"path": ROOT + '/lz.zip.001'}))
    names = [e['Path'] for e in info['entries']]
    assert 'src/sub/pic.bin' in names, names
    return str(len(names))
check("split zip listing without merge", _test_split_zip_list)


def _test_split_7z_direct():
    """7z 分卷同样直读 .001，不走合并临时包。"""
    n = _split_into_volumes(ROOT + '/a.7z', ROOT + '/d7.7z', 8192)
    assert n > 1, n
    dest = new_dir(ROOT + '/out_d7')
    result = _no_merge_probe(
        lambda: server.do_extract(job(), {"path": ROOT + '/d7.7z.001', "dest": dest}))
    assert result['files'] == 4, result
    with open(dest + '/src/sub/pic.bin', 'rb') as f:
        assert f.read() == open(ROOT + '/src/sub/pic.bin', 'rb').read(), '跨卷内容不一致'
    listed = _no_merge_probe(lambda: server.do_list(job(), {"path": ROOT + '/d7.7z.001'}))
    assert any(e['Path'] == 'src/sub/pic.bin' for e in listed['entries']), listed['count']
    return '%d 卷直读' % n


check("split 7z reads volumes directly", _test_split_7z_direct)


def _test_split_missing_middle_volume():
    """缺中间卷时报「缺少第 NNN 卷」，不能笼统说只找到 001 卷。"""
    d = new_dir(ROOT + '/vol_missing_mid')
    _split_into_volumes(ROOT + '/a.zip', d + '/mid.zip', 8192)
    vols = sorted(n for n in os.listdir(d) if n.startswith('mid.zip.'))
    assert len(vols) >= 3, '前提：至少要切出 3 卷，实际 %r' % (vols,)
    os.remove(os.path.join(d, vols[1]))
    with raises(ValueError, '分卷不完整：缺少第'):
        server.do_list(job(), {'path': d + '/mid.zip.001'})
    return '缺第 %s 卷被检出' % vols[1][-3:]


check("split missing middle volume reports clear error", _test_split_missing_middle_volume)


def _test_split_zip_early_size_guard():
    """ZIP 分卷的超限确认要能在合并前弹（体积由多卷直读估算）。"""
    _split_into_volumes(ROOT + '/a.zip', ROOT + '/sz.zip', 8192)
    with reassign(server, EXTRACT_MAX_BYTES=10):
        with raises(server.SizeConfirmRequired) as box:
            server.do_extract(job(), {"path": ROOT + '/sz.zip.001',
                                      "dest": new_dir(ROOT + '/out_sz')})
        assert box[0].size_bytes > 0, '确认对象应带上预估体积'
    return '分卷直读阶段就弹出确认'
check("split zip early size confirm", _test_split_zip_early_size_guard)



def _test_compress_no_temp():
    """压缩全程不产生任何临时文件（含 tar 流式与 zstd 管道）。"""
    j = job()
    out = ROOT + '/nt.tar.gz'
    if os.path.exists(out):
        os.remove(out)
    # 专用临时目录，避免扫全系统 /tmp 被并行进程干扰。
    tmpdir = ROOT + '/nt-tmp'
    os.makedirs(tmpdir, exist_ok=True)
    with reassign(server.tempfile, tempdir=tmpdir):
        before = set(os.listdir(tmpdir))
        server.do_archive(j, {"sources": [ROOT + '/src'], "output": out, "fmt": "tar.gz"})
        after = set(os.listdir(tmpdir))
    new = {n for n in after - before if n.startswith(('.YuZip', 'YuZip-'))}
    assert not new, new
    assert not j.get('tempfiles'), j.get('tempfiles')
    return 'clean'
check('tar stream compress leaves no temp file', _test_compress_no_temp)


def _test_stream_dummy_safe():
    """-so 占位名清理绝不能删掉 /dev/null（root 下会真删设备节点）。"""
    assert server.stream_dummy() == os.devnull
    server.discard_stream_dummy(os.devnull)
    assert os.path.exists(os.devnull), "/dev/null 被删除"
    stray = ROOT + '/.YuZip-stream-test.tar'
    write_file(stray, 'x')
    server.discard_stream_dummy(stray)
    assert not os.path.exists(stray), '占位文件未清理'
    return 'safe'
check('stream dummy cleanup never removes /dev/null', _test_stream_dummy_safe)


def _fake_7z(path, body):
    """生成一个假 7-Zip 脚本并置为可执行，供超时/进度类用例复用。"""
    with open(path, 'w') as f:
        f.write('#!/bin/sh\n' + body)
    os.chmod(path, 0o755)
    return path


def _test_run7z_stall_timeout_not_walltime():
    """长任务只要还在输出就不能被墙钟超时误杀；输出间隔 0.2s、停滞阈值 3s（15 倍）留足余量，避免读线程被饿到误报。"""
    fake = _fake_7z(ROOT + '/fake7z-progress.sh',
                    'for i in $(seq 1 20); do printf "\\r%3d%%\\b\\b\\b\\b\\b" '
                    '"$((i*5))"; sleep 0.2; done\nprintf "Everything is Ok\\n"\n')
    with reassign(server, SEVENZ=fake, RUN7Z_TIMEOUT=3):
        j = job()
        rc, _out = server.run7z(['a', '-t7z', '--', ROOT + '/stall.7z', ROOT + '/src'], job=j)
        assert rc == 0, '长任务被墙钟超时误杀'
        assert j['progress'] > 0, '压缩阶段没有进度输出'
    return 'survived'


def _test_run7z_silent_process_still_killed():
    """真正卡死（完全无输出）的进程仍要被停滞超时终止。"""
    fake = _fake_7z(ROOT + '/fake7z-silent.sh', 'sleep 30\n')
    with reassign(server, SEVENZ=fake, RUN7Z_TIMEOUT=2):
        try:
            server.run7z(['a', '-t7z', '--', ROOT + '/silent.7z', ROOT + '/src'], job=job())
        except RuntimeError as exc:
            assert '停滞超时' in str(exc), str(exc)
        else:
            raise AssertionError('静默进程未被超时终止')
    return 'killed'
check('long run7z is not killed by wall-clock timeout', _test_run7z_stall_timeout_not_walltime)
check('silent run7z still hits stall timeout', _test_run7z_silent_process_still_killed)


def _test_split_zip_rejects_unsafe_members():
    """分卷 ZIP 的成员路径校验不能因直读而失效（绝对路径 / ../ 必须拒绝）。"""
    import zipfile as _zf_mod
    bad = ROOT + '/evil.zip'
    with _zf_mod.ZipFile(bad, 'w') as zf:
        zf.writestr('../../escape.txt', 'x')
        zf.writestr('/abs.txt', 'y')
    _split_into_volumes(bad, ROOT + '/evilz.zip', 10)
    try:
        server.do_extract(job(), {'path': ROOT + '/evilz.zip.001',
                                  'dest': fresh_dir(ROOT + '/o_evil')})
    except Exception as exc:
        msg = str(exc)
        assert '不安全' in msg or '拒绝' in msg, msg
    else:
        raise AssertionError('不安全的成员未被拒绝')
    assert not os.path.exists(os.path.join(ROOT, 'escape.txt'))
    # 归档已整体拒绝，不再扫 ROOT 父目录找 abs.txt：既越界又会被同目录其他文件误报。
    return 'rejected'
check('split zip rejects unsafe member paths', _test_split_zip_rejects_unsafe_members)


AES_SALT = bytes.fromhex('0ec4af175245330f51a7c65b609daf65')


def build_aes_zip(path, name, plain, pw, pw_enc='utf-8', corrupt_mac=False,
                  aes_version=1, crc_in_header=True):
    """手工构造单条目 WinZip AES 包；corrupt_mac 写全零 HMAC 验校验失败不污染目标；aes_version=2+crc_in_header 复现 AE-2 却写真实 CRC 的非规范包。"""
    import struct, hashlib, hmac, zlib
    derived = hashlib.pbkdf2_hmac('sha1', pw.encode(pw_enc), AES_SALT, 1000, 66)
    key, mac, ver = derived[:32], derived[32:64], derived[64:66]
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    # 包内是 AES-CTR 密文（加解密同一操作），HMAC 覆盖这份密文字节。
    enc_ct = server._AES_CTR(key).decrypt(co.compress(plain) + co.flush())
    if corrupt_mac:
        auth = b'\x00' * 10
    else:
        auth = hmac.new(mac, enc_ct, hashlib.sha1).digest()[:10]
    data = AES_SALT + ver + enc_ct + auth
    nameb = name.encode('utf-8')
    aesextra = struct.pack('<HHH2sBH', 0x9901, 7, aes_version, b'AE', 3, 8)
    crc = zlib.crc32(plain) & 0xffffffff
    if not crc_in_header:
        crc = 0
    lfh = struct.pack('<4s5H3L2H', b'PK\x03\x04', 20, 0x9, 99, 0, 0,
                      crc, len(data), len(plain), len(nameb), len(aesextra)) + nameb + aesextra + data
    cd = struct.pack('<4s6H3L5H2L', b'PK\x01\x02', 20, 20, 0x9, 99, 0, 0,
                     crc, len(data), len(plain), len(nameb), len(aesextra),
                     0, 0, 0, 0, 0) + nameb + aesextra
    eocd = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, 1, 1, len(cd), len(lfh), 0)
    return write_file(path, lfh + cd + eocd, 'wb')


def _test_aes_gbk_password():
    """GBK 编码密码的 WinZip AES 条目应能按所选编码解密。"""
    pw = '上老王论坛当老王'
    name = '测试.url'
    plain = (b'[{000214A0-0000-0000-C000-000000000046}]\r\n'
             b'Prop3=19,11\r\n[InternetShortcut]\r\nIDList=\r\n'
             b'URL=https://luolcy.club///#\r\nHotKey=0\r\n')
    zpath = build_aes_zip(ROOT + '/aes-gbk.zip', name, plain, pw, pw_enc='gbk')
    dest = new_dir(ROOT + '/aes-gbk-out')
    r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                  'passwordEncoding': 'gbk', 'overwrite': True})
    assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
    # 单文件归档按智能布局包进「包名文件夹」。
    assert os.path.basename(r['dest']) == 'aes-gbk', r['dest']
    assert open(os.path.join(r['dest'], name), 'rb').read() == plain, 'AES 解密内容不一致'
    return 'GBK 密码 AES 解密成功'
check('AES ZIP with GBK password', _test_aes_gbk_password)

def _test_aes_ae2_with_real_crc():
    """AE-2 却写真实 CRC 的非规范包须正常解出：WinZip/国产工具会这样写，旧实现只认 AE-2 CRC 必为 0 而误判损坏。"""
    pw = 'pw1234'
    name = 'ae2/test.txt'
    plain = b'AE-2 with real crc' * 50
    for crc_in_header, tag in ((True, 'crc'), (False, 'zero')):
        zpath = build_aes_zip(ROOT + '/aes-ae2-%s.zip' % tag, name, plain, pw,
                              aes_version=2, crc_in_header=crc_in_header)
        dest = new_dir(ROOT + '/aes-ae2-%s-out' % tag)
        r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                      'passwordEncoding': 'gbk', 'overwrite': True})
        assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
        assert open(os.path.join(r['dest'], *name.split('/')[1:]), 'rb').read() == plain, tag
    return 'AE-2 真实 CRC 与 CRC=0 都能解出'
check('AES AE-2 with real CRC extracts', _test_aes_ae2_with_real_crc)

def _test_aes_memory_extract():
    """小成员 AES 解密在内存里校验后一次写盘，不产生中转文件。"""
    dest = fresh_dir(ROOT + '/aes-mem')
    j = job()
    r = server.do_extract(j, {'path': ROOT + '/aes-gbk.zip', 'dest': dest,
                              'password': '上老王论坛当老王', 'passwordEncoding': 'gbk'})
    assert not j.get('tempfiles'), j.get('tempfiles')
    leftovers = [n for n in os.listdir(dest) if n.startswith('.YuZip')]
    assert not leftovers, leftovers
    assert os.path.exists(os.path.join(server.os.fsdecode(r['dest'].encode()),
                                       server.os.fsdecode('测试.url'.encode('utf-8'))) )
    return 'memory'
check('AES small member decrypts in memory', _test_aes_memory_extract)

def _test_aes_wrong_password():
    """密码或编码不对时应在校验阶段明确报密码错误。"""
    dest = new_dir(ROOT + '/aes-wrong-out')
    with raises(Exception, '密码错误'):
        server.do_extract(job(), {'path': ROOT + '/aes-gbk.zip', 'dest': dest,
                                  'password': '错误的密码', 'passwordEncoding': 'gbk'})
    assert not any(n == '测试.url' for n in os.listdir(dest)), '密码错误却写出了明文'
    return 'AES 错密码明确报错且不落盘'


check('AES ZIP wrong password reports clear error', _test_aes_wrong_password)


def _test_precheck_aes_gbk_password():
    """非 UTF-8 编码 AES ZIP：7z 把 -p 固定按 UTF-8 解释，GBK 密码即使正确也报 wrong password；预检须自研 verifier 实测，避免重弹框或漏错密码。"""
    zpath = build_aes_zip(ROOT + '/aes-precheck-gbk.zip', '测试.txt', b'hello',
                          '上老王论坛当老王', pw_enc='gbk')
    good = server.precheck_batch([zpath], password='上老王论坛当老王',
                                 password_encoding='gbk')
    assert good['ok'] and not good['needPassword'], good
    assert not good['wrongPassword'], good
    bad = server.precheck_batch([zpath], password='错误的密码',
                                password_encoding='gbk')
    assert bad['needPassword'], bad
    assert zpath in bad['wrongPassword'], bad
    return 'AES GBK 预检正确密码不误报、错密码标 wrongPassword'


check('AES GBK password precheck', _test_precheck_aes_gbk_password)


def _test_aes_corrupt_keeps_existing_target():
    """HMAC 校验失败时不能把已有同名文件写成半截明文（原子落盘）。"""
    pw = 'pw1234'
    name = 'victim.txt'
    plain = b'ORIGINAL-CONTENT-MUST-SURVIVE'
    # 先用未损坏同名包探测智能布局真实落点；victim 必须放在那里，否则读写的是解压器不碰的文件，断言恒真。
    good = build_aes_zip(ROOT + '/aes-good-layout.zip', name, b'LAYOUT-PROBE', pw)
    dest = new_dir(ROOT + '/aes-corrupt-out')
    server.do_extract(job(), {'path': good, 'dest': dest, 'password': pw, 'overwrite': True})
    placed = [os.path.join(r, f) for r, _ds, fs in os.walk(os.fsencode(dest)) for f in fs]
    assert len(placed) == 1, '无法定位智能布局的真实目标: %r' % (placed,)
    victim = placed[0]
    write_file(victim, plain, 'wb')
    zpath = build_aes_zip(ROOT + '/aes-corrupt.zip', name, plain, pw, corrupt_mac=True)
    with raises(Exception, '密码错误或压缩包已损坏'):
        server.do_extract(job(), {'path': zpath, 'dest': dest,
                                  'password': pw, 'overwrite': True})
    assert open(victim, 'rb').read() == plain, '校验失败竟覆盖了已有文件'
    leftovers = [os.path.join(r, n) for r, _ds, fs in os.walk(os.fsencode(dest)) for n in fs
                 if n.startswith(b'.YuZip')]
    assert not leftovers, '校验失败留下临时文件: %r' % (leftovers,)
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

# 不需要密码时误填的密码应被忽略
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


# 没解出东西不得报成功
def _test_extract_counts_written_files():
    """正常解压要给出真实文件数，不能只报「已解压内容」。"""
    dest = fresh_dir(ROOT + '/out_count')
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    assert r['files'] == 4, r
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
    assert r['files'] == 4, r
    return '覆盖解压统计到 %d 个文件' % r['files']
check('overwrite extraction reports files', _test_extract_overwrite_reports_files)

def _test_tar_stream_counts():
    """tar.gz 走管道解压同样要核对产出，重复解压时报出真实数量。"""
    dest = fresh_dir(ROOT + '/out_tar_count')
    r = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest})
    assert r['files'] == 4, r
    # 重复解压不覆盖：全部跳过、内容不变，应报 0 并提示原因。
    r2 = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest})
    assert r2['files'] == 0 and '已存在同名文件' in r2.get('note', ''), r2
    # 勾选覆盖后应重新写出全部文件。
    r3 = server.do_extract(job(), {'path': ROOT + '/a.tar.gz', 'dest': dest, 'overwrite': True})
    assert r3['files'] == 4, r3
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
    r1 = server.do_extract(job(), {'path': arc, 'dest': dest})
    # 松散文件按智能布局包进「包名文件夹」：直接操作最终解压目录。
    out = r1['dest']
    # a 占位冲突、b 删除，再次解压应解出 b 并提示 a 跳过。
    open(out + '/a.txt', 'w').write('OLD_A\n')
    os.remove(out + '/b.txt')
    r = server.do_extract(job(), {'path': arc, 'dest': dest})
    assert r['files'] == 1, r
    assert '1 个同名文件被跳过' in r.get('note', ''), r
    assert open(out + '/a.txt').read() == 'OLD_A\n', '被跳过的文件被改写'
    assert open(out + '/b.txt').read() == 'NEW_b.txt\n', r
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
                 '没有匹配到选中的文件', exc=RuntimeError)
_test_codepage_member_mismatch()

def _test_extract_member_mismatch():
    """选中的成员名对不上时，7-Zip 返回 0，这里必须报错而不是报成功。"""
    expect_error('extract unmatched member fails',
                 lambda: server.do_extract(job(), {'path': ROOT + '/a.zip',
                     'dest': ROOT + '/out_mismatch', 'members': ['不存在的文件.txt']}),
                 '没有匹配到选中的文件', exc=RuntimeError)
_test_extract_member_mismatch()

def _test_extract_empty_archive():
    """空压缩包一个文件都没有，不能显示成解压成功。"""
    import zipfile
    p = ROOT + '/empty.zip'
    with zipfile.ZipFile(p, 'w'):
        pass
    expect_error('extract empty archive fails',
                 lambda: server.do_extract(job(), {'path': p, 'dest': ROOT + '/out_empty'}),
                 '没有解出任何文件', exc=RuntimeError)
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
    """ZIP：目标文件夹已存在时，整套内容另存为 src_1，旧文件夹不动。"""
    dest = fresh_dir(ROOT + '/out_auto_zip')
    server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest})
    write_file(dest + '/src/a.txt', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest,
                                  'autoRename': True})
    assert r['files'] == 4, r
    assert os.path.basename(r['dest']) == 'src_1', r
    assert '另存为' in r.get('note', ''), r
    assert open(dest + '/src/a.txt').read() == '旧内容\n', '旧文件被改写了'
    assert open(r['dest'] + '/a.txt').read() == 'hello world\n', '新文件夹内容不对'
    assert not os.path.exists(dest + '/src/a_1.txt'), '不应再逐个文件改名'
    return '整套另存为 %s，%d 个文件' % (os.path.basename(r['dest']), r['files'])
check('auto rename zip', _test_auto_rename_zip)

def _test_auto_rename_parallel_no_collision():
    """并发批量解压同名顶层文件夹：各自认领不同 X_N，不撞名、不失败。"""
    from concurrent.futures import ThreadPoolExecutor
    dest = fresh_dir(ROOT + '/out_auto_parallel')
    os.makedirs(dest + '/src') # 原目录已存在，逼两家都走 X_N 分支
    write_file(dest + '/src/old.txt', '旧\n')
    def run(_):
        return server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest,
                                         'autoRename': True})
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run, range(2)))
    names = sorted(os.path.basename(r['dest']) for r in results)
    assert names == ['src_1', 'src_2'], names
    assert all('另存为' in r.get('note', '') for r in results), results
    for r in results:
        assert open(r['dest'] + '/a.txt').read() == 'hello world\n', r
        assert not os.path.exists(r['dest'] + '/a_1.txt'), '不应逐文件改名'
    assert open(dest + '/src/old.txt').read() == '旧\n', '原目录被动了'
    return '并发认领 %s，无冲突' % names
check('auto rename parallel no collision', _test_auto_rename_parallel_no_collision)

def _test_auto_rename_aes():
    """AES 分支（单文件归档）：整套另存为 aes-gbk_1，旧文件保持原样。"""
    dest = fresh_dir(ROOT + '/out_auto_aes')
    os.makedirs(dest)
    os.makedirs(dest + '/aes-gbk')
    write_file(dest + '/aes-gbk/测试.url', '旧内容\n')
    r = server.do_extract(job(), {'path': ROOT + '/aes-gbk.zip', 'dest': dest,
                                  'password': '上老王论坛当老王', 'passwordEncoding': 'gbk',
                                  'autoRename': True})
    assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
    assert os.path.basename(r['dest']) == 'aes-gbk_1', r
    assert open(dest + '/aes-gbk/测试.url').read() == '旧内容\n', '旧文件被改写了'
    assert os.path.exists(r['dest'] + '/测试.url'), '新文件夹里没有文件'
    return 'AES 分支整套另存为 %s' % os.path.basename(r['dest'])
check('auto rename AES branch', _test_auto_rename_aes)

def _test_extract_container_is_file():
    """输出位置本身被同名文件占着：明确拒绝（提示怎么做），不静默改存。"""
    d = new_dir(ROOT + '/out_dest_file')
    write_file(d + '/target', '我是文件\n')
    expect_error('explicit dest is a file',
                 lambda: server.do_extract(job(), {'path': ROOT + '/a.zip',
                                                   'dest': d + '/target'}),
                 '输出位置被同名文件占用')
_test_extract_container_is_file()

def _test_root_occupied_by_file():
    """顶层文件夹位置被同名文件占着：整套另存为 src_1，占位文件不动。"""
    d = new_dir(ROOT + '/out_root_file')
    shutil.copyfile(ROOT + '/a.zip', d + '/a.zip')
    write_file(d + '/src', '我是文件，不是文件夹\n')
    r = server.do_extract(job(), {'path': d + '/a.zip', 'dest': d})
    assert os.path.basename(r['dest']) == 'src_1', r
    assert open(d + '/src').read() == '我是文件，不是文件夹\n', '占位文件被动了'
    assert open(r['dest'] + '/a.txt').read() == 'hello world\n', '内容没解出来'
    # src_1 已存在，默认应解进 src_1 复用目录。
    r2 = server.do_extract(job(), {'path': d + '/a.zip', 'dest': d})
    assert os.path.basename(r2['dest']) == 'src_1', r2
    assert os.path.exists(r2['dest'] + '/a.txt'), '第二次没解进已有目录'
    return '占用时另存为 ' + os.path.basename(r['dest'])
check('single root occupied by file renames folder', _test_root_occupied_by_file)

def _test_loose_files_wrapped():
    """顶层是松散文件时包进「包名文件夹」，不散落到选择目录里。"""
    src = new_dir(ROOT + '/loose_src')
    write_files([(src + '/a.txt', 'A\n'), (src + '/b.txt', 'B\n')])
    arc = ROOT + '/loose.zip'
    if os.path.exists(arc):
        os.unlink(arc)
    server.do_archive(job(), {'sources': [src + '/a.txt', src + '/b.txt'],
                              'output': arc, 'fmt': 'zip'})
    d = new_dir(ROOT + '/out_loose')
    r = server.do_extract(job(), {'path': arc, 'dest': d})
    assert r['dest'] == os.path.realpath(d + '/loose'), r['dest']
    assert sorted(os.listdir(r['dest'])) == ['a.txt', 'b.txt'], os.listdir(r['dest'])
    return '松散内容已收进 loose 文件夹'
check('loose files wrapped into archive-named folder', _test_loose_files_wrapped)

def _test_default_merge_same_folder():
    """默认解压：单顶层文件夹已存在时直接合并进去（覆盖未勾则跳过），不再套新名。"""
    d = new_dir(ROOT + '/out_default_merge')
    shutil.copyfile(ROOT + '/a.7z', d + '/pkg.7z')
    r1 = server.do_extract(job(), {'path': d + '/pkg.7z'})
    r2 = server.do_extract(job(), {'path': d + '/pkg.7z'})
    assert r1['dest'] == r2['dest'] == os.path.realpath(d + '/src'), (r1['dest'], r2['dest'])
    assert r2['files'] == 0 and r2.get('note'), r2
    return '两次默认解压都落进 %s' % os.path.basename(r1['dest'])
check('default extract merges into existing top folder', _test_default_merge_same_folder)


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
    # UTF-8 派生的密码应打不开（证明密钥非 UTF-8 派生）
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
    assert os.path.basename(r['dest']) == 'enc_rt', r['dest']
    assert open(r['dest'] + '/a.txt', 'rb').read() == open(ROOT + '/src/a.txt', 'rb').read()
    return 'GBK 密码 roundtrip OK'
check('archive+extract GBK password roundtrip', _test_archive_pwd_encoding_roundtrip)


# 性能优化回归
def _test_zip_prefix_cache():
    """ZIP 前缀探测按 (大小, mtime) 缓存，文件变化后重新探测。"""
    p = ROOT + '/a.zip'
    server._ZIP_PREFIX_CACHE.clear()
    with count_calls(server, '_zip_prefix_offset_uncached') as calls:
        assert server.zip_prefix_offset(p) == 0
        assert server.zip_prefix_offset(p) == 0
        assert len(calls) == 1, '重复调用应命中缓存，实际 %d 次' % len(calls)
        bump_mtime(p)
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
    with count_calls(server, '_rar_prefix_offset_uncached') as calls:
        assert server.rar_prefix_offset(p) == 65536
        assert server.rar_prefix_offset(p) == 65536
        assert len(calls) == 1, '重复调用应命中缓存，实际 %d 次' % len(calls)
        bump_mtime(p)
        assert server.rar_prefix_offset(p) == 65536
        assert len(calls) == 2, '文件变化后应重新探测，实际 %d 次' % len(calls)
    server._RAR_PREFIX_CACHE.clear()
    return 'RAR 前缀探测缓存命中与失效正常'
check('rar prefix cache', _test_rar_prefix_cache)

def _test_plain_archive_skips_prefix_scan():
    """普通 ZIP/RAR 头部魔数即可识别，不应触发读尾部的 ZIP 前缀扫描。"""
    rar = write_file(ROOT + '/plain-skip.rar', b'Rar!\x1a\x07\x01\x00' + bytes(32), 'wb')
    with count_calls(server, '_zip_prefix_offset_uncached') as calls:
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
        os.unlink(tmp) # 缓存命中后即使文件消失也不再读盘
        assert server.get_parallel() == 5
        assert server.set_parallel(7) == 7 # 写盘并更新缓存
        assert json.load(open(tmp))['max'] == 7
        assert server.get_parallel() == 7
    return '并行数内存缓存与写盘同步正常'
check('parallel config cache', _test_parallel_cache)

def _test_acl_fast_path():
    """网关始终被咨询；明确拒绝即拦下，不按属主或进程可写兜底。"""
    calls = []
    with acl_mocks(acl=lambda path, uid, mode='read': calls.append(path) or False):
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is True, '明确拒绝应拦下'
        assert len(calls) == 1, '应咨询网关一次，实际 %d 次' % len(calls)
    with acl_mocks(acl=lambda path, uid, mode='read': True):
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is False, '允许应放行'
    return 'ACL 只认网关授权：拒绝即拦，允许即放'
check('acl strict path grant', _test_acl_fast_path)

def _test_acl_child_evidence():
    """共享目录根被网关误报时，已存在子目录全部可写才按授权继承放行。"""
    root = ROOT + '/share_root'
    os.makedirs(root + '/sub1', exist_ok=True)
    os.makedirs(root + '/sub2', exist_ok=True)
    checked = []

    def inherited(path, uid, mode='read'):
        checked.append(path)
        # 网关对不存在的目标返回 false 触发父目录回退；已存在的共享根被误报 writable=false，只有其下子目录继承授权可写。
        return os.path.exists(path) and path != root

    with acl_mocks(acl=inherited):
        assert server.acl_denied(root, '1000', 'write') is False, '子目录全可写应放行'
        # 新建目标回退父目录时不得用子目录取证放行：父目录明确拒绝，即使子目录全可写也不能越权新建。
        assert server.acl_denied(root + '/new_dir', '1000', 'write') is True, '新目标不得靠子目录取证放行'
    assert any(p.startswith(root + '/sub') for p in checked), '应抽查已存在子目录'

    # 空目录没有继承证据，保持拒绝。
    empty = ROOT + '/share_empty'
    os.makedirs(empty, exist_ok=True)
    with acl_mocks(acl=lambda path, uid, mode='read': False):
        assert server.acl_denied(empty, '1000', 'write') is True, '空目录应拒绝'

    # 任一子目录不可写就不能认定整棵目录已授权。
    def partial(path, uid, mode='read'):
        return path not in (root, root + '/sub2')

    with acl_mocks(acl=partial):
        assert server.acl_denied(root, '1000', 'write') is True, '部分子目录不可写应拒绝'

    # 读权限误报不属本次问题，不启用子目录取证。
    with acl_mocks(acl=lambda path, uid, mode='read': path != root):
        assert server.acl_denied(root, '1000', 'read') is True, '读模式不按子目录放行'
    return '授权根误报时按子目录继承取证：全可写放行，其余拒绝'
check('acl root misreport child evidence', _test_acl_child_evidence)

def _test_acl_no_child_evidence_for_new_target():
    """父目录被明确拒绝、仅个别子目录授权时，不得靠子目录取证在父目录里越权新建。"""
    root = ROOT + '/acl_unauth_parent'
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root + '/allowed_sub', exist_ok=True)

    def partial_grant(path, uid, mode='read'):
        # 网关对不存在的目标返回 false 触发回退；父目录明确拒绝，仅某已存在子目录可写。
        return os.path.exists(path) and (mode != 'write' or
                                         os.path.realpath(path) == os.path.realpath(root + '/allowed_sub'))

    with acl_mocks(acl=partial_grant):
        # 写「已存在的目录本身」仍可用子目录取证（合法用途），root 本身放行。
        assert server.acl_denied(root, '1000', 'write') is False, '已存在目录本身仍可按子目录继承放行'
        assert server.acl_denied(root + '/newfile.txt', '1000', 'write') is True, \
            '父目录未授权时不得靠子目录取证越权新建文件'
        assert server.acl_denied(root + '/newdir/deep', '1000', 'write') is True, \
            '父目录未授权时不得靠子目录取证越权新建目录树'
    return '新建目标不启用子目录取证，挡住父目录未授权的越权新建'
check('acl no child evidence for new target', _test_acl_no_child_evidence_for_new_target)

def _test_acl_authorized_boundary():
    """路径必须落在网关注入的应用授权目录内：用户 OS 权限再高也拦下越界写入。"""
    # 网关对所有路径放行（模拟管理员）时，唯一约束是授权目录根——这是修复前「任意目录可写」的漏洞。
    grant_all = lambda path, uid, mode='read': True
    permitted = ROOT + '/permitted'
    outsider = ROOT + '/outsider'
    os.makedirs(permitted, exist_ok=True)
    os.makedirs(outsider, exist_ok=True)
    with acl_mocks(acl=grant_all,
                   accessible=os.path.realpath(permitted) + ':' + os.path.realpath(ROOT + '/second')):
        assert server.acl_denied(permitted + '/file.txt', '1000', 'write') is False, \
            '授权目录内应放行'
        assert server.acl_denied(outsider + '/file.txt', '1000', 'write') is True, \
            '授权目录外应拒绝'
        # 前缀伪装：/permitted 不能放行 /permitted-other。
        sibling = os.path.realpath(permitted) + '-other'
        os.makedirs(sibling, exist_ok=True)
        assert server.acl_denied(sibling + '/file.txt', '1000', 'write') is True, \
            '前缀伪装目录应拒绝'
        # 冒号分隔的第二个根也要生效。
        os.makedirs(ROOT + '/second', exist_ok=True)
        assert server.acl_denied(ROOT + '/second/file.txt', '1000', 'write') is False, \
            '第二个授权根应放行'
        # 新建目标回退父目录时，父目录仍须在边界内。
        assert server.acl_denied(outsider + '/newdir/deep.txt', '1000', 'write') is True, \
            '越界新建目标经父目录回退也不得放行'
    # 共享目录环境变量单独注入时同样生效。
    with acl_mocks(acl=grant_all, share=os.path.realpath(outsider)):
        assert server.acl_denied(outsider + '/file.txt', '1000', 'write') is False, \
            '共享目录根内应放行'
        assert server.acl_denied(permitted + '/file.txt', '1000', 'write') is True, \
            '仅共享授权时个人目录外应拒绝'
    # 未注入授权根：跳过边界检查交回网关（dev/test 兼容）。
    with acl_mocks(acl=grant_all, accessible=None, share=None):
        assert server.acl_denied(outsider + '/file.txt', '1000', 'write') is False, \
            '无授权根配置时应跳过边界检查'
    # 只通过环境变量授权，确保无文件缓存残留污染后续用例。
    reset_auth_roots_cache()
    return '授权目录边界生效：内外/前缀伪装/多根/新建目标/共享目录均正确'
check('acl authorized roots boundary', _test_acl_authorized_boundary)

def _test_acl_roots_hot_reload():
    """运行中改授权：config_callback 落盘后无需重启即生效，mtime 缓存正确刷新。"""
    grant_all = lambda path, uid, mode='read': True
    var_dir = os.environ["TRIM_PKGVAR"]
    os.makedirs(var_dir, exist_ok=True)
    auth_file = server._auth_paths_file()
    first = ROOT + '/acl_reload_first'
    second = ROOT + '/acl_reload_second'
    os.makedirs(first, exist_ok=True)
    os.makedirs(second, exist_ok=True)
    try:
        # 用文件（非环境变量）提供授权根，模拟运行中改授权后 config_callback 落盘。
        with acl_mocks(acl=grant_all, accessible=None, share=None):
            with open(auth_file, 'w', encoding='utf-8') as fh:
                fh.write(os.path.realpath(first) + '\n')
            os.utime(auth_file, (1000, 1000)) # 固定 mtime，确保与下一次不同
            reset_auth_roots_cache()
            assert server.acl_denied(first + '/a.txt', '1000', 'write') is False, '首个授权根应放行'
            assert server.acl_denied(second + '/a.txt', '1000', 'write') is True, '未授权目录应拒绝'
            sig_before = server._AUTH_ROOTS_CACHE['sig']
            assert server._authorized_roots() == [os.path.realpath(first)], '缓存应返回同一组根'
            # 内容与 mtime 不变命中缓存签名不变。
            assert server._AUTH_ROOTS_CACHE['sig'] == sig_before, '内容不变时应命中缓存，签名不变'
            # config_callback 追加根并更新 mtime。
            with open(auth_file, 'w', encoding='utf-8') as fh:
                fh.write(os.path.realpath(first) + ':' + os.path.realpath(second) + '\n')
            os.utime(auth_file, (2000, 2000))
            assert server.acl_denied(second + '/a.txt', '1000', 'write') is False, \
                '改授权后新根应立即生效，无需重启'
            assert server._AUTH_ROOTS_CACHE['sig'] != sig_before, 'mtime 变化后缓存应失效重算'
    finally:
        # 须清掉测试落盘文件与缓存，否则后续用例被这些授权根约束。
        if os.path.exists(auth_file):
            os.unlink(auth_file)
        reset_auth_roots_cache()
    return '授权路径文件热更新生效，mtime 缓存命中与刷新均生效'
check('acl roots hot reload', _test_acl_roots_hot_reload)

def _test_acl_roots_revoked_all():
    """用户撤销全部授权：文件存在但为空 -> 零授权 fail-closed，禁止一切写入。"""
    grant_all = lambda path, uid, mode='read': True
    var_dir = os.environ["TRIM_PKGVAR"]
    os.makedirs(var_dir, exist_ok=True)
    auth_file = server._auth_paths_file()
    target = ROOT + '/acl_revoked_all'
    os.makedirs(target, exist_ok=True)
    try:
        # env 仍有旧启动快照，但文件存在即以其为权威（空 = 全部撤销）。
        with acl_mocks(acl=grant_all, accessible=target, share=None):
            with open(auth_file, 'w', encoding='utf-8') as fh:
                fh.write('\n') # 空文件：撤销全部授权
            os.utime(auth_file, (3000, 3000))
            reset_auth_roots_cache()
            assert server._authorized_roots() == [], '撤销全部后应为零授权根'
            assert server.acl_denied(target + '/a.txt', '1000', 'write') is True, \
                '零授权时必须拒绝写入，不得因为 env 残留而 fail-open'
            assert server.acl_denied(target + '/a.txt', '1000', 'read') is True, \
                '零授权时读取也应拒绝'
    finally:
        if os.path.exists(auth_file):
            os.unlink(auth_file)
        reset_auth_roots_cache()
    return '撤销全部授权后 fail-closed，env 旧快照不再生效'
check('acl roots revoked all fail-closed', _test_acl_roots_revoked_all)

def _test_acl_roots_cache_efficiency():
    """授权根缓存：重复浏览只 stat 授权文件一次；env 变化立即失效重算。"""
    grant_all = lambda path, uid, mode='read': True
    var_dir = os.environ["TRIM_PKGVAR"]
    os.makedirs(var_dir, exist_ok=True)
    auth_file = server._auth_paths_file()
    target = ROOT + '/acl_cache_eff'
    os.makedirs(target, exist_ok=True)
    try:
        with acl_mocks(acl=grant_all, accessible=None, share=None):
            with open(auth_file, 'w', encoding='utf-8') as fh:
                fh.write(os.path.realpath(target) + '\n')
            os.utime(auth_file, (4000, 4000))
            reset_auth_roots_cache()
            # 签名缓存第二次调用不应再 open/realpath（stat 取 mtime 每次仍做，是即时感知撤销所必需，不计数）。
            import builtins
            with count_calls(builtins, 'open') as open_calls, \
                 count_calls(os.path, 'realpath') as rp_calls:
                assert server._authorized_roots() == [os.path.realpath(target)]
                assert server._authorized_roots() == [os.path.realpath(target)]
            auth_opens = [c for c in open_calls if isinstance(c, str) and c == auth_file]
            assert len(auth_opens) == 1, ('重复调用应只读盘一次授权文件，实际 %d 次'
                                         % len(auth_opens))
            # env 变化应立即失效重算（不依赖 TTL）。
            with acl_mocks(acl=grant_all, accessible=os.path.realpath(target)):
                assert server._authorized_roots() == [os.path.realpath(target)]
                assert server.acl_denied(target + '/a.txt', '1000', 'write') is False
            # 撤销：清空授权文件并更新 mtime，须立即零授权（fail-closed）。
            with open(auth_file, 'w', encoding='utf-8') as fh:
                fh.write('\n')
            os.utime(auth_file, (5000, 5000))
            assert server._authorized_roots() == [], '撤销后应立即重算为零授权'
    finally:
        if os.path.exists(auth_file):
            os.unlink(auth_file)
        reset_auth_roots_cache()
    return '授权根缓存单次 stat、env/mtime 变化即时失效，语义完整'
check('acl roots cache efficiency', _test_acl_roots_cache_efficiency)

def _test_format_cache():
    """detect_format 按 (大小, mtime) 缓存嗅探结果，文件变化后自动失效。"""
    p = ROOT + '/a.zip'
    server._FORMAT_CACHE.clear()
    with count_calls(server, '_detect_format_uncached') as calls:
        assert server.detect_format(p) == 'zip'
        assert server.detect_format(p) == 'zip'
        assert len(calls) == 1, '重复调用应命中缓存，实际调用次数 %d' % len(calls)
        bump_mtime(p)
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
    """日志用 deque(maxlen=300) 超量丢最旧；须走服务端 new_job 而非测试 job() 夹具，否则服务端改成普通 list 时本用例仍通过。"""
    jid = server.new_job('extract', title='log-deque-probe')
    try:
        j = server.JOBS[jid]
        log = j['log']
        assert isinstance(log, collections.deque) and log.maxlen == 300, \
            (type(log).__name__, getattr(log, 'maxlen', None))
        for i in range(500):
            log.append('line %d' % i)
        assert len(log) == 300 and log[0] == 'line 200', 'deque 未正确限长'
    finally:
        server.JOBS.pop(jid, None)
    return '服务端 new_job 的任务日志自动限长 300 行'
check('task log deque bounded', _test_log_deque_bounded)

def _test_codepage_candidates():
    """编码候选包含 gb18030；pick_codepage 对常见 GBK 名称给出合理结果。"""
    assert 'gb18030' in server.CODEPAGES
    names = [n.encode('gbk').decode('cp437') for n in ['中文文档', '测试报告', '资料汇总']]
    got = server.pick_codepage(names)
    assert got in ('gbk', 'gb18030'), '期望 gbk/gb18030，实际 %r' % got
    return '编码候选含 gb18030，pick_codepage 判定 %s' % got
check('codepage candidates', _test_codepage_candidates)


def _test_codepage_verdict_cache():
    """ZIP 代码页判定按 (路径,大小,mtime) 缓存：同一文件不重复全量扫中央目录。"""
    import time
    # 用项目自己的 GBK 写入器造非 UTF-8 ZIP（zipfile 会自动置 UTF-8 标志）。
    zp = ROOT + '/cp-cache.zip'
    server.do_archive(job(), {"sources": [ROOT + '/src'], "output": zp,
                              "fmt": "zip", "archiveCodepage": "gbk"})
    calls = []
    orig = server._zip_needs_codepage_uncached
    def counting(path):
        calls.append(path)
        return orig(path)
    import collections
    with reassign(server, _zip_needs_codepage_uncached=counting,
                  _CODEPAGE_CACHE=collections.OrderedDict()):
        assert server.zip_needs_codepage(zp) is True
        assert server.zip_needs_codepage(zp) is True
        assert len(calls) == 1, '同一 ZIP 的两次判定应复用缓存，实际扫描 %d 次' % len(calls)
        # 文件 mtime 变化后缓存键失效，应重新扫描。
        os.utime(zp, (time.time() + 5, time.time() + 5))
        assert server.zip_needs_codepage(zp) is True
        assert len(calls) == 2, 'mtime 变化后应重扫，实际累计 %d 次' % len(calls)
    return 'ZIP 代码页判定按 stat 键缓存并在文件变化后失效'

check('codepage verdict cache', _test_codepage_verdict_cache)


def _test_lru_cache_eviction():
    """缓存超限后淘汰最久未用项：热点条目被反复命中不会被误删。"""
    import collections
    c = collections.OrderedDict()
    for i in range(5):
        server._lru_put(c, i, 'v%d' % i, 3)
    # 装入 0-4 后应只剩 2,3,4（0/1 被淘汰）。
    assert list(c) == [2, 3, 4], list(c)
    # 命中 2 移到末尾，再插入 5 应淘汰 3 而非热点 2。
    found, val = server._lru_get(c, 2)
    assert found and val == 'v2'
    server._lru_put(c, 5, 'v5', 3)
    assert list(c) == [4, 2, 5], list(c)
    # 已淘汰的 3 应查不到。
    found, _ = server._lru_get(c, 3)
    assert not found
    return '缓存为 true LRU：move_to_end 命中、超限淘汰最久未用项'

check('lru cache eviction', _test_lru_cache_eviction)


def _test_job_params_password_sealed():
    """job["params"] 里密码以密文封存，确认重提时能还原出明文。"""
    params = {"path": "/tmp/x.zip", "password": "s3cret", "dest": "/tmp/out"}
    sealed = server._seal_job_params(params)
    assert sealed is not None and sealed["password"] != "s3cret", '密码未封存'
    assert sealed.get("_sealedPassword") is True
    assert sealed["path"] == "/tmp/x.zip" and sealed["dest"] == "/tmp/out", '非密码字段应原样保留'
    restored = server._unseal_job_params(sealed)
    assert restored["password"] == "s3cret", '确认重提应还原明文密码'
    assert "_sealedPassword" not in restored
    # job_view 绝不能泄露 params / 密码。
    jid = server.new_job("extract", uid=1000, params=params)
    view = server.job_view(jid, uid=1000)
    assert view is not None and "params" not in view and "password" not in view
    assert server.JOBS[jid]["params"]["password"] != "s3cret", 'job 内不应有明文密码'
    # 无密码参数封存/还原保持等价。
    plain = {"path": "/tmp/y.zip"}
    assert server._unseal_job_params(server._seal_job_params(plain)) == plain
    return 'job params 密码封存为密文，确认重提还原，job_view 不泄露'

check('job params password sealed', _test_job_params_password_sealed)


def _test_already_present_reuses_base_and_dedups():
    """_already_present 每个成员只 realpath(base) 一次，重复候选只检查一次。"""
    d = ROOT + '/already_present_dir'
    fresh_dir(d)
    os.makedirs(d)
    with open(d + '/a.txt', 'wb') as f:
        f.write(b'x')
    realpath_calls = []
    orig_realpath = server.os.path.realpath
    def counting(path):
        realpath_calls.append(path)
        return orig_realpath(path)
    with reassign(server.os.path, realpath=counting):
        # 三个候选里 name 与 pua_escape 相同，应去重；a.txt 存在即命中。
        n = server._already_present(d, ['a.txt'], codec='')
        assert n == 1, n
        # base 只 realpath 一次；safe_join 对命中前每个候选各 realpath 一次。
        base_hits = [p for p in realpath_calls if p == d]
        assert len(base_hits) == 1, 'base_real 应只算一次，实际 %d 次: %r' % (len(base_hits), realpath_calls)
    return 'already_present 复用 base_real 且候选去重'

check('already_present base reuse', _test_already_present_reuses_base_and_dedups)

# 网关 ACL 误判兜底
def _test_acl_denied_fallbacks():
    """check_acl 明确拒绝即无权限；只有「目标不存在」才改问上级目录。"""
    shutil.rmtree(ROOT + '/out_acl_new', ignore_errors=True)
    with acl_mocks(acl=lambda path, uid, mode='read': False):
        # 明确拒绝：即使存在且进程可读写也拦下（管理员/属主不例外）。
        assert server.acl_denied(ROOT + '/src/a.txt', '1000') is True, '明确拒绝应拦下'
        assert server.acl_denied(ROOT + '/src', '1000', 'write') is True, '明确拒绝写应拦下'
        # 目标不存在但上级也被拒绝：拦下。
        assert server.acl_denied(ROOT + '/out_acl_new/deep', '1000', 'write') is True
    with acl_mocks(acl=lambda path, uid, mode='read': True):
        assert server.acl_denied('/anywhere/x', '1000') is False, '允许应放行'
    # 目标未创建、上级明确允许：放行。
    os.makedirs(ROOT + '/out_acl_new', exist_ok=True)
    parent = os.path.realpath(ROOT + '/out_acl_new')
    with acl_mocks(acl=lambda path, uid, mode='read': os.path.realpath(path) == parent):
        assert server.acl_denied(parent + '/deep', '1000', 'write') is False, '上级允许应放行'
        assert server.acl_denied(parent + '/deep/deeper', '1000', 'write') is False
    # 无网关 token 默认拒绝；显式开发开关才放行（用真实网关实现）。
    with acl_mocks(token=None, dev_acl=None):
        assert server.acl_denied('/任意/路径', '1000') is True, '无 token 应拒绝'
        os.environ['YUZIP_DEV_NO_ACL'] = '1'
        assert server.check_acl('/任意/路径', '1000') is None
    return 'ACL 严格：明确拒绝即拦下，新目标按上级目录授权判断'
check('acl strict grant', _test_acl_denied_fallbacks)

# 路径浏览器混合多选
def _test_browse_entries():
    """路径浏览器要同时列出文件和文件夹，才能混选压缩源。"""
    with acl_mocks(acl=lambda path, uid, mode='read': True):
        got = server.browse_dirs(ROOT + '/src', '1000')['entries']
    by_name = {e['name']: e for e in got}
    assert by_name['sub']['dir'] is True and os.path.isdir(by_name['sub']['path'])
    assert by_name['a.txt']['dir'] is False and os.path.isfile(by_name['a.txt']['path'])
    # 隐藏文件不列出；结果按名字排序（scandir 须与 listdir 行为一致）。
    assert not any(e['name'].startswith('.') for e in got)
    assert [e['name'] for e in got] == sorted(e['name'] for e in got)
    return '同时列出文件与文件夹（%d 项）' % len(got)
check('browse mixed entries', _test_browse_entries)

# 浏览器快捷根目录
def _test_authorized_roots():
    """快捷根只列可访问存储根且不重复；ACL 断言须在 isdir mock（模拟 /vol）内部，否则真机无 /vol 时 authorized_roots 返回 [] 导致断言恒真。"""
    os.makedirs(ROOT + '/fakeroot/1000', exist_ok=True)
    real_isdir = server.os.path.isdir
    fake_isdir = lambda p: p.startswith('/vol') or real_isdir(p)
    with reassign(server.os.path, isdir=fake_isdir):
        with acl_mocks(acl=lambda path, uid, mode='read': True):
            roots = server.authorized_roots('1000')
        paths = [r['path'] for r in roots]
        # 先在 allow-all 下确认列出了卷根（非空、含 /vol1）。
        assert '/vol1' in paths and '/vol1/1000' in paths, paths
        assert len(paths) == len(set(paths)), '重复的根目录应去重'
        assert all(r['label'] for r in roots), '快捷位置需要可读标签'
        # 模拟 /vol 根下 ACL 拒绝全部根时必须返回空列表；用 reassign 临时替换以便恢复。
        with acl_mocks(acl=lambda path, uid, mode='read': False):
            assert server.authorized_roots('1000') == [], 'ACL 拒绝的根仍出现在快捷列表里'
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
# 内部 8 个 expect_error 已各自登记，再用 check 包一层会重复计数，直接调用。
_test_unsupported_format_password_rejected()

def _test_nonzip_custom_password_encoding_rejected():
    """非 zip 格式即使绕过前端置灰，后端也要拒绝自定义密码编码。"""
    expect_error('non-zip custom password encoding rejected',
                 lambda: server.do_archive(job(), {'sources': [ROOT+'/src'], 'output': ROOT+'/pwd_enc.7z',
                                                   'fmt': '7z', 'password': '1234', 'passwordEncoding': 'gbk'}),
                 '仅支持 ZIP')
    return '非 zip 自定义密码编码被拒绝'
# 内部 expect_error 已登记结果，直接调用以免重复计数。
_test_nonzip_custom_password_encoding_rejected()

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
        header[156] = 0 # 老式普通文件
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
    probe = server.probe_archive(p) # 后缀已知，探测阶段允许尝试（界面会提示）
    assert probe.get('fromSuffix') is True, probe
    with raises(Exception, '无法识别该文件为压缩包'):
        server.do_list(job(), {'path': p})
    with raises(Exception, '无法识别该文件为压缩包'):
        server.do_extract(job(), {'path': p, 'dest': ROOT + '/out_suffix_bad'})
    # 拒绝即可，不要求连目录都不建（解压前会先建目标目录）。
    bad = ROOT + '/out_suffix_bad'
    assert not os.path.isdir(bad) or not os.listdir(bad), '被拒绝的文件却写出了内容'
    return '纯文本伪装压缩包被拒绝'


def _test_suffix_fallback_unknown_ext():
    """魔数与后缀都认不出：探测阶段就明确拒绝。"""
    p = write_file(ROOT + '/mystery.foobar',
                   b'plain bytes, no known archive signature\n' * 10, 'wb')
    with raises(Exception, '无法识别该文件为压缩包'):
        server.probe_archive(p)
    return '未知后缀在探测阶段被拒绝'


check('suffix fallback rejects plain file', _test_suffix_fallback_not_archive)
check('suffix fallback rejects unknown suffix', _test_suffix_fallback_unknown_ext)


def _test_split_volume_suffix_fallback():
    """首卷魔数读不满时按内层后缀兜底：极小首卷（<6 字节魔数）的 .7z.001 曾被 probe/do_list 直接判「无法识别」。"""
    assert server.format_from_suffix('x.7z.001') == '7z'
    assert server.format_from_suffix('x.zip.001') == 'zip'
    assert server.format_from_suffix('x.rar.001') == 'rar'
    assert server.format_from_suffix('x.tar.gz.001') == 'tar.gz'
    assert server.format_from_suffix('x.001') == '', '裸数字尾缀不能误认成压缩包'
    assert server.format_from_suffix('x.mp4') == '', '非分卷后缀不受影响'
    # 首卷只留 3 字节（无魔数）→ 靠 .7z.001 兜底识别并提示按后缀尝试。
    p = write_file(ROOT + '/tiny_head.7z.001',
                   open(ROOT + '/a.7z', 'rb').read(3), 'wb')
    assert server.detect_format(p) == '', '前提：魔数应读不满'
    probe = server.probe_archive(p)
    assert probe['format'] == '7z' and probe.get('fromSuffix') is True, probe
    assert '扩展名' in probe.get('notice', ''), probe
    # 真正打开只找到孤零零首卷 → 报「分卷不完整」而非「无法识别」。
    try:
        server.do_list(job(), {'path': p})
        assert False, '孤立首卷本应报错'
    except Exception as exc:
        assert '分卷不完整' in str(exc), '错误提示应指向分卷不完整：%s' % exc
    return '分卷首卷按内层后缀兜底识别'

check('split volume suffix fallback', _test_split_volume_suffix_fallback)


def _test_sweep_stale_tempfiles():
    """启动时只清理超过阈值的本应用临时文件，近期文件与其它文件不动。"""
    import time as _t
    # 专用目录，别在系统 /tmp 里和别的进程抢文件。
    tmpdir = ROOT + '/sweep-tmp'
    fresh_dir(tmpdir)
    os.makedirs(tmpdir, exist_ok=True)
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
    with reassign(server.tempfile, tempdir=tmpdir):
        server.sweep_stale_tempfiles()
    assert not os.path.exists(stale), '陈旧临时文件应被清理'
    assert not os.path.exists(dirstale), '陈旧临时目录应被清理'
    assert os.path.exists(fresh), '近期临时文件不得清理'
    assert os.path.exists(other), '非本应用前缀的文件不得清理'
    return '陈旧临时文件清理、近期与其它文件保留'

check('stale tempfile sweep', _test_sweep_stale_tempfiles)

def _test_log_rotation_script():
    """cmd-main 在 start 时按大小轮转 info.log：用受控环境实跑一次验证行为。"""
    p = os.path.join(HERE, os.pardir, 'src', 'cmd-main')
    # 语法必须正确，否则受控执行直接失败。
    assert subprocess.run(['bash', '-n', p], capture_output=True).returncode == 0, 'cmd-main 语法错误'
    import tempfile as _tf
    app = _tf.mkdtemp(prefix='yuzip-rot-app-')
    var = _tf.mkdtemp(prefix='yuzip-rot-var-')
    with open(p, 'r', encoding='utf-8') as f:
        text = f.read()
    assert 'LOG_MAX_BYTES' in text, 'cmd-main 缺少日志上限定义'
    try:
        # 伪造内置 Python：只睡一小会儿让 running 检查通过，避免起真服务。
        bindir = os.path.join(app, 'runtime', 'bin')
        os.makedirs(bindir, exist_ok=True)
        py = os.path.join(bindir, 'python3.12')
        write_file(py, '#!/bin/sh\nsleep 3\n', mode='w')
        os.chmod(py, 0o755)
        log = os.path.join(var, 'info.log')
        big = 11 * 1024 * 1024 # 超过 10 MB 上限
        with open(log, 'wb') as f:
            f.write(b'x' * big)
        env = dict(os.environ, TRIM_APPDEST=app, TRIM_PKGVAR=var)
        def call(action):
            return subprocess.run(['bash', p, action], env=env, capture_output=True, text=True)
        try:
            call('start')
            rotated = log + '.1'
            assert os.path.exists(rotated) and os.path.getsize(rotated) >= big, '超大 info.log 未被轮转'
            assert os.path.getsize(log) < big, '新 info.log 应为重建的小文件'
        finally:
            call('stop') # 收掉 sleep 进程，不留后台任务
        return '启动时按大小轮转 info.log（实跑验证）'
    finally:
        shutil.rmtree(app, ignore_errors=True)
        shutil.rmtree(var, ignore_errors=True)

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
    # 解压按线程数分流：显式 1 线程才可多开；自动/多线程会吃满核，须受并发上限约束。
    assert server.job_slot_kind(server.do_extract, {'path': 'x.7z', 'threads': 1}) == 'light'
    assert server.job_slot_kind(server.do_extract, {'path': 'x.7z', 'threads': '1'}) == 'light'
    for t in (0, '0', '', None, 2, 4, 8, 'bad'):
        assert server.job_slot_kind(server.do_extract, {'path': 'x.7z', 'threads': t}) == 'heavy', \
            '自动/多线程解压应占 heavy 槽位，线程数=%r' % t
    # 缺省格式按 7z 走 heavy
    assert server.job_slot_kind(server.do_archive, {}) == 'heavy'
    return '按格式与线程数分流 heavy/light 槽位正确'

check('slot kind by format', _test_slot_kind)


def _test_parse_threads():
    """线程数参数收敛：有效数字原样，0/空/非法归为自动（0）。"""
    assert [server.parse_threads(v) for v in (0, '0', '', None)] == [0, 0, 0, 0]
    assert [server.parse_threads(v) for v in (1, '1', 2, '8')] == [1, 1, 2, 8]
    assert [server.parse_threads(v) for v in ('bad', '3.5', [], {})] == [0, 0, 0, 0]
    return '线程数参数解析收敛正确'

check('parse threads', _test_parse_threads)


def _test_light_limit():
    """light 上限按核数封顶，并按可用内存收缩，最低为 1。"""
    with reassign(server, cpu_count=lambda: 2,
                  available_mb=lambda: None): # 取不到内存：只看核数
        assert server.light_limit() == 2
        server.cpu_count = lambda: 64
        assert server.light_limit() == server.LIGHT_MAX # 核数很多时封顶
        server.cpu_count = lambda: 10
        server.available_mb = lambda: server.LIGHT_TASK_MB * 3 # 只够 3 个
        assert server.light_limit() == 3
        server.available_mb = lambda: 1 # 内存极低也要留 1 个
        assert server.light_limit() == 1
        # heavy 的 -mmt=on 吃满核，按「heavy 数 + 1」平分给 light
        server.cpu_count = lambda: 8
        server.available_mb = lambda: None
        assert server.light_limit(0) == 8
        assert server.light_limit(1) == 4 # 8 // 2
        assert server.light_limit(2) == 2 # 8 // 3
        assert server.light_limit(3) == 2 # 8 // 4，始终至少留 1 个槽
        server.cpu_count = lambda: 2
        assert server.light_limit(9) == 1 # 极多 heavy 也不饿死轻任务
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


# dev 模式默认 uid
def _test_dev_uid():
    """dev 开关开启且无 header 时 _uid() 补默认 uid；关闭时仍返回空串被 401 拒绝。"""
    class _Req:
        def __init__(self, headers):
            self.headers = headers

    # 用轻量 mock 取 Handler._uid，避免起 HTTP；直接引用而非 dir() 猜类，防止测错对象。
    handler_cls = server.Handler
    with acl_mocks(dev_acl='1'):
        assert handler_cls._uid(_Req({})) == '1000', 'dev 开启应补默认 uid'
        assert handler_cls._uid(_Req({'X-Trim-Userid': '123'})) == '123', 'dev 下不得覆盖网关 uid'
    with acl_mocks(dev_acl=None):
        assert handler_cls._uid(_Req({})) == '', '开关关闭时无 header 必须保持空（被 401）'
    with acl_mocks(dev_acl='off'):
        assert handler_cls._uid(_Req({})) == '', '开关值非真时无 header 必须保持空'
    return 'dev 开关补默认 uid，关闭/非真值仍拒绝无 uid 请求'


check('dev mode default uid', _test_dev_uid)


# tar 流链接防护与体积防护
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
        server.EXTRACT_MAX_BYTES = 1024 # 人为压低阈值，1 KiB 即触发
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
    # 模拟 -bsp1：多段百分比退格刷新，末段才是当前值
    stream = _io.BytesIO(b'  10%\x08\x08\x08  55%\x08\x08\x08 100%')
    out = server._pump_pipeline(j, [], stream=stream, log=j['log'],
                                collect=True, parse_percent=True)
    assert j['progress'] == 100, '应取最后一段百分比作为进度: %r' % j['progress']
    assert '100%' in out, 'collect 应返回原始输出: %r' % out
    return 'parse_percent 解析退格刷新的进度到 100%'


check('pump pipeline parse percent', _test_pump_pipeline_percent)


def _test_progress_accumulator_shared():
    """进度累加器：跨块数字不截断、退格取末段、日志行净化、logbuf 封顶。"""
    j = job()
    j['log'] = []
    acc = server._ProgressLogAccumulator(j, progress_base=10, progress_span=80)
    # "4" 与 "5%" 被切到两块，尾巴防截断须拼回 45%。
    acc.feed(b' 4')
    lines = acc.feed(b'5%\n')
    assert j['progress'] == 10 + int(45 * 80 / 100), j['progress']
    assert lines == [' 45%'], lines
    # 退格刷新的日志行只留末段。
    lines = acc.feed(b'  0%\x08 99%\x08 OK\n')
    assert lines == [' OK'], lines
    # 无换行尾巴 flush 出来。
    acc.feed(b'tail')
    assert acc.flush() == ['tail'], 'flush 应吐出最后无换行段'
    assert acc.flush() == [], 'flush 后不应重复吐出'
    # 超长无换行段封顶到 4096，避免随耗时膨胀。
    acc2 = server._ProgressLogAccumulator(job())
    acc2.feed(b'x' * 70000)
    assert len(acc2.logbuf) <= 4096, len(acc2.logbuf)
    return '进度累加器跨块/退格/flush/封顶语义正确'

check('progress accumulator shared', _test_progress_accumulator_shared)


def _test_size_confirm_bypass():
    """用户确认后跳过体积上限，但压缩比守卫仍生效。"""
    state = {"plain": 0, "packed": 64 * 1024 ** 3, "size_confirmed": True}
    server._extract_guard(state, 64 * 1024 ** 3 + 1, 0) # 体积超限但已确认 → 放行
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


def _test_ratio_guard_listing():
    """列表阶段的压缩比守卫：7z/tar 主路径同样拦截炸弹，正常包放行。"""
    ok = lambda path: [{"Path": path, "Size": str(200 * 1024), "Packed Size": str(200 * 1024)}]
    # 比率 1:1 正常包必须放行。
    server._check_archive_members(ok("a.bin"), 0, lambda e: False)
    # 912:1 炸弹须拦，即便已确认体积；取 100 MiB + 1 KiB 压缩体，比率远超阈值且不触发体积确认。
    bomb = [{"Path": "zeros.bin", "Size": str(100 * 1024 ** 2), "Packed Size": "1024"}]
    for confirmed in (False, True):
        try:
            server._check_archive_members(bomb, 0, lambda e: False, size_confirmed=confirmed)
        except server.ExtractLimitExceeded as exc:
            assert '压缩比' in str(exc), '压缩比异常提示应可读: %r' % exc
        else:
            raise AssertionError('列表阶段未拦截压缩炸弹（confirmed=%r）' % confirmed)
    # 缺 Packed Size 的条目（zipfile 自建）不判断，避免误伤。
    nameless = [{"Path": "a.txt", "Size": str(1024 ** 3)}]
    server._check_archive_members(nameless, 0, lambda e: False)
    return '列表阶段压缩比守卫：7z/tar 主路径同样拦截炸弹，缺压缩体积时跳过判断'


check('ratio guard in listing', _test_ratio_guard_listing)


def _test_free_space_default_limit():
    """默认解压上限应为 64 GiB；环境变量覆盖属合法配置，只钉住未设时的情况。"""
    if os.environ.get('YUZIP_EXTRACT_MAX_BYTES'):
        # 外部设了覆盖值，默认值语义无从验证，跳过而非假失败。
        return 'skip: 已由环境变量覆盖默认值'
    assert server.EXTRACT_MAX_BYTES == 64 * 1024 ** 3, \
        '默认上限应为 64 GiB，实际 %r' % server.EXTRACT_MAX_BYTES
    if not os.environ.get('YUZIP_EXTRACT_MAX_RATIO'):
        assert server.EXTRACT_MAX_RATIO == 2000, \
            '默认压缩比上限应为 2000，实际 %r' % server.EXTRACT_MAX_RATIO
    return '默认解压上限 64 GiB'


check('extract default limit 64 GiB', _test_free_space_default_limit)


def _test_free_space_guard():
    """目标盘可用空间不足时抛出明确的空间不足提示，不误判充足场景。"""
    dest = new_dir(ROOT + '/out_free_space')
    with reassign(server, EXTRACT_FREE_MARGIN=0):
        # 用不可能满足的绝对量，避免 statvfs 两步间可用空间变化导致假通过。
        huge = 1 << 60
        with raises(server.ExtractLimitExceeded, '剩余空间不足'):
            server._check_free_space(dest, huge, job())
        # 需求为 0 必须放行（正常小包不该被误拦）。
        server._check_free_space(dest, 0, job())
    return '磁盘剩余空间不足被拒绝并提示，充足时放行'


check('extract free space guard', _test_free_space_guard)


def _test_selected_size_guard():
    """按成员解压时体积提醒按选中项估算，而非整包；目录含其下文件。"""
    # 直接验证公共判定：整包 75 GiB 超限，但只选一个 100 字节小文件。
    entries = [
        {"Path": "big.bin", "Size": 75 * 1024 ** 3, "Folder": False},
        {"Path": "small/a.txt", "Size": 100, "Folder": False},
        {"Path": "small/b.txt", "Size": 200, "Folder": False},
        {"Path": "small", "Size": 300, "Folder": True},
    ]
    link = lambda e: False
    # 全量解压 → 超限抛确认。
    try:
        server._check_archive_members(entries, 0, link, size_confirmed=False)
    except server.SizeConfirmRequired as e:
        assert e.size_bytes > 64 * 1024 ** 3
    else:
        raise AssertionError('整包超限未抛确认')
    # 只选小文件 → 100 字节，不超限。
    size = server._check_archive_members(entries, 0, link, size_confirmed=False,
                                         members=["small/a.txt"])
    assert size == 100, '应按选中文件估算: %r' % size
    # 选目录 → 计入其下文件 300。
    size = server._check_archive_members(entries, 0, link, size_confirmed=False,
                                         members=["small"])
    assert size == 300, '目录应计入其下文件: %r' % size
    # 选不存在的成员 → 回退整包口径（不误判成 0 绕过守卫）。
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
    # 空列表 + 超大归档：抛 SizeConfirmRequired，体积取磁盘大小。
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


def _test_truncated_gzip_rejected():
    """gzip 尾部被截断时，第二段 7z 可能正常收完 tar 流；必须靠外层退出码拒绝。"""
    src = new_dir(ROOT + '/trunc_src')
    write_file(src + '/big.bin', os.urandom(300 * 1024), mode='wb')
    tgz = ROOT + '/trunc.tar.gz'
    server.do_archive(job(), {'sources': [src], 'output': tgz, 'fmt': 'tar.gz'})
    data = open(tgz, 'rb').read()
    # 只截掉 gzip 的 CRC32+ISIZE 尾：tar 内容完整，第二段成功退出，旧实现因此把校验缺失报成成功。
    open(tgz, 'wb').write(data[:-8])
    with raises(RuntimeError, '校验'):
        server.do_extract(job(), {'path': tgz, 'dest': new_dir(ROOT + '/out_trunc')})
    return '截断 gzip 被识别为外层校验失败'


check('truncated gzip rejected', _test_truncated_gzip_rejected)


def _test_codec_crc_keeps_existing():
    """代码页路径 CRC 失败：报损坏而不是密码错误，且不破坏目标目录里的原文件。"""
    import zipfile as _zipfile
    zp = ROOT + '/crc_bad.zip'
    with _zipfile.ZipFile(zp, 'w', _zipfile.ZIP_STORED) as zf:
        zf.writestr('a.txt', b'payload-' + b'x' * 64)
    data = bytearray(open(zp, 'rb').read())
    idx = data.find(b'payload-')
    assert idx > 0, '找不到成员数据'
    data[idx + 8] ^= 0xFF # 改坏一个字节，CRC 立即失配
    open(zp, 'wb').write(data)
    dest = new_dir(ROOT + '/out_crc_keep')
    keep = dest + '/a.txt'
    write_file(keep, 'ORIGINAL')
    with raises(RuntimeError, '解压失败'):
        server.do_extract(job(), {'path': zp, 'dest': dest, 'codepage': 'gbk',
                                  'overwrite': True})
    assert open(keep, encoding='utf-8').read() == 'ORIGINAL', 'CRC 失败后原文件被破坏'
    leftovers = [n for n in os.listdir(dest) if n.startswith('.YuZip-')]
    assert not leftovers, '残留临时文件: %r' % leftovers
    return 'CRC 失败保留原文件、清理临时文件'


check('codec crc failure preserves target', _test_codec_crc_keeps_existing)


def _test_size_confirm_end_to_end():
    """超限先抛确认，带 sizeConfirmed 重提后必须真的解出来（前端确认链路）。"""
    with reassign(server, EXTRACT_MAX_BYTES=10):
        with raises(server.SizeConfirmRequired) as box:
            server.do_extract(job(), {'path': ROOT + '/a.zip',
                                      'dest': new_dir(ROOT + '/out_confirm_1')})
        assert box[0].size_bytes > 0, '确认对象应带上预估体积'
    dest = new_dir(ROOT + '/out_confirm_2')
    r = server.do_extract(job(), {'path': ROOT + '/a.zip', 'dest': dest,
                                  'sizeConfirmed': True})
    assert r['files'] == 4, r
    assert os.path.exists(os.path.join(dest, 'src', 'a.txt'))
    return '确认后解压出 %d 个文件' % r['files']


check('size confirm end-to-end', _test_size_confirm_end_to_end)


def _test_cancel_aborts_extract():
    """任务标记为已取消后解压必须中止并报「任务已取消」，不能写完整个包。"""
    j = job()
    j['cancelled'] = True
    dest = new_dir(ROOT + '/out_cancel')
    with raises(Exception, '任务已取消'):
        server.do_extract(j, {'path': ROOT + '/a.zip', 'dest': dest})
    written = [n for n in os.listdir(dest) if not n.startswith('.YuZip')]
    assert not written, '已取消的任务仍写出了文件: %r' % (written,)
    return '取消后中止且不落盘'


check('cancelled job aborts extract', _test_cancel_aborts_extract)


def _test_large_listing_fast():
    """3 万成员的大包列表必须在一秒级返回（文件树性能）。"""
    import time as _t, zipfile as _zip
    big = ROOT + '/many.zip'
    if not os.path.exists(big):
        # 直接写 zip 成员，不落 3 万个真实文件再压：夹具本身就要好几秒。
        with _zip.ZipFile(big, 'w', _zip.ZIP_DEFLATED, compresslevel=1) as z:
            for i in range(30000):
                z.writestr('manydir/f%05d.txt' % i, 'x')
    t0 = _t.time()
    info = server.do_list(job(), {'path': big})
    cost = _t.time() - t0
    assert info['count'] >= 30000, info['count']
    # 阈值需容忍慢 CI/VM，但仍抓 O(n²) 退化（几十秒级）；回显耗时方便看趋势，不把抖动当回归。
    assert cost < 20, '3 万成员列表耗时 %.1fs，疑似严重退化' % cost
    return '%d 项，%.2fs' % (info['count'], cost)


check('large listing performance', _test_large_listing_fast)


def _test_failed_extract_cleans_partial():
    """失败解压只清理本次新增残留，解压前已有的文件必须原样保留。"""
    src = new_dir(ROOT + '/cleanup_src')
    os.makedirs(src, exist_ok=True)
    for n in ('a.txt', 'b.txt'):
        write_file(src + '/' + n, 'DATA_' + n + '\n')
    arc = ROOT + '/cleanup.tar.gz'
    server.do_archive(job(), {'sources': [src + '/a.txt', src + '/b.txt'],
                              'output': arc, 'fmt': 'tar.gz'})
    # 截掉 gzip 尾部校验和：p2 已写出 tar 内容，p1 才报校验失败。
    data = open(arc, 'rb').read()
    open(arc, 'wb').write(data[:-8])
    dest = new_dir(ROOT + '/out_cleanup')
    os.makedirs(dest, exist_ok=True)
    write_file(dest + '/KEEP.txt', 'USER_DATA\n')
    with raises(RuntimeError, '校验'):
        server.do_extract(job(), {'path': arc, 'dest': dest})
    left = sorted(os.listdir(dest))
    assert left == ['KEEP.txt'], '失败后残留未清理干净: %s' % left
    assert open(dest + '/KEEP.txt').read() == 'USER_DATA\n', '误改了解压前已有文件'
    return '失败解压已清理新增残留，原有文件保留'


check('failed extract cleans partial outputs', _test_failed_extract_cleans_partial)


def _test_tar_guard_reuses_list():
    """同一 tar.gz 反复解压复用列表缓存；须做正反向对照：缓存命中不调管道、mtime 变化使键失效后必须重调，只断言「二次不重列」无法区分复用与整体失效。"""
    calls = []
    real = server._tar_list_pipeline
    def counting(*a, **k):
        calls.append(1)
        return real(*a, **k)
    # 用全新归档，避免列表缓存已热导致首解压没走管道。
    fresh_src = new_dir(ROOT + '/guard_src')
    os.makedirs(fresh_src, exist_ok=True)
    write_file(fresh_src + '/g.txt', 'GUARD\n')
    arc = ROOT + '/guard_fresh.tar.gz'
    server.do_archive(job(), {'sources': [fresh_src + '/g.txt'],
                              'output': arc, 'fmt': 'tar.gz'})
    with reassign(server, _tar_list_pipeline=counting):
        dest1 = new_dir(ROOT + '/out_guard1')
        dest2 = new_dir(ROOT + '/out_guard2')
        server.do_extract(job(), {'path': arc, 'dest': dest1})
        first = len(calls)
        # 首次解压必须真的走过列表管道，后续断言才有意义。
        assert first >= 1, '首次解压未走 tar 列表管道: %d' % first
        # 落盘校验：单松散文件按智能布局包进 dest/<包名>/，须按真实落点读取，避免「缓存命中」其实是静默跳过解压。
        def only_file(d):
            fs = [os.path.join(r, f) for r, _ds, ff in os.walk(os.fsencode(d)) for f in ff]
            assert len(fs) == 1, '解压产出文件数异常: %r' % fs
            return fs[0]
        assert open(only_file(dest1), 'rb').read() == b'GUARD\n', '首次解压内容错误'
        server.do_extract(job(), {'path': arc, 'dest': dest2})
        assert len(calls) == first, '二次解压重复列目录（%d→%d）' % (first, len(calls))
        assert open(only_file(dest2), 'rb').read() == b'GUARD\n', '二次解压内容错误'
        # 反向对照：归档 mtime 变化使 _list_cache_key 失效，必须重新列目录。
        bump_mtime(arc)
        dest3 = new_dir(ROOT + '/out_guard3')
        server.do_extract(job(), {'path': arc, 'dest': dest3})
        assert len(calls) > first, '缓存失效后未重新列目录（仍为 %d），缓存复用是假象' % len(calls)
        assert open(only_file(dest3), 'rb').read() == b'GUARD\n', '失效后解压内容错误'
    return 'tar.gz 体积守卫命中缓存（%d 次），失效后重列（%d 次）' % (first, len(calls))


check('tar guard reuses cached listing', _test_tar_guard_reuses_list)


def _test_ascii_fastpath_equivalence():
    """ASCII 快路径与逐字符原逻辑等价；非 ASCII 代理转义仍正确往返。"""
    samples = ['', 'a.txt', 'dir/sub/file_name.tar.gz', 'A:\x00B'[:3], '1234567890']
    for s in samples:
        assert server.has_raw_bytes(s) is False
        assert server.looks_garbled(s) is False
        assert server.pua_escape(s) == s
        # json_safe 对纯标量的 list/dict 不改变其内容
        assert server.json_safe({'k': s, 'n': 1}) == {'k': s, 'n': 1}
    # 非 ASCII：代理转义名须还原原始字节（中文 GBK 场景）
    raw = b'd/\xd6\xd0\xce\xc4.txt'
    esc = server.pua_escape(raw.decode('utf-8', 'surrogateescape'))
    assert server.name_to_bytes(esc) == raw
    return 'ASCII 快路径等价，代理转义往返正确'


check('ascii fastpath equivalence', _test_ascii_fastpath_equivalence)


# 加密 7z 部分损坏：7-Zip 对损坏块打印 "Data Error in encrypted file. Wrong password? : f1"，
# 与真密码错话术相同，须靠是否写出好文件区分（>0 部分损坏 / ==0 密码错）。
CORRUPT_B64 = (
    "N3q8ryccAAT2Ok4L7AEAAAAAAAAjAAAAAAAAAGwODc1b5n56cmugh1PCIhR42GKo5plXhMIvV4ag2gOXZdUPuMVvCscGlD2fYLcE"
    "oszcHhMrgvWknnwA7SLV+k9XspkQYmGccAzopORWFEEuH495OF+KCEOVkoC7hPnyyM4d5dlenZeKLWcZPyYji+JyZ1yOjYgAy5CT"
    "ijcukfHhhJm4rcF3pfcGQj6+bVh/Z3VDnmTGe5Qh99Dl7mqyzxSryOFLXyuTkK9ZutI3gyjHhRbbSln4uIhn6QrTZcq8f3M0WpIc"
    "FkAOI2UkjdXwrQxxaWFlXX75uZDYH4xTiEfisIafR2rufCoi0k+qRQ1CQ3UxpnIAAIEzB66OlK0lhNJGBbr4tZVPhtB49wpshAtE"
    "fEZsr75gMrNM3p41iicGMdXPhksCd38gYBpTivnu4gxlFntvS6vODccKUyRIUcELYt10jwAYavaa5wv+jFQFZwUvr/W4ylRUboh/"
    "mN0P3YuNr2P7R+Eh3PZadwHz4fVAQ2ax3NhyhnzTb9hxruHY1KfMvhBt85oB3WWZKT5oorymTQNwKcRpUWdtcgvVcOX2e6sa7ERC"
    "6Z+WW3h7qMOy839Ad0W4NqvrQnMS5gEZh31YD9+ijr7SIbgfCghOarwTOywyC49QeDxuFZeRZxjAAiqiROEMz3egpYCybu3AAAAX"
    "BoDwAQmA/AAHCwEAASMDAQEFXQAQAAAMga4KAf8h/YkAAA=="
)

def _test_encrypted_partial_corrupt():
    import base64
    arc = write_file(ROOT + "/corrupt.7z", base64.b64decode(CORRUPT_B64), 'wb')
    dest = new_dir(ROOT + "/out_corrupt")
    result = server.do_extract(job(), {"path": arc, "dest": dest, "password": "secret"})
    # 必须按「部分损坏」收尾，且好文件真的落盘。
    assert result.get("partial") is True, "未标记为部分损坏：%r" % result
    good = []
    for root, _dirs, files in os.walk(dest):
        for name in files:
            if name.startswith("f") and name.endswith(".txt"):
                p = os.path.join(root, name)
                with open(p, 'rb') as fh:
                    assert b"GOOD-CONTENT" in fh.read(), "好文件内容错误：%s" % p
                good.append(name)
    assert len(good) == 4, "应解出 4 个好文件，实际 %r" % sorted(good)
    assert not any(n == "f1.txt" for n in good), "损坏文件 f1.txt 不应出现"
    note = result.get("note") or ""
    assert "损坏" in note, "损坏说明未写入 note：%r" % note
    return "4 good files kept, corrupted f1 skipped, partial=True"

check("encrypted 7z partial corrupt keeps good files", _test_encrypted_partial_corrupt)


def _test_crc_failed_partial_corrupt():
    """7-Zip 26.x 普通 ZIP 数据损坏打印 CRC Failed : big.bin，须删坏文件并保留好文件。"""
    import zipfile
    plain = server._inspect_7z_errors("ERROR: CRC Failed : big.bin\n\nSub items Errors: 1\n")
    assert plain["data_error"] and plain["failed"] == ["big.bin"] and not plain["wrong_password"], plain
    enc = server._inspect_7z_errors(
        "ERROR: CRC Failed in encrypted file. Wrong password? : big.bin\n\nSub items Errors: 1\n")
    assert enc["data_error"] and enc["failed"] == ["big.bin"] and not enc["wrong_password"], enc
    wrong = server._inspect_7z_errors("ERROR: Wrong password : root/a.txt\n\nSub items Errors: 1\n")
    assert wrong["wrong_password"] and not wrong["data_error"] and wrong["failed"] == [], wrong

    base = fresh_dir(ROOT + "/crc_base")
    src = os.path.join(base, "src", "root")
    os.makedirs(src, exist_ok=True)
    write_file(os.path.join(src, "a.txt"), "GOOD")
    write_file(os.path.join(src, "big.bin"), bytes((i * 37 + 11) % 251 for i in range(8192)) * 2, 'wb')
    arc = os.path.join(base, "crc.zip")
    subprocess.run([server.SEVENZ, "a", "-tzip", "-psecret", "-mem=AES256", "-mx=0",
                    arc, "src/root"], cwd=base, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with zipfile.ZipFile(arc) as zf:
        infos = zf.infolist()
        target = next(zi for zi in infos if zi.filename.endswith("big.bin"))
    with open(arc, "r+b") as fh:
        fh.seek(target.header_offset + 26)
        nlen = int.from_bytes(fh.read(2), "little")
        elen = int.from_bytes(fh.read(2), "little")
        pos = target.header_offset + 30 + nlen + elen + target.compress_size // 2
        fh.seek(pos)
        b = fh.read(1)
        fh.seek(pos)
        fh.write(bytes([b[0] ^ 0xff]))
    dest = fresh_dir(ROOT + "/crc_out")
    os.makedirs(dest, exist_ok=True)
    write_file(os.path.join(dest, "sibling.txt"), "KEEP")
    result = server.do_extract(job(), {"path": arc, "dest": dest, "password": "secret"})
    assert result.get("partial") is True, result
    assert [os.path.basename(n) for n in result.get("corrupted") or []] == ["big.bin"], result
    assert "big.bin" in (result.get("note") or ""), result
    real_dest = result["dest"]
    names = [os.path.join(r, name) for r, _d, fs in os.walk(real_dest) for name in fs]
    a_paths = [p for p in names if os.path.basename(p) == "a.txt"]
    assert len(a_paths) == 1 and open(a_paths[0], "rb").read() == b"GOOD", names
    assert not any(os.path.basename(p) == "big.bin" for p in names), names
    assert open(os.path.join(dest, "sibling.txt")).read() == "KEEP"
    assert result.get("files") == 1, result
    return "CRC Failed big.bin removed, a.txt kept, sibling untouched"


check("CRC Failed zip keeps good files and drops corrupt member", _test_crc_failed_partial_corrupt)



def _test_rar_partial_corrupt():
    """真实 RAR 分卷：数据损坏保留好文件，缺失密码仍按待密码处理；无 rar 工具时跳过。"""
    rar = os.environ.get("YUZIP_RAR") or shutil.which("rar")
    if not rar:
        return "skip: no rar command"
    import random
    base = fresh_dir(ROOT + "/rar_crc_base")
    src = os.path.join(base, "src", "root")
    os.makedirs(src, exist_ok=True)
    write_file(os.path.join(src, "a.txt"), "GOOD")
    write_file(os.path.join(src, "big.bin"),
               random.Random(1).randbytes(300000), 'wb')
    arc = os.path.join(base, "crc.rar")
    subprocess.run([rar, "a", "-m0", "-v256k", "-psecret", "-idq", arc, "src"],
                   cwd=base, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    parts = sorted(os.path.join(base, n) for n in os.listdir(base)
                   if n.startswith("crc.part") and n.endswith(".rar"))
    assert len(parts) >= 2, parts
    with open(parts[0], "r+b") as fh:
        pos = min(90000, os.path.getsize(parts[0]) // 2)
        fh.seek(pos)
        b = fh.read(1)
        fh.seek(pos)
        fh.write(bytes([b[0] ^ 0xff]))
    dest = fresh_dir(ROOT + "/rar_crc_out")
    os.makedirs(dest, exist_ok=True)
    write_file(os.path.join(dest, "sibling.txt"), "KEEP")
    result = server.do_extract(job(), {"path": parts[0], "dest": dest, "password": "secret"})
    assert result.get("partial") is True, result
    assert [os.path.basename(n) for n in result.get("corrupted") or []] == ["big.bin"], result
    names = [os.path.join(r, name) for r, _d, fs in os.walk(result["dest"]) for name in fs]
    a_paths = [p for p in names if os.path.basename(p) == "a.txt"]
    assert len(a_paths) == 1 and open(a_paths[0], "rb").read() == b"GOOD", names
    assert not any(os.path.basename(p) == "big.bin" for p in names), names
    assert open(os.path.join(dest, "sibling.txt")).read() == "KEEP"
    no_pwd_dest = fresh_dir(ROOT + "/rar_crc_nopwd")
    os.makedirs(no_pwd_dest, exist_ok=True)
    try:
        server.do_extract(job(), {"path": parts[0], "dest": no_pwd_dest})
        raise AssertionError("无密码 RAR 应要求密码")
    except server.PasswordRequired:
        pass
    return "RAR split CRC member dropped, good file kept, missing password still prompted"


check("RAR split CRC partial corrupt and password", _test_rar_partial_corrupt)


print("\n%d pass, %d fail, %d skip" % (len(ok), len(fail), len(skipped)))
for n, e in fail: print(" -", n, e)
for n, r in skipped: print(" s", n, r)
# 供 CI 使用：有任何失败即以非零码退出。
sys.exit(1 if fail else 0)
