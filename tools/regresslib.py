"""功能回归共用夹具与工具：YUZIP_7Z=/path/to/7zz YUZIP_TMP=/tmp/YuZip-test python3 tools/tests-regress.py；zstd 优先 libzstd。"""
import os, re, sys, json, shutil, subprocess, collections, tempfile, atexit
from contextlib import contextmanager
import testlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = testlib.make_root("yuzip-regress-", ("YUZIP_TMP",))
# 运行数据须在 import server 前隔离：vault/core 导入时即按 TRIM_PKGVAR 求值，晚设会写进真实环境。
testlib.isolate(os.path.join(ROOT, "_acl_var"), os.path.join(HERE, os.pardir, "src"))
import server as server
_orig_which = shutil.which # 保留原函数供「隐藏 zstd 命令」用例恢复

testlib.require_7z(server)
_real = testlib.allow_test_root(server, ROOT)
def job(): return {"id": "t%s" % os.urandom(3).hex(), "cancelled": False, "log": collections.deque(maxlen=300), "progress": 0, "proc": None, "procs": [], "tempfiles": []}

def fresh_dir(path):
    """清空目录并返回路径，供解压夹具复用。"""
    return testlib.fresh_dir(path, _real)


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
