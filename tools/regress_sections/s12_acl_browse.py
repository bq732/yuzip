"""ACL 兜底 / 路径浏览器（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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
