"""网关 ACL 误判兜底 / 授权根缓存（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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
    """共享目录根被网关误报时，根须在授权边界内且已存在子目录全部可写才按授权继承放行。"""
    root = ROOT + '/share_root'
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root + '/sub1', exist_ok=True)
    os.makedirs(root + '/sub2', exist_ok=True)
    checked = []

    def inherited(path, uid, mode='read'):
        checked.append(path)
        # 网关对不存在的目标返回 false 触发父目录回退；已存在的共享根被误报 writable=false，只有其下子目录继承授权可写。
        return os.path.exists(path) and path != root

    with acl_mocks(acl=inherited, accessible=os.path.realpath(root)):
        assert server.acl_denied(root, '1000', 'write') is False, '子目录全可写应放行'
        # 新建目标回退父目录时不得用子目录取证放行：父目录明确拒绝，即使子目录全可写也不能越权新建。
        assert server.acl_denied(root + '/new_dir', '1000', 'write') is True, '新目标不得靠子目录取证放行'
    assert any(p.startswith(root + '/sub') for p in checked), '应抽查已存在子目录'

    # 仅子目录在授权边界内、父目录不在边界内时：子目录取证不得反推父目录放行。
    outside = ROOT + '/acl_outside_parent'
    shutil.rmtree(outside, ignore_errors=True)
    os.makedirs(outside + '/licensed_sub', exist_ok=True)
    with acl_mocks(acl=lambda path, uid, mode='read': path != outside,
                   accessible=os.path.realpath(outside + '/licensed_sub')):
        assert server.acl_denied(outside, '1000', 'write') is True, \
            '父目录不在授权边界，不得凭子目录授权取证放行'
        assert server.acl_denied(outside + '/licensed_sub', '1000', 'write') is False, \
            '授权边界内的子目录本身仍可写'

    # 空目录没有继承证据，保持拒绝。
    empty = ROOT + '/share_empty'
    os.makedirs(empty, exist_ok=True)
    with acl_mocks(acl=lambda path, uid, mode='read': False, accessible=os.path.realpath(empty)):
        assert server.acl_denied(empty, '1000', 'write') is True, '空目录应拒绝'

    # 任一子目录不可写就不能认定整棵目录已授权。
    def partial(path, uid, mode='read'):
        return path not in (root, root + '/sub2')

    with acl_mocks(acl=partial, accessible=os.path.realpath(root)):
        assert server.acl_denied(root, '1000', 'write') is True, '部分子目录不可写应拒绝'

    # 读权限误报不属本次问题，不启用子目录取证。
    with acl_mocks(acl=lambda path, uid, mode='read': path != root, accessible=os.path.realpath(root)):
        assert server.acl_denied(root, '1000', 'read') is True, '读模式不按子目录放行'
    return '授权根误报时按子目录继承取证：全可写放行，其余拒绝'
check('acl root misreport child evidence', _test_acl_child_evidence)

def _test_acl_no_child_evidence_for_new_target():
    """父目录被明确拒绝、仅个别子目录授权时，不得靠子目录取证在父目录里越权。"""
    root = ROOT + '/acl_unauth_parent'
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root + '/allowed_sub', exist_ok=True)

    def partial_grant(path, uid, mode='read'):
        # 网关对不存在的目标返回 false 触发回退；父目录明确拒绝，仅某已存在子目录可写。
        return os.path.exists(path) and (mode != 'write' or
                                         os.path.realpath(path) == os.path.realpath(root + '/allowed_sub'))

    with acl_mocks(acl=partial_grant, accessible=os.path.realpath(root + '/allowed_sub')):
        # root 不在授权边界内，'已存在目录本身'也不能靠子目录取证放行。
        assert server.acl_denied(root, '1000', 'write') is True, \
            '父目录不在授权边界时，已存在目录本身也不得靠子目录取证放行'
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
