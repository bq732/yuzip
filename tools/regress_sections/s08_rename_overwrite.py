"""自动重命名 / 压缩覆盖（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# 自动重命名：另存为「名字_1」
def _test_unique_target_naming():
    """改名规则与 7-Zip 一致：序号插在最后一个扩展名之前。"""
    d = fresh_dir(ROOT + '/uniq')
    os.makedirs(d)
    write_files([(os.path.join(d, name), 'x')
                 for name in ('a.txt', 'a_1.txt', 'a.tar.gz', 'README', '.gitignore')])
    def renamed(rel):
        cand, _note = server._resolve_out_conflict(d + '/' + rel, False, True)
        server._release_claim(os.path.realpath(cand))
        return cand
    assert renamed('a.txt').endswith('/a_2.txt')
    assert renamed('a.tar.gz').endswith('/a.tar_1.gz')
    assert renamed('README').endswith('/README_1')
    assert renamed('.gitignore').endswith('/.gitignore_1')
    assert renamed('不存在.txt').endswith('/不存在.txt')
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
