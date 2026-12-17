"""文件头识别格式 / 密码忽略 / 解出内容与计数（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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
