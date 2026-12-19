"""后缀兜底 / 残留清扫 / 日志轮转 / 槽位与线程（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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


def _test_auto_thread_count():
    """自动线程数：至少 1、优先留一个核、上限 4，并同步到 ZIP/AES 自动并发。"""
    extract = server._OWNERS['_auto_threads']
    cases = {1: 1, 2: 1, 3: 2, 4: 3, 5: 4, 8: 4, 64: 4}
    for cores, expected in cases.items():
        with reassign(extract._yz_core, cpu_count=lambda c=cores: c):
            assert server._auto_threads() == expected, (cores, server._auto_threads())
            assert server._zip_worker_count(0, 99) == expected, cores
            assert server._zip_worker_count(0, 1) == 1, cores
            assert extract._aes_worker_count(0, 8 * 1024 * 1024) == expected, cores
    with reassign(extract._yz_core, cpu_count=lambda: 8):
        assert server._zip_worker_count(3, 99) == 3
        assert extract._aes_worker_count(3, 8 * 1024 * 1024) == 3
        assert extract._aes_worker_count(0, 1024) == 1
    return '自动线程数按 CPU-1 且上限 4 计算'


check('auto thread count', _test_auto_thread_count)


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


def _test_heavy_limit():
    """heavy 上限按可用内存预算收缩，最低保留 1 个；取不到内存时只用配置值。"""
    with reassign(server, get_parallel=lambda: 4, available_mb=lambda: None):
        assert server.heavy_limit() == 4
        server.available_mb = lambda: server.HEAVY_TASK_MB * 2 + 1
        assert server.heavy_limit() == 2
        server.available_mb = lambda: 1
        assert server.heavy_limit() == 1
    return 'heavy 并行上限按内存预算正确收缩'


check('heavy limit shrink', _test_heavy_limit)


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
