"""tar 流链接与体积防护 / 进度 / 体积确认 / 取消 / 清理（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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
    """3 万成员的大包列表需在数秒内返回（防 O(n²) 退化）。"""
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
    assert cost < 10, '3 万成员列表耗时 %.1fs，疑似严重退化' % cost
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


def _test_cleanup_only_archive_members():
    """失败清理只丢弃暂存目录：半成品与旧目录隔离，既有目标文件保持原样。"""
    root = new_dir(ROOT + '/stage_discard')
    stage = tempfile.mkdtemp(prefix='.yuzip-stage-', dir=root)
    write_file(stage + '/a.txt', 'partial')
    os.makedirs(stage + '/sub', exist_ok=True)
    write_file(stage + '/sub/new.txt', 'partial')
    keep = root + '/KEEP.txt'
    write_file(keep, 'KEEP\n')
    j = job()
    j['_stage_dir'] = stage
    server._discard_job_stage(j)
    assert not os.path.exists(stage), '暂存目录未删除'
    assert '_stage_dir' not in j, '任务仍登记暂存目录'
    assert open(keep).read() == 'KEEP\n', '既有文件被误删或改动'
    return '失败只丢弃暂存目录，既有文件保持原样'


check('cleanup only removes archive members', _test_cleanup_only_archive_members)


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
