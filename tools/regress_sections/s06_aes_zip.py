"""AES ZIP 构造与解压（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

AES_SALT = bytes.fromhex('0ec4af175245330f51a7c65b609daf65')


def _compress_for_method(plain, method):
    import zlib, bz2, zipfile
    if method == 8:
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        return co.compress(plain) + co.flush()
    if method == 12:
        co = bz2.BZ2Compressor(9)
        return co.compress(plain) + co.flush()
    if method == 14:
        co = zipfile.LZMACompressor()
        return co.compress(plain) + co.flush()
    raise NotImplementedError(method)


def build_aes_zip(path, name, plain, pw, pw_enc='utf-8', corrupt_mac=False,
                  aes_version=1, crc_in_header=True, stored=False):
    """手工构造单条目 WinZip AES 包；corrupt_mac 写全零 HMAC 验校验失败不污染目标；aes_version=2+crc_in_header 复现 AE-2 却写真实 CRC 的非规范包。"""
    import struct, hashlib, hmac, zlib
    derived = hashlib.pbkdf2_hmac('sha1', pw.encode(pw_enc), AES_SALT, 1000, 66)
    key, mac, ver = derived[:32], derived[32:64], derived[64:66]
    if stored:
        method = 0
        plain_payload = plain
    else:
        method = 8
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        plain_payload = co.compress(plain) + co.flush()
    # 包内是 AES-CTR 密文（加解密同一操作），HMAC 覆盖这份密文字节。
    enc_ct = server._aes_ctr_le(key, plain_payload)
    if corrupt_mac:
        auth = b'\x00' * 10
    else:
        auth = hmac.new(mac, enc_ct, hashlib.sha1).digest()[:10]
    data = AES_SALT + ver + enc_ct + auth
    nameb = name.encode('utf-8')
    aesextra = struct.pack('<HHH2sBH', 0x9901, 7, aes_version, b'AE', 3, method)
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


def _build_aes_zip_multi(path, entries, pw, pw_enc='utf-8'):
    """手工构造多条目 WinZip AES 包，用于验证多成员并行解压。"""
    import struct, hashlib, hmac, zlib
    parts, cds, offset = [], [], 0
    for name, plain in entries:
        derived = hashlib.pbkdf2_hmac('sha1', pw.encode(pw_enc), AES_SALT, 1000, 66)
        key, mac, ver = derived[:32], derived[32:64], derived[64:66]
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        enc_ct = server._aes_ctr_le(key, co.compress(plain) + co.flush())
        auth = hmac.new(mac, enc_ct, hashlib.sha1).digest()[:10]
        data = AES_SALT + ver + enc_ct + auth
        nameb = name.encode('utf-8')
        aesextra = struct.pack('<HHH2sBH', 0x9901, 7, 1, b'AE', 3, 8)
        crc = zlib.crc32(plain) & 0xffffffff
        lfh = struct.pack('<4s5H3L2H', b'PK\x03\x04', 20, 0x9, 99, 0, 0,
                          crc, len(data), len(plain), len(nameb), len(aesextra)) + nameb + aesextra + data
        cd = struct.pack('<4s6H3L5H2L', b'PK\x01\x02', 20, 20, 0x9, 99, 0, 0,
                         crc, len(data), len(plain), len(nameb), len(aesextra),
                         0, 0, 0, 0, offset) + nameb + aesextra
        parts.append(lfh)
        cds.append(cd)
        offset += len(lfh)
    body = b''.join(parts)
    cd = b''.join(cds)
    eocd = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, len(entries), len(entries),
                       len(cd), len(body), 0)
    return write_file(path, body + cd + eocd, 'wb')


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


def _test_aes_sets_extracting_stage():
    """AES ZIP 开始解成员前应切换到「正在解压」，不能一直停留在「正在检查压缩包」。"""
    j = job()
    seen = []
    orig = server._run_zip_concurrent

    def spy(job_obj, *args, **kwargs):
        seen.append(job_obj.get("stage"))
        return orig(job_obj, *args, **kwargs)

    with reassign(server, _run_zip_concurrent=spy):
        server.do_extract(j, {'path': ROOT + '/aes-gbk.zip',
                              'dest': new_dir(ROOT + '/aes-stage'),
                              'password': '上老王论坛当老王',
                              'passwordEncoding': 'gbk', 'overwrite': True})
    assert seen and seen[0] == '正在解压', seen
    # 只做校验时（do_test_archive）不应把阶段改成「正在解压」。
    j2 = job()
    server.extract_zip_aes(j2, ROOT + '/aes-gbk.zip', None, '上老王论坛当老王', 'gbk',
                           verify_only=True)
    assert j2.get('stage') != '正在解压', j2.get('stage')
    return 'AES 解压阶段切换正常'
check('AES extract enters extracting stage', _test_aes_sets_extracting_stage)

def _test_parallel_zip_extract():
    """多成员 ZIP 并行解压（codepage 与 AES 两条路径）结果与单线程一致。"""
    for threads in (1, 4):
        dest = new_dir(ROOT + '/par_gbk_%d' % threads)
        j = job()
        r = server.do_extract(j, {'path': ROOT + '/gbk.zip', 'dest': dest, 'threads': threads})
        files = {}
        for root, _dirs, names in os.walk(r['dest']):
            for n in names:
                p = os.path.join(root, n)
                files[os.path.relpath(p, r['dest'])] = open(p, 'rb').read()
        if threads == 1:
            base_files, base_count = files, r['files']
        else:
            assert files == base_files and r['files'] == base_count, '并行解压结果不一致'
    entries = [('a%d.txt' % i, ('secret %d\n' % i).encode()) for i in range(5)]
    zp = ROOT + '/par_aes.zip'
    _build_aes_zip_multi(zp, entries, '测试密码', 'gbk')
    for threads in (1, 4):
        dest = new_dir(ROOT + '/par_aes_%d' % threads)
        r = server.do_extract(job(), {'path': zp, 'dest': dest, 'password': '测试密码',
                                      'passwordEncoding': 'gbk', 'threads': threads,
                                      'overwrite': True})
        assert r['files'] == 5, r
        assert sorted(os.listdir(r['dest'])) == sorted(e[0] for e in entries), r
        for name, plain in entries:
            assert open(os.path.join(r['dest'], name), 'rb').read() == plain, name
    return '并行解压结果与单线程一致'


check('parallel zip extraction', _test_parallel_zip_extract)

def _test_aes_stored_parallel():
    """AES 存储成员（无压缩）大文件在 1/3 线程下分块并行解密，结果与单线程一致。"""
    pw = 'pw1234'
    plain = (bytes(range(256)) * ((5 * 1024 * 1024 + 7) // 256 + 1))[:5 * 1024 * 1024 + 7]
    zpath = build_aes_zip(ROOT + '/aes-stored.zip', 'big.bin', plain, pw, stored=True)
    for threads in (1, 3):
        dest = new_dir(ROOT + '/aes-stored-%d' % threads)
        r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                      'threads': threads, 'overwrite': True})
        assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
        assert open(os.path.join(r['dest'], 'big.bin'), 'rb').read() == plain, threads
    return 'AES 存储成员分块并行解密正确'


check('AES stored member parallel decryption', _test_aes_stored_parallel)


def _test_aes_large_deflate_native():
    """大于内存阈值（走 Rust 原生内核）的 AES deflate 成员正确解压。"""
    pw = 'pw-large-deflate'
    plain = (bytes(range(256)) * (5 * 1024 * 1024 // 256 + 1))[:5 * 1024 * 1024 + 777]
    zpath = build_aes_zip(ROOT + '/aes-large-deflate.zip', 'large.txt', plain, pw)
    dest = new_dir(ROOT + '/aes-large-deflate-out')
    r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                  'threads': 3, 'overwrite': True})
    assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
    assert open(os.path.join(r['dest'], 'large.txt'), 'rb').read() == plain
    return 'Rust 内核大文件 AES deflate 正确'


check('AES large deflate via native kernel', _test_aes_large_deflate_native)


def _test_aes_large_corrupt_cleans_temp():
    """走 Rust 内核的大文件 HMAC 失败时清理临时文件且不落目标。"""
    pw = 'pw-large-corrupt'
    plain = (bytes(range(256)) * (5 * 1024 * 1024 // 256 + 1))[:5 * 1024 * 1024 + 13]
    zpath = build_aes_zip(ROOT + '/aes-large-corrupt.zip', 'bad.bin', plain, pw,
                          corrupt_mac=True, stored=True)
    dest = new_dir(ROOT + '/aes-large-corrupt-out')
    with raises(Exception, '密码错误或压缩包已损坏'):
        server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                  'threads': 3, 'overwrite': True})
    leftovers = [os.path.join(r, n) for r, _ds, fs in os.walk(os.fsencode(dest)) for n in fs]
    assert not leftovers, leftovers
    return 'Rust 内核大文件 HMAC 失败清理临时文件'


check('AES large corrupt via native kernel', _test_aes_large_corrupt_cleans_temp)


def _test_aes_split_volumes_native():
    """分卷 AES ZIP（.001/.002/.003）由 Rust 多卷读取器直接解压，无需合并临时大包。"""
    pw = 'pw-split-aes'
    plain = (bytes(range(256)) * (5 * 1024 * 1024 // 256 + 1))[:5 * 1024 * 1024 + 99]
    src = build_aes_zip(ROOT + '/aes-split-src.zip', 'split.bin', plain, pw, stored=True)
    data = open(src, 'rb').read()
    chunks = [data[:2_000_000], data[2_000_000:4_000_000], data[4_000_000:]]
    parts = [ROOT + '/aes-split.zip.%03d' % (i + 1) for i in range(len(chunks))]
    for path, blob in zip(parts, chunks):
        write_file(path, blob, 'wb')
    dest = new_dir(ROOT + '/aes-split-out')
    r = server.do_extract(job(), {'path': parts[0], 'dest': dest, 'password': pw,
                                  'threads': 3, 'overwrite': True})
    assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
    assert open(os.path.join(r['dest'], 'split.bin'), 'rb').read() == plain
    return '分卷 AES ZIP 多卷读取正确'


check('AES split volumes via native kernel', _test_aes_split_volumes_native)


def _test_mixed_aes_plain_members():
    """同一 ZIP 同时含 AES 加密成员与普通成员（stored/bzip2/LZMA），两条成员路径都由 Rust 原生内核解出。"""
    import struct, hashlib, hmac, zlib
    pw = 'pw-mixed'
    salt = AES_SALT
    derived = hashlib.pbkdf2_hmac('sha1', pw.encode(), salt, 1000, 66)
    key, mac, ver = derived[:32], derived[32:64], derived[64:66]
    enc_plain = (b'encrypted-member-' * 4000)
    plain_plain = (b'plain-member-' * 4000)
    plain_bz = (b'bzip2-plain-member-' * 2000)
    plain_lz = (b'lzma-plain-member-' * 2000)
    enc_payload = server._aes_ctr_le(key, enc_plain)
    auth = hmac.new(mac, enc_payload, hashlib.sha1).digest()[:10]
    enc_data = salt + ver + enc_payload + auth
    enc_extra = struct.pack('<HHH2sBH', 0x9901, 7, 1, b'AE', 3, 0)
    entries = [
        # name, plain, data, extra, flags, method
        (b'encrypted.bin', enc_plain, enc_data, enc_extra, 0x9, 99),
        (b'plain.bin', plain_plain, plain_plain, b'', 0, 0),
        (b'plain-bz.bin', plain_bz, _compress_for_method(plain_bz, 12), b'', 0, 12),
        (b'plain-lz.bin', plain_lz, _compress_for_method(plain_lz, 14), b'', 0, 14),
    ]
    lfh_parts, cd_parts = [], []
    offset = 0
    for name, plain, data, extra, flags, method in entries:
        crc = zlib.crc32(plain) & 0xffffffff
        usize = len(plain)
        lfh = struct.pack('<4s5H3L2H', b'PK\x03\x04', 20, flags, method, 0, 0,
                          crc, len(data), usize, len(name), len(extra)) + name + extra + data
        cd = struct.pack('<4s6H3L5H2L', b'PK\x01\x02', 20, 20, flags, method, 0, 0,
                         crc, len(data), usize, len(name), len(extra), 0, 0, 0, 0, offset) + name + extra
        lfh_parts.append(lfh); cd_parts.append(cd); offset += len(lfh)
    cd_blob = b''.join(cd_parts)
    eocd = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, len(entries), len(entries),
                       len(cd_blob), offset, 0)
    zpath = ROOT + '/mixed-aes-plain.zip'
    write_file(zpath, b''.join(lfh_parts) + cd_blob + eocd, 'wb')
    dest = new_dir(ROOT + '/mixed-aes-plain-out')
    r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                  'overwrite': True, 'threads': 3})
    assert r['files'] == 4 and r['method'] == 'zipfile-aes', r
    for name, plain in ((b'encrypted.bin', enc_plain), (b'plain.bin', plain_plain),
                        (b'plain-bz.bin', plain_bz), (b'plain-lz.bin', plain_lz)):
        assert open(os.path.join(r['dest'], name.decode()), 'rb').read() == plain, name
    return '混合 AES/普通 stored/bzip2/LZMA 成员均由原生内核正确解出'


check('mixed AES and plain ZIP members via native kernel', _test_mixed_aes_plain_members)


def _test_native_aes_loaded_when_configured():
    """配置了原生 AES 库时确认确实加载，避免 CI 静默回退 Python 实现。"""
    if os.environ.get('YUZIP_AES_LIB'):
        from yuzip_server import extract as _extract_mod
        assert _extract_mod._native_aes_lib() is not None, 'YUZIP_AES_LIB 已配置但原生库未加载'
        return '原生 AES 库已加载'
    return '未配置 YUZIP_AES_LIB，使用 Python 回退路径'


check('native AES library status', _test_native_aes_loaded_when_configured)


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


def _test_zip64_writer():
    """ZIP64：触限时写 64 位大小/偏移/EOCD64；65536 项与 AES 均能被 Python/7-Zip 读。"""
    import io, struct, zipfile
    src = write_file(ROOT + '/z64-src.txt', b'zip64-payload' * 100)
    # 强制小文件走 ZIP64 本地头（编码写入器与 AES 写入器）。
    with reassign(server, _LOCAL_ZIP64_THRESHOLD=1):
        p1 = ROOT + '/z64-codec.zip'
        server.zip_archive_with_codec(job(), [src], p1, 'utf-8', level=1)
        p2 = ROOT + '/z64-aes.zip'
        server.zip_archive_aes(job(), [src], p2, 'pw-z64', 'utf-8', level=1)
    for p, pw in ((p1, None), (p2, 'pw-z64')):
        with open(p, 'rb') as fh:
            head = fh.read(30)
        assert struct.unpack_from('<H', head, 4)[0] == 45, 'ZIP64 本地头版本应 45'
        assert struct.unpack_from('<LL', head, 18) == (0xFFFFFFFF, 0xFFFFFFFF), 'ZIP64 本地头大小字段应为哨兵'
        with zipfile.ZipFile(p) as zf:
            assert zf.infolist()[0].file_size == os.path.getsize(src)
        if pw:
            r = subprocess.run([server.SEVENZ, 't', '-bso0', '-bsp0', '-p' + pw, p],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert r.returncode == 0, '7-Zip 无法读 ZIP64 AES 包'
    # 65536 项触发 ZIP64 EOCD 与 locator。
    p3 = ROOT + '/z64-count.zip'
    server.zip_archive_with_codec(job(), [src] * 65536, p3, 'utf-8', level=1)
    with open(p3, 'rb') as fh:
        blob = fh.read()
    assert b'PK\x06\x06' in blob and b'PK\x06\x07' in blob, '缺 ZIP64 EOCD/locator'
    with zipfile.ZipFile(p3) as zf:
        assert len(zf.infolist()) == 65536
        assert zf.read(zf.infolist()[-1]) == open(src, 'rb').read()
    # 65536 项归档的 ZIP64 EOCD 字段与末尾 EOCD 哨兵须真实一致。
    z64_pos = blob.rfind(b'PK\x06\x06')
    assert z64_pos >= 0 and blob[z64_pos + 4:z64_pos + 12] == struct.pack('<Q', 44), 'ZIP64 EOCD 长度错误'
    _sig, _sz, _vm, _vn, _d0, _d1, _here, _total, _cdsz, _cdoff = struct.unpack_from(
        '<4sQ2H2L4Q', blob, z64_pos)
    assert _here == 65536 and _total == 65536, (_here, _total)
    assert blob[z64_pos + 56:z64_pos + 60] == b'PK\x06\x07', '缺 ZIP64 locator'
    eocd_pos = blob.rfind(b'PK\x05\x06')
    assert eocd_pos >= 0 and struct.unpack_from('<H', blob, eocd_pos + 10)[0] == 0xFFFF, \
        'EOCD 计数应为 0xFFFF 哨兵'
    assert _cdoff + _cdsz <= z64_pos, 'ZIP64 EOCD 中央目录偏移/大小越界'
    return 'ZIP64 本地头/EOCD/中央目录字段与 65536 项均正确'


check('ZIP64 writer', _test_zip64_writer)


def _build_aes_zip_method(path, name, plain, pw, method, pw_enc='utf-8'):
    """手工构造指定实际压缩方式（deflate/bzip2/LZMA）的 WinZip AES 归档。"""
    import struct, hashlib, hmac, zlib
    derived = hashlib.pbkdf2_hmac('sha1', pw.encode(pw_enc), AES_SALT, 1000, 66)
    key, mac, ver = derived[:32], derived[32:64], derived[64:66]
    payload = _compress_for_method(plain, method)
    enc_ct = server._aes_ctr_le(key, payload)
    auth = hmac.new(mac, enc_ct, hashlib.sha1).digest()[:10]
    data = AES_SALT + ver + enc_ct + auth
    nameb = name.encode('utf-8')
    aesextra = struct.pack('<HHH2sBH', 0x9901, 7, 1, b'AE', 3, method)
    crc = zlib.crc32(plain) & 0xffffffff
    lfh = struct.pack('<4s5H3L2H', b'PK\x03\x04', 20, 0x9, 99, 0, 0,
                      crc, len(data), len(plain), len(nameb), len(aesextra)) + nameb + aesextra + data
    cd = struct.pack('<4s6H3L5H2L', b'PK\x01\x02', 20, 20, 0x9, 99, 0, 0,
                     crc, len(data), len(plain), len(nameb), len(aesextra),
                     0, 0, 0, 0, 0) + nameb + aesextra
    eocd = struct.pack('<4s4H2LH', b'PK\x05\x06', 0, 0, 1, 1, len(cd), len(lfh), 0)
    return write_file(path, lfh + cd + eocd, 'wb')


def _test_aes_rare_methods_native():
    """AES ZIP 的罕见压缩方式（bzip2/LZMA）同样由 Rust 内核解压。"""
    pw = 'pw-rare'
    plain = (b'rare-method-payload-' * 4096) + bytes(range(256))
    for method, tag in ((12, 'bzip2'), (14, 'lzma')):
        zpath = _build_aes_zip_method(ROOT + '/aes-rare-%s.zip' % tag,
                                      'rare/%s.txt' % tag, plain, pw, method)
        dest = new_dir(ROOT + '/aes-rare-%s-out' % tag)
        r = server.do_extract(job(), {'path': zpath, 'dest': dest, 'password': pw,
                                      'overwrite': True})
        assert r['files'] == 1 and r['method'] == 'zipfile-aes', r
        got = open(os.path.join(r['dest'], '%s.txt' % tag), 'rb').read()
        assert got == plain, tag
    return 'AES bzip2/LZMA 成员由原生内核正确解出'


check('AES rare methods via native kernel', _test_aes_rare_methods_native)


def _test_plain_rare_zip_via_7z():
    """普通 ZIP 的 bzip2/LZMA 成员交给 7-Zip（成熟内核优先），不占用自研内核。"""
    import zipfile
    for method, tag in ((zipfile.ZIP_BZIP2, 'bzip2'), (zipfile.ZIP_LZMA, 'lzma')):
        zpath = ROOT + '/plain-rare-%s.zip' % tag
        plain = (b'plain-rare-' * 3000) + bytes(range(256))
        with zipfile.ZipFile(zpath, 'w', method) as zf:
            zf.writestr('rare/%s.txt' % tag, plain)
        dest = new_dir(ROOT + '/plain-rare-%s-out' % tag)
        r = server.do_extract(job(), {'path': zpath, 'dest': dest})
        assert r.get('method') == '7zzs', r
        got = open(os.path.join(r['dest'], '%s.txt' % tag), 'rb').read()
        assert got == plain, tag
    return '普通 ZIP 罕见压缩方式由 7-Zip 解压'


check('plain rare zip methods via 7z', _test_plain_rare_zip_via_7z)

class _RecJob(dict):
    """记录每次 progress 写入的任务字典，用于验证字节级进度不是只在结束时跳到 99。"""
    def __init__(self, base):
        super().__init__(base)
        self.progress_history = []

    def __setitem__(self, key, value):
        if key == "progress":
            self.progress_history.append(value)
        super().__setitem__(key, value)


def _test_aes_archive_stage_and_progress():
    """压缩任务应有「正在压缩」阶段，ZIP 写入大文件时进度应随读取字节推进。"""
    src = ROOT + '/aes-big-src.bin'
    write_file(src, os.urandom(3 * 1024 * 1024 + 19), 'wb')
    out = ROOT + '/aes-big-out.zip'
    try:
        os.unlink(out)
    except OSError:
        pass
    j = _RecJob(job())
    r = server.do_archive(j, {'sources': [src], 'output': out, 'fmt': 'zip',
                              'password': 'pw-progress', 'level': 1})
    assert r.get('method') == 'raw-zip-aes(deflate)', r
    assert j.get('stage') == '正在压缩', j.get('stage')
    mids = [p for p in j.progress_history if 1 <= p <= 98]
    assert mids, j.progress_history
    return 'archive stage + byte progress'
check('AES archive stage and byte progress', _test_aes_archive_stage_and_progress)


def _test_aes_extract_byte_progress():
    """单成员大文件 AES 解压应按已解出字节更新进度，而不是完成前一直 0%。"""
    plain = os.urandom(3 * 1024 * 1024 + 17)
    zpath = build_aes_zip(ROOT + '/aes-progress.zip', 'progress.bin', plain, 'pw-progress',
                          stored=True)
    j = _RecJob(job())
    r = server.do_extract(j, {'path': zpath, 'dest': new_dir(ROOT + '/aes-progress-out'),
                              'password': 'pw-progress', 'overwrite': True})
    assert r['files'] == 1, r
    mids = [p for p in j.progress_history if 1 <= p <= 98]
    assert mids, j.progress_history
    assert int(j.progress_history[-1]) == 99, j.progress_history[-3:]
    return 'extract byte progress'
check('AES extract reports byte progress', _test_aes_extract_byte_progress)
