"""伪装 RAR / 格式能力 / 非法密码组合（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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
