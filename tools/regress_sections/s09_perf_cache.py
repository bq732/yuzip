"""性能优化回归（前缀缓存 / 并发配置）（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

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
