"""格式缓存 / AES XOR / 日志 / 页码 / LRU / 任务参数（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

def _test_format_cache():
    """detect_format 按 (大小, mtime) 缓存嗅探结果，文件变化后自动失效。"""
    p = ROOT + '/a.zip'
    server._FORMAT_CACHE.clear()
    with count_calls(server, '_detect_format_uncached') as calls:
        assert server.detect_format(p) == 'zip'
        assert server.detect_format(p) == 'zip'
        assert len(calls) == 1, '重复调用应命中缓存，实际调用次数 %d' % len(calls)
        bump_mtime(p)
        assert server.detect_format(p) == 'zip'
        assert len(calls) == 2, '文件变化后应重新嗅探，实际调用次数 %d' % len(calls)
    server._FORMAT_CACHE.clear()
    return '格式嗅探缓存命中与失效正常'
check('format sniff cache', _test_format_cache)

def _test_aes_xor_equivalence():
    """AES CTR 解密结果与逐字节 XOR 一致；分块续解与一次性解密结果一致。"""
    key = os.urandom(32)
    # 数据跨两个密钥流分块，验证残留密钥流续用。
    data = os.urandom(server._AES_CTR.CHUNK_BLOCKS * 16 + 13)
    one = server._AES_CTR(key).decrypt(data)
    assert len(one) == len(data), '解密输出长度不一致'
    ctr2 = server._AES_CTR(key)
    got = b"".join(ctr2.decrypt(data[i:i + 77777]) for i in range(0, len(data), 77777))
    assert got == one, '分块续解与一次性解密结果不一致'
    # 独立实现的逐字节 XOR 作为金标准
    ctr3 = server._AES_CTR(key)
    expected = bytes(a ^ b for a, b in zip(data, ctr3.decrypt(b'\x00' * len(data))))
    assert one == expected, '大整数异或与逐字节 XOR 结果不一致'
    return 'AES CTR 跨块续解与大整数异或结果等价'
check('aes ctr xor equivalence', _test_aes_xor_equivalence)

def _test_log_deque_bounded():
    """日志用 deque(maxlen=300) 超量丢最旧；须走服务端 new_job 而非测试 job() 夹具，否则服务端改成普通 list 时本用例仍通过。"""
    jid = server.new_job('extract', title='log-deque-probe')
    try:
        j = server.JOBS[jid]
        log = j['log']
        assert isinstance(log, collections.deque) and log.maxlen == 300, \
            (type(log).__name__, getattr(log, 'maxlen', None))
        for i in range(500):
            log.append('line %d' % i)
        assert len(log) == 300 and log[0] == 'line 200', 'deque 未正确限长'
    finally:
        server.JOBS.pop(jid, None)
    return '服务端 new_job 的任务日志自动限长 300 行'
check('task log deque bounded', _test_log_deque_bounded)

def _test_codepage_candidates():
    """编码候选包含 gb18030；pick_codepage 对常见 GBK 名称给出合理结果。"""
    assert 'gb18030' in server.CODEPAGES
    names = [n.encode('gbk').decode('cp437') for n in ['中文文档', '测试报告', '资料汇总']]
    got = server.pick_codepage(names)
    assert got in ('gbk', 'gb18030'), '期望 gbk/gb18030，实际 %r' % got
    return '编码候选含 gb18030，pick_codepage 判定 %s' % got
check('codepage candidates', _test_codepage_candidates)


def _test_codepage_verdict_cache():
    """ZIP 代码页判定按 (路径,大小,mtime) 缓存：同一文件不重复全量扫中央目录。"""
    import time
    # 用项目自己的 GBK 写入器造非 UTF-8 ZIP（zipfile 会自动置 UTF-8 标志）。
    zp = ROOT + '/cp-cache.zip'
    server.do_archive(job(), {"sources": [ROOT + '/src'], "output": zp,
                              "fmt": "zip", "archiveCodepage": "gbk"})
    calls = []
    orig = server._zip_needs_codepage_uncached
    def counting(path):
        calls.append(path)
        return orig(path)
    import collections
    with reassign(server, _zip_needs_codepage_uncached=counting,
                  _CODEPAGE_CACHE=collections.OrderedDict()):
        assert server.zip_needs_codepage(zp) is True
        assert server.zip_needs_codepage(zp) is True
        assert len(calls) == 1, '同一 ZIP 的两次判定应复用缓存，实际扫描 %d 次' % len(calls)
        # 文件 mtime 变化后缓存键失效，应重新扫描。
        os.utime(zp, (time.time() + 5, time.time() + 5))
        assert server.zip_needs_codepage(zp) is True
        assert len(calls) == 2, 'mtime 变化后应重扫，实际累计 %d 次' % len(calls)
    return 'ZIP 代码页判定按 stat 键缓存并在文件变化后失效'

check('codepage verdict cache', _test_codepage_verdict_cache)


def _test_lru_cache_eviction():
    """缓存超限后淘汰最久未用项：热点条目被反复命中不会被误删。"""
    import collections
    c = collections.OrderedDict()
    for i in range(5):
        server._lru_put(c, i, 'v%d' % i, 3)
    # 装入 0-4 后应只剩 2,3,4（0/1 被淘汰）。
    assert list(c) == [2, 3, 4], list(c)
    # 命中 2 移到末尾，再插入 5 应淘汰 3 而非热点 2。
    found, val = server._lru_get(c, 2)
    assert found and val == 'v2'
    server._lru_put(c, 5, 'v5', 3)
    assert list(c) == [4, 2, 5], list(c)
    # 已淘汰的 3 应查不到。
    found, _ = server._lru_get(c, 3)
    assert not found
    return '缓存为 true LRU：move_to_end 命中、超限淘汰最久未用项'

check('lru cache eviction', _test_lru_cache_eviction)


def _test_job_params_password_sealed():
    """job["params"] 里密码以密文封存，确认重提时能还原出明文。"""
    params = {"path": "/tmp/x.zip", "password": "s3cret", "dest": "/tmp/out"}
    sealed = server._seal_job_params(params)
    assert sealed is not None and sealed["password"] != "s3cret", '密码未封存'
    assert sealed.get("_sealedPassword") is True
    assert sealed["path"] == "/tmp/x.zip" and sealed["dest"] == "/tmp/out", '非密码字段应原样保留'
    restored = server._unseal_job_params(sealed)
    assert restored["password"] == "s3cret", '确认重提应还原明文密码'
    assert "_sealedPassword" not in restored
    # job_view 绝不能泄露 params / 密码。
    jid = server.new_job("extract", uid=1000, params=params)
    view = server.job_view(jid, uid=1000)
    assert view is not None and "params" not in view and "password" not in view
    assert server.JOBS[jid]["params"]["password"] != "s3cret", 'job 内不应有明文密码'
    # 无密码参数封存/还原保持等价。
    plain = {"path": "/tmp/y.zip"}
    assert server._unseal_job_params(server._seal_job_params(plain)) == plain
    return 'job params 密码封存为密文，确认重提还原，job_view 不泄露'

check('job params password sealed', _test_job_params_password_sealed)
