"""审计修复回归 / 分卷兜底（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# 分卷兜底：拼接全部数字分卷后重试
def _split_fallback_run7z(original):
    """模拟某些 7-Zip 构建从 .001 找不到后续分卷：首次列目录直接失败。"""
    def wrapped(args, job=None, timeout=None, capture_log=True, **kwargs):
        lowered = [str(a).lower() for a in args]
        if "l" in lowered and any(a.endswith(".001") for a in lowered):
            return 2, "ERROR: Cannot open the file as [7z] archive\nUnexpected end of archive"
        return original(args, job=job, timeout=timeout, capture_log=capture_log, **kwargs)
    return wrapped

def _test_split_fallback_list():
    with reassign(server, run7z=_split_fallback_run7z(server.run7z)):
        names = [e["Path"] for e in server.do_list(job(), {"path": ROOT + '/s.7z.001'})["entries"]]
    assert 'src/sub/pic.bin' in names, names
    return 'fallback list ok'
check("split fallback list from first volume", _test_split_fallback_list)

def _test_split_fallback_extract():
    dest = ROOT + '/out_split_fallback'
    with reassign(server, run7z=_split_fallback_run7z(server.run7z)):
        result = server.do_extract(job(), {"path": ROOT + '/s.7z.001', "dest": dest})
    with open(dest + '/src/sub/pic.bin', 'rb') as f:
        assert f.read() == open(ROOT + '/src/sub/pic.bin', 'rb').read(), 'cross-volume content mismatch'
    return 'fallback extract ok'
check("split fallback extract from first volume", _test_split_fallback_extract)

def _test_split_missing_volume():
    missing = ROOT + '/missing'
    os.makedirs(missing, exist_ok=True)
    shutil.copyfile(ROOT + '/s.7z.001', missing + '/s.7z.001')
    try:
        server.do_extract(job(), {"path": missing + '/s.7z.001', "dest": missing + '/out'})
    except ValueError as e:
        assert '分卷不完整' in str(e), str(e)
        return str(e)
    raise AssertionError('missing volume did not fail')
check("split missing volume reports clear error", _test_split_missing_volume)

def _split_into_volumes(src, stem, size):
    """把 src 按 size 切成一串 .001/.002… 分卷（纯 Python，不依赖 split 命令）。"""
    base = os.path.basename(stem)
    for name in os.listdir(os.path.dirname(stem) or "."):
        if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
            os.remove(os.path.join(os.path.dirname(stem), name))
    with open(src, "rb") as f:
        data = f.read()
    count = 0
    for off in range(0, len(data), size):
        count += 1
        with open("%s.%03d" % (stem, count), "wb") as out:
            out.write(data[off:off + size])
    return count


def _no_merge_probe(fn):
    """断言执行期间没有调用 materialize_split_archive（即没有落地中转文件）。"""
    with count_calls(server, 'materialize_split_archive') as calls:
        result = fn()
    assert not calls, "分卷被合并成临时文件: %r" % (calls,)
    return result


def _test_split_zip_direct():
    """ZIP 分卷直接读各卷解压，不再合并成临时包。"""
    n = _split_into_volumes(ROOT + '/a.zip', ROOT + '/dz.zip', 8192)
    assert n > 1, n
    dest = fresh_dir(ROOT + '/out_dz')
    result = _no_merge_probe(
        lambda: server.do_extract(job(), {"path": ROOT + '/dz.zip.001', "dest": dest}))
    assert result['files'] == 4, result
    with open(dest + '/src/sub/pic.bin', 'rb') as f:
        assert f.read() == open(ROOT + '/src/sub/pic.bin', 'rb').read()
    return '%d 卷直读' % n
check("split zip reads volumes directly", _test_split_zip_direct)


def _test_split_zip_codepage():
    """GBK 名称的 ZIP 分卷交给 7-Zip 解压并修复名称，同样不合并。"""
    n = _split_into_volumes(ROOT + '/gbk.zip', ROOT + '/dg.zip', 4096)
    assert n > 1, n
    dest = fresh_dir(ROOT + '/out_dg')
    result = _no_merge_probe(lambda: server.do_extract(
        job(), {"path": ROOT + '/dg.zip.001', "dest": dest, "filenameEncoding": "gbk"}))
    assert result.get('method') == '7zzs', result
    assert os.path.exists(os.path.join(dest, 'src', '中文 名称.txt')), os.listdir(dest)
    return '%d 卷直读' % n
check("split zip codepage path without merge", _test_split_zip_codepage)


def _test_split_zip_list():
    """列表同样能直读 ZIP 分卷（中央目录可能落在末卷）。"""
    _split_into_volumes(ROOT + '/a.zip', ROOT + '/lz.zip', 8192)
    info = _no_merge_probe(lambda: server.do_list(job(), {"path": ROOT + '/lz.zip.001'}))
    names = [e['Path'] for e in info['entries']]
    assert 'src/sub/pic.bin' in names, names
    return str(len(names))
check("split zip listing without merge", _test_split_zip_list)


def _test_split_7z_direct():
    """7z 分卷同样直读 .001，不走合并临时包。"""
    n = _split_into_volumes(ROOT + '/a.7z', ROOT + '/d7.7z', 8192)
    assert n > 1, n
    dest = new_dir(ROOT + '/out_d7')
    result = _no_merge_probe(
        lambda: server.do_extract(job(), {"path": ROOT + '/d7.7z.001', "dest": dest}))
    assert result['files'] == 4, result
    with open(dest + '/src/sub/pic.bin', 'rb') as f:
        assert f.read() == open(ROOT + '/src/sub/pic.bin', 'rb').read(), '跨卷内容不一致'
    listed = _no_merge_probe(lambda: server.do_list(job(), {"path": ROOT + '/d7.7z.001'}))
    assert any(e['Path'] == 'src/sub/pic.bin' for e in listed['entries']), listed['count']
    return '%d 卷直读' % n


check("split 7z reads volumes directly", _test_split_7z_direct)


def _test_split_missing_middle_volume():
    """缺中间卷时报「缺少第 NNN 卷」，不能笼统说只找到 001 卷。"""
    d = new_dir(ROOT + '/vol_missing_mid')
    _split_into_volumes(ROOT + '/a.zip', d + '/mid.zip', 8192)
    vols = sorted(n for n in os.listdir(d) if n.startswith('mid.zip.'))
    assert len(vols) >= 3, '前提：至少要切出 3 卷，实际 %r' % (vols,)
    os.remove(os.path.join(d, vols[1]))
    with raises(ValueError, '分卷不完整：缺少第'):
        server.do_list(job(), {'path': d + '/mid.zip.001'})
    return '缺第 %s 卷被检出' % vols[1][-3:]


check("split missing middle volume reports clear error", _test_split_missing_middle_volume)


def _test_split_zip_early_size_guard():
    """ZIP 分卷的超限确认要能在合并前弹（体积由多卷直读估算）。"""
    _split_into_volumes(ROOT + '/a.zip', ROOT + '/sz.zip', 8192)
    with reassign(server, EXTRACT_MAX_BYTES=10):
        with raises(server.SizeConfirmRequired) as box:
            server.do_extract(job(), {"path": ROOT + '/sz.zip.001',
                                      "dest": new_dir(ROOT + '/out_sz')})
        assert box[0].size_bytes > 0, '确认对象应带上预估体积'
    return '分卷直读阶段就弹出确认'
check("split zip early size confirm", _test_split_zip_early_size_guard)



def _test_compress_no_temp():
    """压缩全程不产生任何临时文件（含 tar 流式与 zstd 管道）。"""
    j = job()
    out = ROOT + '/nt.tar.gz'
    if os.path.exists(out):
        os.remove(out)
    # 专用临时目录，避免扫全系统 /tmp 被并行进程干扰。
    tmpdir = ROOT + '/nt-tmp'
    os.makedirs(tmpdir, exist_ok=True)
    with reassign(server.tempfile, tempdir=tmpdir):
        before = set(os.listdir(tmpdir))
        server.do_archive(j, {"sources": [ROOT + '/src'], "output": out, "fmt": "tar.gz"})
        after = set(os.listdir(tmpdir))
    new = {n for n in after - before if n.startswith(('.YuZip', 'YuZip-'))}
    assert not new, new
    assert not j.get('tempfiles'), j.get('tempfiles')
    return 'clean'
check('tar stream compress leaves no temp file', _test_compress_no_temp)


def _test_stream_dummy_safe():
    """-so 占位名清理绝不能删掉 /dev/null（root 下会真删设备节点）。"""
    assert server.stream_dummy() == os.devnull
    server.discard_stream_dummy(os.devnull)
    assert os.path.exists(os.devnull), "/dev/null 被删除"
    stray = ROOT + '/.YuZip-stream-test.tar'
    write_file(stray, 'x')
    server.discard_stream_dummy(stray)
    assert not os.path.exists(stray), '占位文件未清理'
    return 'safe'
check('stream dummy cleanup never removes /dev/null', _test_stream_dummy_safe)


def _fake_7z(path, body):
    """生成一个假 7-Zip 脚本并置为可执行，供超时/进度类用例复用。"""
    with open(path, 'w') as f:
        f.write('#!/bin/sh\n' + body)
    os.chmod(path, 0o755)
    return path


def _test_run7z_stall_timeout_not_walltime():
    """长任务只要还在输出就不能被墙钟超时误杀；输出间隔 0.2s、停滞阈值 3s（15 倍）留足余量，避免读线程被饿到误报。"""
    fake = _fake_7z(ROOT + '/fake7z-progress.sh',
                    'for i in $(seq 1 20); do printf "\\r%3d%%\\b\\b\\b\\b\\b" '
                    '"$((i*5))"; sleep 0.2; done\nprintf "Everything is Ok\\n"\n')
    with reassign(server, SEVENZ=fake, RUN7Z_TIMEOUT=3):
        j = job()
        rc, _out = server.run7z(['a', '-t7z', '--', ROOT + '/stall.7z', ROOT + '/src'], job=j)
        assert rc == 0, '长任务被墙钟超时误杀'
        assert j['progress'] > 0, '压缩阶段没有进度输出'
    return 'survived'


def _test_run7z_silent_process_still_killed():
    """真正卡死（完全无输出）的进程仍要被停滞超时终止。"""
    fake = _fake_7z(ROOT + '/fake7z-silent.sh', 'sleep 30\n')
    with reassign(server, SEVENZ=fake, RUN7Z_TIMEOUT=2):
        try:
            server.run7z(['a', '-t7z', '--', ROOT + '/silent.7z', ROOT + '/src'], job=job())
        except RuntimeError as exc:
            assert '停滞超时' in str(exc), str(exc)
        else:
            raise AssertionError('静默进程未被超时终止')
    return 'killed'
check('long run7z is not killed by wall-clock timeout', _test_run7z_stall_timeout_not_walltime)
check('silent run7z still hits stall timeout', _test_run7z_silent_process_still_killed)


def _test_tar_pipeline_progress_streams_live():
    """tar 流压缩管道进度须实时刷新，不能因文本流缓冲拖到进程退出才更新。"""
    fake = _fake_7z(ROOT + '/fake7z-pipe.sh',
        'for a in "$@"; do\n'
        '  if [ "$a" = "-so" ]; then printf tarbytes; exit 0; fi\n'
        'done\n'
        'out=""\n'
        'for a in "$@"; do out="$a"; done\n'
        'printf "  0%%\\b\\b\\b\\b  50%%\\b\\b\\b\\b 100%%\\n"\n'
        'sleep 0.6\n'
        'printf x > "$out"\n')
    out = ROOT + '/pipe-progress.tar.gz'
    try:
        os.unlink(out)
    except OSError:
        pass
    j = job()
    result = {}
    import threading, time

    def run():
        result['r'] = server.do_archive(j, {'sources': [ROOT + '/src/a.txt'], 'output': out,
                                            'fmt': 'tar.gz', 'level': 1})

    with reassign(server, SEVENZ=fake):
        th = threading.Thread(target=run)
        th.start()
        live = False
        deadline = time.time() + 1.5
        while time.time() < deadline and th.is_alive():
            if j.get('progress', 0) >= 50:
                live = True
                break
            time.sleep(0.01)
        th.join(timeout=3)
        assert result.get('r') and not th.is_alive(), 'do_archive 线程未结束'
        assert live, '压缩管道进度未在进程结束前更新: progress=%r' % j.get('progress')
    return 'tar 管道实时进度'
check('tar pipeline progress streams live', _test_tar_pipeline_progress_streams_live)


def _test_split_zip_rejects_unsafe_members():
    """分卷 ZIP 的成员路径校验不能因直读而失效（绝对路径 / ../ 必须拒绝）。"""
    import zipfile as _zf_mod
    bad = ROOT + '/evil.zip'
    with _zf_mod.ZipFile(bad, 'w') as zf:
        zf.writestr('../../escape.txt', 'x')
        zf.writestr('/abs.txt', 'y')
    _split_into_volumes(bad, ROOT + '/evilz.zip', 10)
    try:
        server.do_extract(job(), {'path': ROOT + '/evilz.zip.001',
                                  'dest': fresh_dir(ROOT + '/o_evil')})
    except Exception as exc:
        msg = str(exc)
        assert '不安全' in msg or '拒绝' in msg, msg
    else:
        raise AssertionError('不安全的成员未被拒绝')
    assert not os.path.exists(os.path.join(ROOT, 'escape.txt'))
    # 归档已整体拒绝，不再扫 ROOT 父目录找 abs.txt：既越界又会被同目录其他文件误报。
    return 'rejected'
check('split zip rejects unsafe member paths', _test_split_zip_rejects_unsafe_members)
