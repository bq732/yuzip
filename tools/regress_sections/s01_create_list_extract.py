"""创建 / 列表 / 解压基础（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *
from regresslib import _orig_which

# 创建
def make_archive(name, out, sources=None, **params):
    """创建类用例：既跑通 do_archive，又断言真实产物存在且非空（分卷查首卷）。"""
    def run():
        server.do_archive(job(), dict(sources=sources or [ROOT+'/src'], output=out, **params))
        vol = params.get("volume")
        p = out + ".001" if vol and vol not in ("0", "0b", "0k", "0m", "0g") else out
        assert os.path.exists(p) and os.path.getsize(p) > 0, '归档产物缺失或为空: %s' % p
        return '%s (%d B)' % (os.path.basename(p), os.path.getsize(p))
    check(name, run)

make_archive("7z", ROOT+'/a.7z', fmt="7z", level=6, threads=4)
make_archive("zip", ROOT+'/a.zip', fmt="zip")
make_archive("tar.gz/9", ROOT+'/a.tar.gz', fmt="tar.gz", level=9)
make_archive("tar.bz2", ROOT+'/a.tar.bz2', fmt="tar.bz2")
make_archive("tar.xz", ROOT+'/a.tar.xz', fmt="tar.xz")
make_archive("tgz", ROOT+'/b.tgz', fmt="tgz")
make_archive("gz single", ROOT+'/a.txt.gz', sources=[ROOT+'/src/a.txt'], fmt="gz")
make_archive("xz single", ROOT+'/a.txt.xz', sources=[ROOT+'/src/a.txt'], fmt="xz")
make_archive("bz2 single", ROOT+'/a.txt.bz2', sources=[ROOT+'/src/a.txt'], fmt="bz2")
expect_error("gz rejects dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/d.gz', "fmt": "gz"}), "只能压缩单个文件")
expect_error("xz rejects multi", lambda: server.do_archive(job(), {"sources": [ROOT+'/src/a.txt', ROOT+'/src/sub/b.txt'], "output": ROOT+'/m.xz', "fmt": "xz"}), "只能压缩单个文件")
expect_error("bz2 rejects dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/d.bz2', "fmt": "bz2"}), "只能压缩单个文件")
make_archive("split 7z", ROOT+'/s.7z', fmt="7z", volume="50k")
make_archive("split zip", ROOT+'/s.zip', fmt="zip", volume="50k")
make_archive("no split (volume 0)", ROOT+'/nov.7z', fmt="7z", volume="0")
make_archive("password 7z", ROOT+'/p.7z', fmt="7z", password="s3cret")
make_archive("password zip", ROOT+'/p.zip', fmt="zip", password="s3cret")
make_archive("gbk zip", ROOT+'/gbk.zip', fmt="zip", archiveCodepage="gbk")
# GB18030 是后端提供的选项，压缩也应支持。
make_archive("gb18030 zip", ROOT+'/gb18030.zip', fmt="zip", archiveCodepage="gb18030")
make_archive("multi source", ROOT+'/m.7z', sources=[ROOT+'/src/a.txt', ROOT+'/src/sub'], fmt="7z")

# 错误处理
expect_error("rar rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.rar', "fmt": "rar"}), "没有开源压缩器")
# zstd 归档：优先 libzstd，缺失时退回 zstd 命令；两者都没有才跳过。
_HAVE_ZSTD = bool(getattr(server, "_load_libzstd", None) and server._load_libzstd() is not None) or bool(shutil.which("zstd"))
if _HAVE_ZSTD:
    make_archive("tar.zst", ROOT+'/a.tar.zst', fmt="tar.zst")
    make_archive("zst single", ROOT+'/a.txt.zst', sources=[ROOT+'/src/a.txt'], fmt="zst")
    def _test_libzstd_archive_without_cli():
        """libzstd 可用时，隐藏 PATH 中的 zstd 命令仍应能创建 tar.zst。"""
        if not (getattr(server, "_load_libzstd", None) and server._load_libzstd()):
            return "skip: no libzstd"
        out = ROOT + '/a.libzstd.tar.zst'
        with reassign(shutil, which=lambda name: None if name == "zstd" else _orig_which(name)):
            r = server.do_archive(job(), {"sources": [ROOT + '/src'], "output": out, "fmt": "tar.zst"})
        assert os.path.exists(out) and os.path.getsize(out) > 0
        assert r.get("method") == "libzstd", r
        return "libzstd without CLI"
    check("libzstd archive without zstd CLI", _test_libzstd_archive_without_cli)
else:
    for _n in ("tar.zst", "zst single", "libzstd archive without zstd CLI"):
        skipped.append((_n, "skip: 系统既无 libzstd 也无 zstd 命令"))
        print("SKIP", _n, "-> 系统既无 libzstd 也无 zstd 命令")
expect_error("gbk+7z rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.7z', "fmt": "7z", "archiveCodepage": "gbk"}), "仅支持 ZIP")
expect_error("gbk+volume rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.zip', "fmt": "zip", "archiveCodepage": "gbk", "volume": "50k"}), "不支持分卷")
expect_error("gbk+password rejected", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/x.zip', "fmt": "zip", "archiveCodepage": "gbk", "password": "x"}), "不支持加密")
expect_error("missing source", lambda: server.do_archive(job(), {"sources": [ROOT+'/nope'], "output": ROOT+'/x.7z', "fmt": "7z"}), "不存在")
expect_error("traversal", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": '/outside-root/evil.7z', "fmt": "7z"}), "只允许")
expect_error("out == src dir", lambda: server.do_archive(job(), {"sources": [ROOT+'/src'], "output": ROOT+'/src', "fmt": "7z"}), "不能放在待压缩目录内部")
expect_error("emoji in gbk", lambda: (write_file(ROOT+'/src2_🎉.txt','y'), server.do_archive(job(), {"sources": [ROOT+'/src2_🎉.txt'], "output": ROOT+'/e.zip', "fmt": "zip", "archiveCodepage": "gbk"})), "无法表示")

# 列出：count 必须为正，返回 0 不能算通过。
for name in ("a.7z","a.zip","a.tar.gz","a.tar.bz2","a.tar.xz","b.tgz","s.7z.001","s.zip.001","nov.7z","gbk.zip","m.7z"):
    check("list "+name, lambda n=name: positive(server.do_list(job(), {"path": ROOT+'/'+n})["count"], '成员数'))
def _list_gbk_auto():
    # 须实际列出结构：count/entries 与 ZIP 格式都要断言，不能只看「没抛异常」。
    d = server.do_list(job(), {"path": ROOT + '/gbk.zip'})
    assert d["zip"] is True, d
    assert positive(d["count"], 'gbk.zip 成员数') >= 3, d["count"]
    assert len(d["entries"]) == d["count"], (len(d["entries"]), d["count"])
    # 结构断言：源文件确实进了包，且每个条目都有可用的 FixedPath。
    # 不断言具体成员名：src 下另有中文名，GBK 后为 PUA 乱码，写死会误报。
    paths = [e["Path"] for e in d["entries"]]
    assert any('a.txt' in p for p in paths), paths
    assert any('pic.bin' in p for p in paths), paths
    assert all(isinstance(e.get("FixedPath"), str) for e in d["entries"]), d["entries"]
    assert not d.get("notice"), d.get("notice")
    return d["count"]
check("list gbk auto", _list_gbk_auto)
def _folder_list():
    r = server.do_list(job(), {"path": ROOT+'/a.7z'})
    es = r["entries"]
    # 文件夹排前面并标记 Folder，大小汇总子项。
    assert es[0]["Folder"] and not es[-1]["Folder"], [(e["Path"], e["Folder"]) for e in es]
    folder = next(e for e in es if e["Folder"] and e["Path"].endswith("sub"))
    assert int(folder["Size"]) >= 5000, folder["Size"]
    return [(e["Path"], e["Folder"], e["Size"]) for e in es][:3]
check("list folders first with sizes", _folder_list)
expect_error("list encrypted", lambda: server.do_list(job(), {"path": ROOT+'/p.7z'}), "已加密", exc=server.PasswordRequired)
check("list encrypted+pw", lambda: positive(server.do_list(job(), {"path": ROOT+'/p.7z', "password": "s3cret"})["count"], '条目数'))

# 解压：目标目录必须真的产出内容（m.7z 是双源包，顶层不含 src）。
def _extract_into(n, dd):
    fresh_dir(dd)
    server.do_extract(job(), {"path": ROOT+'/'+n, "dest": dd})
    got = os.listdir(dd)
    assert got, '%s 解压后目录为空' % n
    if n != 'm.7z':
        assert 'src' in got, '%s 解压后缺少 src：%r' % (n, got)
    return got
for name in ("a.7z","a.zip","a.tar.gz","a.tar.bz2","a.tar.xz","b.tgz","s.7z.001","s.zip.001","nov.7z","m.7z"):
    d = ROOT+'/out_'+name.replace('.','_')
    check("extract "+name, lambda n=name, dd=d: _extract_into(n, dd))
check("extract encrypted", lambda: nonempty_dir(server.do_extract(job(), {"path": ROOT+'/p.7z', "dest": ROOT+'/out_p7z', "password": "s3cret"})["dest"]))
# 错密码检测统一由 _extract_enc_wrong 承担（校验类型与文案），此处不重复。
check("extract gbk auto", lambda: nonempty_dir(server.do_extract(job(), {"path": ROOT+'/gbk.zip', "dest": ROOT+'/out_gbk'})["dest"]))
def _mem7z():
    server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": ROOT+'/out_mem', "members": ["src/a.txt"]})
    files = [os.path.relpath(os.path.join(r,f), ROOT+'/out_mem') for r,_,fs in os.walk(ROOT+'/out_mem') for f in fs]
    assert files == ['src/a.txt'], files
    return files
check("extract member 7z", _mem7z)
def _mem_file(arc, dest, member, **kw):
    """成员解压：文件必须真的存在且非空，元组返回会把断言结果丢掉。"""
    fresh_dir(dest)
    server.do_extract(job(), dict({"path": ROOT+'/'+arc, "dest": dest, "members": [member]}, **kw))
    p = dest + '/' + member
    assert os.path.exists(p) and os.path.getsize(p) > 0, '未解出成员或为空: %r' % p
    return member
check("extract member targz", lambda: _mem_file('a.tar.gz', ROOT+'/out_mem2', 'src/a.txt'))
check("extract member gbk", lambda: _mem_file('gbk.zip', ROOT+'/out_mem3', 'src/中文 名称.txt', codepage='gbk'))
def _evil_member():
    # 用 raises 上下文：没抛异常即失败，避免「静默放行」被判通过。
    with raises(Exception, '没有匹配到选中的文件'):
        server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": ROOT+'/out_evil',
                                  "members": ["../../etc/passwd"]})
    # 越界路径可能拼到测试根上级，两个方向都要查且须为根内相对路径。
    for leaked in (ROOT + '/etc/passwd', os.path.dirname(ROOT) + '/etc/passwd'):
        assert not os.path.exists(leaked), '越界成员落盘: %s' % leaked
    return '越界成员被拒绝且未落盘'
check("extract traversal member no escape", _evil_member)
def _default_smart_folder():
    """智能解压：单顶层文件夹直接用它的名字，不再套一层包名文件夹。"""
    d = new_dir(ROOT + '/out_default')
    shutil.copyfile(ROOT + '/a.7z', d + '/pkg.7z')
    r = server.do_extract(job(), {"path": d + '/pkg.7z'})
    assert r["dest"] == os.path.realpath(d + '/src'), '应直接用顶层文件夹 src: %r' % r["dest"]
    assert os.path.exists(r["dest"] + '/a.txt'), '解出的文件不在顶层文件夹里'
    return '默认解压复用顶层文件夹 src，未再套包名'
check("default extract uses top folder when archive has single root", _default_smart_folder)

# 解压目标权限检查的是 dest 本身，不是它的父目录
def _test_extract_acl_checks_dest():
    """用户选授权目录根作 dest：父目录无权限也不能误拦（m13351/m12522）。"""
    dest = ROOT + '/acl_dest_root'
    os.makedirs(dest, exist_ok=True)
    checked = []
    def acl(path, uid, mode='read'):
        checked.append((path, mode))
        if mode == 'write':
            # 只允许 dest 本身写入，父目录拒绝，模拟「授权目录根可写」。
            return os.path.realpath(path) == os.path.realpath(dest)
        return True  # 源文件可读
    with acl_mocks(acl=acl, token='test', accessible=ROOT + '/a.7z:' + dest):
        server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": dest, "uid": 1000})
        assert any(m == 'write' and os.path.realpath(p) == os.path.realpath(dest) for p, m in checked), \
            '应检查 dest 本身的写权限，实际检查了 %r' % checked
    return '仅检查 dest 写权限（%d 次 ACL 调用），父目录无权限不误拦' % len(checked)
check("extract acl checks dest not parent", _test_extract_acl_checks_dest)

# 目标子文件夹没有单独授权时不能借容器的权限解压进去
def _test_extract_acl_checks_final_folder():
    """容器可写、但目标文件夹 src 被网关拒绝写入时必须中止。"""
    base = ROOT + '/acl_final_root'
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base + '/src', exist_ok=True)
    target = os.path.realpath(base + '/src')
    def acl(path, uid, mode='read'):
        if mode == 'write':
            return os.path.realpath(path) != target
        return True
    with acl_mocks(acl=acl, token='test', accessible=ROOT + '/a.7z:' + base):
        try:
            server.do_extract(job(), {"path": ROOT+'/a.7z', "dest": base, "uid": 1000})
        except ValueError as exc:
            assert '目标文件夹' in str(exc), exc
        else:
            raise AssertionError('目标子文件夹无写权限却解压成功')
    return '目标文件夹无单独授权时拒绝解压'
check("extract acl checks final target folder", _test_extract_acl_checks_final_folder)
