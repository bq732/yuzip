# —— 职责：路径校验与浏览：safe_path、recheck_path、stat_sources、browse_dirs、safe_join ——
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from . import config as _yz_config

_IO_POOL = None
_IO_POOL_LOCK = threading.Lock()

def _io_pool():
    """共享文件/ACL 查询线程池：避免每个请求新建/销毁线程池的固定开销。"""
    global _IO_POOL
    with _IO_POOL_LOCK:
        if _IO_POOL is None:
            _IO_POOL = ThreadPoolExecutor(
                max_workers=max(4, min(_yz_acl.ACL_POOL_SIZE, 32)),
                thread_name_prefix="yuzip-io")
        return _IO_POOL

def safe_path(path, must_exist=False):
    """校验用户（前端）提供的 /volN/... 路径。"""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("路径不能为空")
    path = path.strip()
    if not path.startswith("/"):
        raise ValueError("路径必须是 /volN/... 开头的绝对路径")
    norm = os.path.normpath(path)
    if not _yz_config.VOL_RE.match(norm) or _yz_config.VOL_ROOT_RE.match(norm):
        raise ValueError("只允许访问 /volN/ 存储路径（不能直接使用卷根目录）")
    real = os.path.realpath(norm)
    if not _yz_config.VOL_RE.match(real) or _yz_config.VOL_ROOT_RE.match(real):
        raise ValueError("路径指向存储区域之外")
    if must_exist and not os.path.exists(real):
        raise ValueError("路径不存在: %s" % path)
    # 返回解析后的 realpath，让校验与后续读写针对同一个名称。
    return real

def recheck_path(path):
    """写入前复核：校验后父目录若被换成软链指向别处立即拒绝；path 来自 safe_path 已是 realpath，重新求 realpath 与传入值不一致即拦下 TOCTOU 越界写。"""
    if os.path.realpath(path) != path:
        raise ValueError("目标路径在校验后发生变化，已取消: %s" % path)

def stat_sources(paths, uid):
    """返回每个源文件的大小/类型信息，以便界面显示文件列表。"""
    if not isinstance(paths, list):
        raise ValueError("paths 必须是数组")
    if len(paths) > _yz_core.STAT_MAX_PATHS:
        raise ValueError("一次最多统计 %d 个路径" % _yz_core.STAT_MAX_PATHS)
    def _stat_one(raw):
        item = {"path": raw, "size": 0, "files": 0, "dir": False, "error": ""}
        try:
            p = safe_path(raw, must_exist=True)
            item["path"] = p
            if _yz_acl.acl_denied(p, uid, "read"):
                raise ValueError("没有读取权限")
            if os.path.isdir(p):
                item["dir"] = True
                for root, _dirs, files in os.walk(p):
                    for name in files:
                        if item["files"] >= _yz_core.STAT_MAX_FILES:
                            item["error"] = "目录文件过多，仅统计前 %d 个" % _yz_core.STAT_MAX_FILES
                            break
                        try:
                            item["size"] += os.path.getsize(os.path.join(root, name))
                            item["files"] += 1
                        except OSError:
                            pass
                    if item["files"] >= _yz_core.STAT_MAX_FILES:
                        break
            else:
                item["size"] = os.path.getsize(p)
                item["files"] = 1
        except Exception as exc:
            item["error"] = str(exc)
        return item

    # ACL 查询是网络往返：多个源路径并行核对，避免逐个串行拖慢批量统计。
    if len(paths) > 1:
        out = list(_io_pool().map(_stat_one, paths))
    else:
        out = [_stat_one(raw) for raw in paths]
    return out

def authorized_roots(uid):
    """列出当前用户可访问的存储根，供浏览器快捷跳转；只枚举卷根与用户主目录（不扫全盘），逐个按 ACL 与真实访问能力复核。"""
    roots = []
    seen = set()
    uid_text = str(uid)

    def add(path, label):
        if path in seen or not os.path.isdir(path):
            return
        try:
            if _yz_acl.acl_denied(path, uid, "read"):
                return
        except Exception as exc:
            _yz_http_helpers.log("校验路径权限失败，跳过该根目录: %s" % exc)
            return
        seen.add(path)
        roots.append({"path": path, "label": label})

    for number in range(1, 10):
        root = "/vol%d" % number
        if not os.path.isdir(root):
            continue
        add(root, "卷 %d" % number)
        home = os.path.join(root, uid_text)
        if os.path.isdir(home):
            add(home, "卷 %d · 用户目录" % number)
    return roots

def browse_dirs(path, uid, *, offset=0, limit=0, query="", dirs_only=False):
    """列出 /volN/... 下的文件或文件夹供路径选择器使用；允许卷根与用户主目录根本身。"""
    if not path:
        for vol in range(1, 10):
            guess = "/vol%d/%d" % (vol, int(uid)) if _yz_core.valid_uid(uid) else "/vol%d/1000" % vol
            if os.path.isdir(guess):
                path = guess
                break
        if not path:
            raise ValueError("找不到可浏览的目录")
    path = os.path.normpath(path.strip())
    if not _yz_config.VOL_RE.match(path) and not _yz_config.VOL_ROOT_RE.match(path):
        raise ValueError("只能浏览 /volN/ 下的目录")
    real = os.path.realpath(path)
    if not _yz_config.VOL_RE.match(real) and not _yz_config.VOL_ROOT_RE.match(real):
        raise ValueError("路径指向存储区域之外")
    if not os.path.isdir(real):
        raise ValueError("不是目录: %s" % path)
    entries = []
    # 一次 scandir 同时拿名字与类型；DirEntry.is_dir/is_file 内部缓存 stat，避免旧写法「listdir + 逐条目 isdir + isfile」的 2N 次系统调用。
    try:
        with os.scandir(real) as it:
            scanned = []
            for entry in it:
                if entry.name.startswith(".") or (query and query.casefold() not in entry.name.casefold()):
                    continue
                try:
                    is_dir = entry.is_dir()
                    if not (is_dir or (not dirs_only and entry.is_file())):
                        continue
                except OSError:
                    continue
                scanned.append((entry.name, entry.path, is_dir))
    except OSError as exc:
        raise ValueError("无法读取目录: %s" % exc)
    scanned.sort(key=lambda t: t[0])

    def _visible(item):
        name, child, is_dir = item
        if _yz_acl.acl_denied(child, uid, "read"):
            return None
        return {"name": name, "path": child, "dir": is_dir}

    # ACL 查询是网络往返，大目录首次浏览串行会拖到数秒；小并发池摊平延迟。
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 0 <= limit <= 200:
        raise ValueError("无效的目录分页参数")
    todo = scanned[offset:offset+limit] if limit else scanned
    if len(todo) > 1:
        entries = [e for e in _io_pool().map(_visible, todo) if e]
    else:
        entries = [e for e in (_visible(t) for t in todo) if e]
    result = {"path": real, "entries": entries}
    if limit and offset + limit < len(scanned):
        result["next"] = offset + limit
    return result

def safe_join(base, member, base_real=None):
    """将一个压缩包成员拼接到 base 下，拒绝目录穿越/绝对路径；base_real 可由批量调用方预先算好传入，避免逐成员重复 realpath(base)。"""
    member = member.replace("\\", "/").lstrip("/")
    parts = []
    for part in member.split("/"):
        if part in ("", ".", ".."):
            if part == "..":
                raise ValueError("压缩包包含非法路径: %s" % member)
            continue
        parts.append(part)
    target = os.path.normpath(os.path.join(base, *parts))
    if base_real is None:
        base_real = os.path.realpath(base)
    target_real = os.path.realpath(target)
    if target_real != base_real and not target_real.startswith(base_real + os.sep):
        raise ValueError("压缩包包含越界路径: %s" % member)
    return target_real

def unique_target(path, reserved=None):
    """被占用时按 7-Zip 规则造不冲突的新名字；序号插在最后一个扩展名前（a.tar.gz → a.tar_1.gz），无扩展名或点开头时接末尾。"""
    if (reserved is None or path not in reserved) and not os.path.exists(path):
        return path
    folder, name = os.path.split(path)
    stem, ext = os.path.splitext(name)
    number = 1
    while True:
        candidate = os.path.join(folder, "%s_%d%s" % (stem, number, ext))
        if (reserved is None or candidate not in reserved) and not os.path.exists(candidate):
            return candidate
        number += 1
