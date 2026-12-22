# —— 职责：ACL 实现：缓存、check_acl、路径权限复核 ——
import collections
from http.client import HTTPResponse
import json
import os
import re
import socket
import stat
import struct
import threading
import time
from . import config as _yz_config

# ACL 读缓存短 TTL；写/删实时查询。
ACL_CACHE_TTL = float(os.environ.get("YUZIP_ACL_CACHE_TTL", "10"))
ACL_POOL_SIZE = int(os.environ.get("YUZIP_ACL_POOL_SIZE", "16"))
ACL_CACHE_MAX = 1024
_ACL_CACHE = collections.OrderedDict()
_ACL_CACHE_LOCK = threading.Lock()

def _dev_no_acl(token=None):
    """是否显式开启本地开发 ACL 旁路（无网关 token + 开发开关）；有 token 时恒 False。"""
    if token is None:
        token = os.environ.get("TRIM_API_TOKEN", "")
    return (not token and
            os.environ.get("YUZIP_DEV_NO_ACL", "") in ("1", "true", "yes", "on"))

def _acl_cached(cache_key):
    if ACL_CACHE_TTL <= 0:
        return None
    with _ACL_CACHE_LOCK:
        hit = _ACL_CACHE.get(cache_key)
        if hit is None:
            return None
        expires, value = hit
        if expires <= time.monotonic():
            _ACL_CACHE.pop(cache_key, None)
            return None
        return value

def _acl_cache_store(cache_key, value):
    if ACL_CACHE_TTL <= 0:
        return
    now = time.monotonic()
    with _ACL_CACHE_LOCK:
        # 写入顺序即到期顺序（TTL 固定），只淘汰队首过期项即可，避免每次 O(1024) 全表扫描。
        while _ACL_CACHE:
            _oldest, (_expires, _value) = next(iter(_ACL_CACHE.items()))
            if _expires > now:
                break
            _ACL_CACHE.popitem(last=False)
        while len(_ACL_CACHE) >= ACL_CACHE_MAX:
            _ACL_CACHE.popitem(last=False)
        _ACL_CACHE.pop(cache_key, None)
        _ACL_CACHE[cache_key] = (now + ACL_CACHE_TTL, value)

class _UnsupportedScope(ValueError):
    pass


_FRESH_SCOPE = threading.local()


class fresh_scope:
    """在一次批处理内复用 fresh 授权查询结果，避免逐文件重复请求网关。"""

    def __enter__(self):
        self._prev = getattr(_FRESH_SCOPE, "memo", None)
        _FRESH_SCOPE.memo = {}
        return _FRESH_SCOPE.memo

    def __exit__(self, *exc):
        _FRESH_SCOPE.memo = self._prev
        return False


def _trim_file(method, data):
    """仅服务端可调用的飞牛开放接口。网关拒绝、异常响应和超时均不能视作授权。"""
    token = os.environ.get("TRIM_API_TOKEN")
    if not token:
        raise ValueError("未连接飞牛授权服务")
    payload = {
        "reqId": str(time.time_ns()),
        "req": method,
        "appName": _yz_config.APP_NAME,
        "data": data,
    }
    body = json.dumps(payload).encode("utf-8")
    req = (
        "POST /api/v1/trimapp HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer %s\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % (token, len(body))
    ).encode("utf-8") + body
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(_yz_config.API_SOCKET)
            sock.sendall(req)
            with HTTPResponse(sock) as response:
                response.begin()
                if response.status in (403, 404):
                    raise _UnsupportedScope("当前系统或安装包不支持此授权接口")
                if response.status != 200:
                    raise ValueError("网关拒绝请求")
                limit = 4 * 1024 * 1024
                raw = response.read(limit + 1)
                if len(raw) > limit:
                    raise ValueError("响应过大")
                result = json.loads(raw)
                if result.get("code") in (200003, 200005):
                    raise _UnsupportedScope("当前系统或安装包不支持此授权接口")
                if result.get("code") != 0:
                    raise ValueError("接口调用失败")
                return result["data"]
    except _UnsupportedScope:
        raise
    except Exception as exc:
        _yz_http_helpers.log("%s failed (%s)" % (method, type(exc).__name__))
        raise ValueError("飞牛授权服务不可用，请检查系统版本和应用权限") from exc


def check_acl(path, uid, mode="read", *, fresh=False):
    """调 trim.file.checkUserACL：True 允许 / False 拒绝，默认失败关闭；开发开关且无 token 时返回 None。"""
    token = os.environ.get("TRIM_API_TOKEN", "")
    if not token:
        if _dev_no_acl(token):
            # 仅本地开发显式放行；生产缺 token 必须拒绝。
            return None
        _yz_http_helpers.log("ACL check: missing TRIM_API_TOKEN, denying")
        return False
    if not _yz_core.valid_uid(uid):
        # uid 缺失/非法即拒绝，避免 int() 抛错。
        _yz_http_helpers.log("ACL check: missing or invalid X-Trim-Userid, denying")
        return False
    cache_key = ("read", path, uid) if mode == "read" else None
    memo = getattr(_FRESH_SCOPE, "memo", None)
    memo_key = ("acl", mode, path, uid) if memo is not None and not fresh and mode != "read" else None
    if memo_key is not None and memo_key in memo:
        return memo[memo_key]
    if cache_key is not None and not fresh:
        cached = _acl_cached(cache_key)
        if cached is not None:
            return cached
    try:
        data = _trim_file("trim.file.checkUserACL", {"uid": int(uid), "path": path})
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            _yz_http_helpers.log("ACL check: unexpected response shape, denying")
            return False
        key = {"read": "readable", "write": "writable", "delete": "deletable"}.get(mode, "readable")
        result = data.get(key) is True and data.get("path", path) == path
        if cache_key is not None:
            _acl_cache_store(cache_key, result)
        if memo_key is not None:
            memo[memo_key] = result
        return result
    except Exception as exc:
        # ACL 不可达必须拒绝，不能退化成所有人可读写。
        _yz_http_helpers.log("ACL check failed (%s), denying" % exc)
        return False

def nearest_existing(path):
    """向上找到第一个已存在的目录；用于在目标目录尚未创建时检查写权限。"""
    cur = path
    for _ in range(64):
        if os.path.isdir(cur):
            return cur
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return cur
        cur = parent
    return cur

_SPACE_LOCK = threading.Lock()
_SPACE = {}


def _release_space(job):
    with _SPACE_LOCK:
        _SPACE.pop(id(job), None)


def _hold_space(path, need_bytes):
    """登记一个随临时文件存续的磁盘预留（如合并后的分卷归档），文件删除时经 _release_space_path 归还。"""
    if not path:
        return
    try:
        device = os.stat(nearest_existing(path)).st_dev
    except OSError:
        return
    with _SPACE_LOCK:
        _SPACE[("path", path)] = (device, need_bytes, path)


def _release_space_path(path):
    if not path:
        return
    with _SPACE_LOCK:
        _SPACE.pop(("path", path), None)


def _allocated(path):
    """只抵扣已经实际落盘的字节。限制单次统计工作量，遗漏时保守预留。"""
    if not path:
        return 0
    try:
        if not os.path.isdir(path):
            return os.lstat(path).st_blocks * 512
        size = 0
        count = 0
        for folder, _dirs, files in os.walk(path):
            count += len(files) + 1
            if count > 4096:
                break
            for name in files:
                size += os.lstat(os.path.join(folder, name)).st_blocks * 512
        return size
    except OSError:
        return 0


def _check_free_space(dest, need_bytes, job=None):
    """解压前检查目标盘剩余空间（预估体积 + 预留），不足即中止；取不到 statvfs 时不阻断。"""
    try:
        st = os.statvfs(nearest_existing(dest))
    except (AttributeError, OSError):
        return
    free = st.f_bavail * st.f_frsize   # 非 root 可用空间才算数
    need = need_bytes + _yz_core.EXTRACT_FREE_MARGIN
    # 按文件系统共享预留。只在解压尝试期间占用，等密码和开始内层包前归还。
    device = os.stat(nearest_existing(dest)).st_dev
    # 慢盘统计不占用全局锁。最终持锁复读空闲量并计入并发新增的预留。
    with _SPACE_LOCK:
        others = [v for key, v in _SPACE.items() if v[0] == device and key != id(job)]
    used = {id(v): _allocated(v[2]) for v in others}
    with _SPACE_LOCK:
        if others:
            st = os.statvfs(nearest_existing(dest))
            free = st.f_bavail * st.f_frsize
        free -= sum(max(0, v[1] - used.get(id(v), 0)) for key, v in _SPACE.items()
                    if v[0] == device and key != id(job))
        if free >= need:
            if job is not None and job.get("_slot"):
                _SPACE[id(job)] = (device, need_bytes, job.get("_stage_dir") or job.get("_writing"))
            return
    msg = ("目标磁盘剩余空间不足：需要约 %s（含 %s 预留），当前仅剩 %s，"
           "已中止解压，请先清理磁盘或更换输出目录"
           % (_yz_extract._human_bytes(need), _yz_extract._human_bytes(_yz_core.EXTRACT_FREE_MARGIN),
              _yz_extract._human_bytes(free)))
    if job is not None:
        _yz_core._job_log(job, msg)
    raise _yz_extract.ExtractLimitExceeded(msg)


_CHILD_PROOF_SCAN_CAP = 32

def _existing_child_dirs(path, limit=_CHILD_PROOF_SCAN_CAP):
    """列出目录下的全部子目录（最多 limit 个），供“授权继承”取证用；超出上限返回 None 表示不可全量取证。"""
    out = []
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        out.append(entry.path)
                except OSError:
                    continue
                if len(out) > limit:
                    return None
    except OSError:
        return None
    return out


def _children_prove_grant(path, uid, mode):
    """网关对已授权共享目录根有误报（writable=false）时，仅当该目录下**全部**子目录都明确可写才放行。
    只抽查前几个会留下“只对个别子目录有写权限却反推父目录可写”的越权面；目标目录本身必须位于授权根边界内，
    子目录数量超过上限或任一子目录不可写/无法判定时一律拒绝。"""
    if mode != "write" or _within_authorized(path, uid, mode) is not True:
        return False
    children = _existing_child_dirs(path)
    if not children:
        return False
    if all(check_acl(child, uid, mode) is True for child in children):
        _yz_http_helpers.log("ACL: %s 被网关拒绝，但全部 %d 个子目录均授予写权限，按授权继承放行"
                             % (path, len(children)))
        return True
    return False


# 授权根缓存签名=env 快照+授权文件 mtime；None 无来源/[] 零授权/[...] 边界。
_AUTH_ROOTS_CACHE = {"sig": None, "roots": None}
_AUTH_ROOTS_LOCK = threading.Lock()


def _auth_paths_file():
    """config_callback 落盘的授权路径文件（随 TRIM_PKGVAR）。"""
    return os.path.join(os.environ.get("TRIM_PKGVAR") or "/tmp/YuZip-var",
                        "accessible_paths")


def _split_env_roots(value):
    """支持换行或冒号分隔的绝对路径，路径内部冒号保持完整。"""
    if "\n" in value:
        parts = value.splitlines()
    else:
        parts = re.split(r":(?=/)", value)
    return [part.strip() for part in parts if part.strip()]


def _authorized_roots():
    """应用被授权访问的目录根（realpath、去重、保序）：None=无配置来源，[]=零授权拒绝，[...]=正常边界。"""
    # 按 env 快照 + 授权文件 mtime 缓存授权根，变化即失效。
    env_a = os.environ.get("TRIM_DATA_ACCESSIBLE_PATHS", "")
    env_s = os.environ.get("TRIM_DATA_SHARE_PATHS", "")
    paths_file = _auth_paths_file()
    try:
        mtime = os.stat(paths_file).st_mtime
    except OSError:
        mtime = None
    sig = (env_a, env_s, paths_file, mtime, _dev_no_acl())
    cached = _AUTH_ROOTS_CACHE
    with _AUTH_ROOTS_LOCK:
        if cached["sig"] == sig:
            return cached["roots"]
        # 读盘+缓存必须串行：并发 browse 时慢线程会用过期旧根覆盖新根，使撤销的授权重新生效。
        file_roots = []
        file_exists = mtime is not None
        if file_exists:
            try:
                with open(paths_file, "r", encoding="utf-8") as fh:
                    raw = fh.read()
                for line in raw.splitlines():
                    part = line.strip()
                    if part:
                        file_roots.append(part)
            except OSError:
                file_exists = False
        if file_exists:
            candidates = file_roots
        elif env_a or env_s:
            candidates = []
            for var in (env_a, env_s):
                candidates.extend(_split_env_roots(var))
        else:
            # 无任何配置来源：只有显式开发开关才跳过边界，生产 fail-closed（零授权根）。
            roots = None if _dev_no_acl() else []
            cached["sig"] = sig
            cached["roots"] = roots
            return roots
        roots = []
        for part in candidates:
            real = os.path.realpath(part).rstrip("/") or "/"
            if real not in roots:
                roots.append(real)
        cached["sig"] = sig
        cached["roots"] = roots
        return roots


# 共享与个人目录独立缓存。每个槽只存一个账号，读缓存 2 秒，写、删除及刷新直查网关。
_GRANT_SLOTS = [(threading.Lock(), {}) for _ in range(64)]
_SHARED_SLOT = (threading.Lock(), {})


def _read_folders(shared, uid):
    data = (_trim_file("trim.file.getSharedAccessibleFolders", {}) if shared else
            _trim_file("trim.file.getUserAccessibleFolders", {"uid": uid}))
    if not isinstance(data, dict) or "paths" not in data or not isinstance(data["paths"], (list, type(None))):
        raise ValueError("无法识别飞牛返回的授权列表")
    paths = {}
    for path in data["paths"] or []:
        if not isinstance(path, str) or "\0" in path:
            continue
        path = path.rstrip("/")
        if _yz_config.VOL_RE.match(path) and os.path.normpath(path) == path:
            paths[path] = None
    return tuple(paths)


def _folders(uid, *, shared=False, fresh=False, revoke=None):
    if not _yz_core.valid_uid(uid):
        raise ValueError("缺少有效的网关用户身份")
    uid = int(uid)
    lock, cache = _SHARED_SLOT if shared else _GRANT_SLOTS[uid % len(_GRANT_SLOTS)]
    owner = (_yz_config.API_SOCKET, None if shared else uid)
    memo = getattr(_FRESH_SCOPE, "memo", None)
    memo_key = ("shared", 0) if shared else ("user", uid)
    if fresh and revoke is None and memo is not None and memo_key in memo:
        return memo[memo_key]
    with lock:
        if (not fresh and revoke is None and cache.get("owner") == owner
                and cache.get("expires", 0) > time.monotonic()):
            if cache.get("unsupported"):
                raise _UnsupportedScope("此系统暂不支持授权管理")
            return cache["paths"]
        previous = cache.get("paths") if cache.get("owner") == owner else None
        cache.clear()
        try:
            paths = _read_folders(shared, uid)
            if revoke is not None:
                if not isinstance(revoke, str) or revoke not in paths:
                    raise ValueError("此项授权不存在，请刷新列表")
                if shared:
                    result = _trim_file("trim.file.delSharedAccessibleFolder", {"path": revoke})
                else:
                    result = _trim_file("trim.file.delUserAccessibleFolder", {"uid": uid, "path": revoke})
                if not isinstance(result, dict) or result.get("suc") is not True:
                    raise ValueError("飞牛未确认撤销，请刷新列表")
                paths = _read_folders(shared, uid)
                if revoke in paths:
                    raise ValueError("飞牛未确认撤销，请刷新列表")
        except ValueError as exc:
            if revoke is None:
                cache.update(owner=owner, paths=(), expires=time.monotonic() + 2,
                             unsupported=isinstance(exc, _UnsupportedScope))
            raise
        if paths != previous or revoke is not None:
            with _ACL_CACHE_LOCK:
                for key in list(_ACL_CACHE):
                    if shared or str(key[2]) == str(uid):
                        del _ACL_CACHE[key]
        cache.update(owner=owner, paths=paths, expires=time.monotonic() + 2)
        if fresh and revoke is None and memo is not None:
            memo[memo_key] = paths
        return paths


def _app_roots(uid, fresh=False, revoke=None):
    # 有实时接口时以其为准，不能让启动时的旧快照重新放行已撤销目录。
    if os.environ.get("TRIM_API_TOKEN") and uid is not None:
        try:
            return _folders(uid, shared=True, fresh=fresh, revoke=revoke), True
        except _UnsupportedScope:
            if revoke is not None:
                raise
        except ValueError:
            if revoke is not None:
                raise
            return (), False
    if revoke is not None:
        raise ValueError("请在飞牛应用中心管理共享授权")
    return _authorized_roots(), False


def authorizations(uid, revoke=None, *, admin=False, shared=False):
    if shared and not admin:
        raise ValueError("只有飞牛管理员能管理共享授权")
    roots, live = _app_roots(uid, fresh=True, revoke=revoke if shared else None)
    message = ""
    try:
        personal = _folders(uid, fresh=True, revoke=None if shared else revoke)
    except ValueError as exc:
        if revoke is not None and not shared:
            raise
        personal = ()
        message = str(exc)
    items = [{"path": p, "personal": True} for p in personal]
    for path in roots or ():
        if _yz_config.VOL_RE.match(path) and (admin or check_acl(path, uid, fresh=True) is True):
            items.append({"path": path, "personal": False})
    return {"ok": True, "items": items, "available": not message, "message": message,
            "sharedAvailable": live, "admin": admin}


# 飞牛的单文件授权不进目录列表。客户端路径只用来定位文件，绝不能当作授权证明。
# 只接受应用账号有显式读权限的普通文件（兼容旧版 POSIX ACL 与新版 trimafs/Windows ACL），
# 绑定登录 UID 和文件身份，不授予父目录。
_FILE_GRANTS = collections.OrderedDict()
_FILE_LOCK = threading.Lock()


def _file_identity(path):
    info = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or os.path.realpath(path) != path:
        return None
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _package_read_acl(path):
    try:
        user = os.geteuid()
        if not user or not os.access(path, os.R_OK):
            return False
        try:
            raw = os.getxattr(path, "system.posix_acl_access", follow_symlinks=False)
        except OSError:
            raw = b""
        # Linux POSIX ACL xattr v2, ACL_USER = 2, ACL_READ = 4。普通 world-readable 不足以证明授权。
        if raw[:4] == b"\x02\x00\x00\x00" and any(
                tag == 2 and who == user and perm & 4
                for tag, perm, who in struct.iter_unpack("<HHI", raw[4:])):
            return True
        # fnOS 1.2+ 改用 Windows ACL / trimafs，显式授权落在 system.trim_acl（格式未公开）。
        # 仅在存在独立于 POSIX ACL 的 trim 属性且内核实际允许应用账号读取时放行，避免把 world-readable 当授权。
        try:
            trim = os.getxattr(path, "system.trim_acl", follow_symlinks=False)
        except OSError:
            trim = b""
        return bool(trim) and trim != raw and os.access(path, os.R_OK)
    except (AttributeError, OSError, struct.error):
        return False


def _needs_siblings(path):
    """分卷格式会直接寻找同目录的其他文件，单文件授权不能覆盖它们。"""
    if re.search(r"\.(?:\d{3}|part\d+\.rar|[rz]\d{2,})$", path, re.I):
        return True
    stem, ext = os.path.splitext(path)
    if ext.lower() in (".zip", ".rar"):
        suffix = ".z01" if ext.lower() == ".zip" else ".r00"
        if any(os.path.lexists(stem + part) for part in (suffix, suffix.upper())):
            return True
        if ext.lower() == ".zip":
            with open(path, "rb") as fh:
                fh.seek(max(0, os.fstat(fh.fileno()).st_size - 65557))
                tail = fh.read(65557)
            index = tail.rfind(b"PK\x05\x06")
            if index >= 0 and tail[index+4:index+8] != bytes(4):
                return True
    return False


def _single_file(path, uid, *, verify=False):
    if not os.environ.get("TRIM_API_TOKEN") or not _yz_core.valid_uid(uid):
        return False
    key = (int(uid), path)
    with _FILE_LOCK:
        saved = _FILE_GRANTS.get(key)
    if not verify and not saved:
        return False
    try:
        identity = _file_identity(path)
        if not identity or (not verify and saved != identity):
            return False
        if (not _package_read_acl(path) or check_acl(path, uid, fresh=True) is not True
                or _needs_siblings(path)):
            return False
    except OSError:
        return False
    if verify:
        with _FILE_LOCK:
            _FILE_GRANTS[key] = identity
            _FILE_GRANTS.move_to_end(key)
            while len(_FILE_GRANTS) > 4096:
                _FILE_GRANTS.popitem(last=False)
    return True


def _inside_roots(real, roots):
    return any(real == r or real.startswith(r.rstrip("/") + "/") for r in roots)


def _within_authorized(path, uid=None, mode="read"):
    """应用授权与当前账号授权取并集，实际访问仍须通过 checkUserACL。"""
    roots, _ = _app_roots(uid, fresh=mode != "read")
    if roots is None:
        return None
    try:
        real = os.path.realpath(path)
        if _inside_roots(real, roots):
            return True
        if uid is None or not os.environ.get("TRIM_API_TOKEN") or not _yz_config.VOL_RE.match(real):
            return False
        try:
            if _inside_roots(real, _folders(uid, fresh=mode != "read")):
                return True
        except ValueError:
            pass
        return mode == "read" and real == path and _single_file(real, uid)
    except (OSError, ValueError):
        return False


def directory_roots(uid, fresh=False):
    """当前账号可读写的目录授权根；None 表示开发免 ACL，不受目录边界限制。"""
    try:
        roots, _live = _app_roots(uid, fresh=fresh)
    except ValueError:
        roots = ()
    if roots is None:
        return None
    result = list(roots)
    try:
        personal = _folders(uid, fresh=fresh)
    except (ValueError, _UnsupportedScope):
        personal = ()
    for path in personal:
        if path not in result:
            result.append(path)
    return result


def may_remove_original(path, uid):
    """不能用新建文件时的父目录写入兜底代替对原文件本身的写入、删除权限。"""
    try:
        if os.path.realpath(path) != path or not os.path.isfile(path):
            return False
        if _dev_no_acl():
            return True
        parent = os.path.dirname(path)
        return (_within_authorized(parent, uid, "write") is True
                and check_acl(parent, uid, "write") is True
                and check_acl(path, uid, "write") is True
                and check_acl(path, uid, "delete") is True
                and os.access(path, os.W_OK) and os.access(parent, os.W_OK | os.X_OK))
    except (OSError, ValueError):
        return False


def acl_denied(path, uid, mode="read"):
    """网关 ACL 明确拒绝即拦下；新目标问最近已存在父目录；不做属主/进程权限兜底。"""
    with fresh_scope():
        return _acl_denied(path, uid, mode)


def _acl_denied(path, uid, mode="read"):
    # 授权根边界：checkUserACL 只反映 OS 权限，界外一律拒绝。
    within = _within_authorized(path, uid, mode)
    if within is False:
        _yz_http_helpers.log("ACL denied: %s uid=%s mode=%s (outside authorized roots)" % (path, uid, mode))
        return True

    verdict = check_acl(path, uid, mode)
    if verdict is True:
        # 只有网关明确授权才放行。
        return False
    if verdict is None:
        # 仅无 token+开发开关时 check_acl 返回 None，此处确认旁路激活防 fail-open。
        if _dev_no_acl():
            return False
        _yz_http_helpers.log("ACL denied: %s uid=%s mode=%s (unknown verdict)" % (path, uid, mode))
        return True
    # verdict is False：网关明确拒绝，下面尝试授权继承取证（仅限写已存在目录本身）。
    if mode == "write":
        if os.path.isfile(path):
            return True
        target = nearest_existing(path)
        if target != path and check_acl(target, uid, mode) is True:
            # 回退到的父目录也必须仍在授权边界内，避免经父目录越权写到边界外。
            if _within_authorized(target, uid, mode) is not False:
                return False
        # 子目录取证仅对已存在目标生效，防子目录授权覆盖父目录拒绝。
        if target == path and _children_prove_grant(target, uid, mode):
            return False
    _yz_http_helpers.log("ACL denied: %s uid=%s mode=%s" % (path, uid, mode))
    return True
