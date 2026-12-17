# —— 职责：ACL 实现：缓存、check_acl、路径权限复核 ——
import collections
import contextlib
import json
import os
import socket
import threading
import time
from . import config as _yz_config

# ACL 读模式短 TTL 缓存：browse 大目录每条目一次 unix-socket 往返，串行千级要数秒；写/删每次实时查询以收紧安全面。
ACL_CACHE_TTL = float(os.environ.get("YUZIP_ACL_CACHE_TTL", "10"))
ACL_POOL_SIZE = int(os.environ.get("YUZIP_ACL_POOL_SIZE", "16"))
ACL_CACHE_MAX = 1024
_ACL_CACHE = collections.OrderedDict()
_ACL_CACHE_LOCK = threading.Lock()

def _dev_no_acl(token=None):
    """是否显式打开了本地开发 ACL 旁路（无网关 token + 开发开关）；生产 token 存在时恒 False，未知状态绝不 fail-open。"""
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

def check_acl(path, uid, mode="read"):
    """为网关用户调用 trim.file.checkUserACL：True 允许、False 拒绝；默认失败关闭，只有开发开关且无 token 时返回 None。"""
    token = os.environ.get("TRIM_API_TOKEN", "")
    if not token:
        if _dev_no_acl(token):
            # 仅本地开发显式放行；生产缺 token 必须拒绝。
            return None
        _yz_http_helpers.log("ACL check: missing TRIM_API_TOKEN, denying")
        return False
    if not _yz_core.valid_uid(uid):
        # 缺/非法网关注入的 uid 说明请求并非来自网关，也让下面 int(uid) 不因非数字/超长数字（3.11+ 位数上限）抛未捕获异常。
        _yz_http_helpers.log("ACL check: missing or invalid X-Trim-Userid, denying")
        return False
    cache_key = ("read", path, uid) if mode == "read" else None
    if cache_key is not None:
        cached = _acl_cached(cache_key)
        if cached is not None:
            return cached
    payload = {
        "reqId": str(int(time.time() * 1000)),
        "req": "trim.file.checkUserACL",
        "appName": _yz_config.APP_NAME,
        "data": {"uid": int(uid), "path": path},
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
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with contextlib.closing(s):
            s.settimeout(5)
            s.connect(_yz_config.API_SOCKET)
            s.sendall(req)
            chunks = []
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks)
        payload = raw.split(b"\r\n\r\n", 1)[-1]
        result = json.loads(payload.decode("utf-8", "replace"))
        if result.get("code") != 0:
            _yz_http_helpers.log("ACL check failed: %s" % result.get("msg"))
            return False
        data = result.get("data") or {}
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            _yz_http_helpers.log("ACL check: unexpected response shape, denying")
            return False
        key = {"read": "readable", "write": "writable", "delete": "deletable"}.get(mode, "readable")
        result = bool(data.get(key, False))
        if cache_key is not None:
            _acl_cache_store(cache_key, result)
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


def _allocated(path):
    """只抵扣已经实际落盘的字节。限制单次统计工作量，遗漏时保守预留。"""
    if not path:
        return 0
    try:
        if not os.path.isdir(path):
            return os.lstat(path).st_blocks * 512
        size = 0
        count = 0
        for folder, dirs, files in os.walk(path):
            count += len(files) + 1
            if count > 4096:
                break
            for name in files:
                size += os.lstat(os.path.join(folder, name)).st_blocks * 512
        return size
    except OSError:
        return 0


def _check_free_space(dest, need_bytes, job=None):
    """解压前检查目标盘剩余空间（预估体积 + 元数据/并发预留），不足即中止；取 dest 最近存在祖先的 statvfs，不可用时不阻断、交给写入报错。"""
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


def _existing_child_dirs(path, limit=3):
    """取目录下最多 limit 个已存在的子目录，供“授权继承”取证用。"""
    out = []
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        out.append(entry.path)
                except OSError:
                    continue
                if len(out) >= limit:
                    break
    except OSError:
        return []
    return out


def _children_prove_grant(path, uid, mode):
    """网关对已授权共享目录根有已知误报（writable=false），故最多抽查 3 个已存在子目录：全部可写才认定已授权，否则宁可误拦。"""
    # 无需 os.path.isdir 预判：_existing_child_dirs 内部已 scandir，空/非目录都返回空列表，省掉一次 stat。
    children = _existing_child_dirs(path)
    if not children:
        return False
    if all(check_acl(child, uid, mode) is True for child in children):
        _yz_http_helpers.log("ACL: %s 被网关拒绝，但子目录均授予写权限，按授权继承放行" % path)
        return True
    return False


# 授权根缓存签名 = 两个 env 快照 + 授权文件 mtime：用户改/撤销授权即失效重算，不用 TTL、无生效延迟；None=无来源跳过检查，[]=零授权 fail-closed，[...]=正常边界。
_AUTH_ROOTS_CACHE = {"sig": None, "roots": None}
_AUTH_ROOTS_LOCK = threading.Lock()


def _auth_paths_file():
    """config_callback 落盘的授权路径文件；按当前 TRIM_PKGVAR 计算。"""
    return os.path.join(os.environ.get("TRIM_PKGVAR") or "/tmp/YuZip-var",
                        "accessible_paths")


def _authorized_roots():
    """返回应用被授权访问的目录根（realpath 规范化、去重、保序）：None=开发开关下无配置来源跳过检查，[]=零授权 fail-closed，[...]=正常边界；授权文件存在即权威、忽略启动 env 快照。"""
    # 按「env 快照 + 授权文件 mtime」签名缓存，避免每条目都 stat/realpath；mtime 变化即失效，不用 TTL。
    env_a = os.environ.get("TRIM_DATA_ACCESSIBLE_PATHS", "")
    env_s = os.environ.get("TRIM_DATA_SHARE_PATHS", "")
    paths_file = _auth_paths_file()
    try:
        mtime = os.stat(paths_file).st_mtime
    except OSError:
        mtime = None
    sig = (env_a, env_s, mtime)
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
                    for part in line.split(":"):
                        part = part.strip()
                        if part:
                            file_roots.append(part)
            except OSError:
                file_exists = False
        if file_exists:
            candidates = file_roots
        elif env_a or env_s:
            candidates = []
            for var in (env_a, env_s):
                for part in var.split(":"):
                    part = part.strip()
                    if part:
                        candidates.append(part)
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


def _within_authorized(path):
    """路径是否在授权根内：True 界内；False 越界或零授权（拒绝）；None 无配置来源（dev/test，跳过）；现算 realpath 以防软链 fail-open 与前缀误判。"""
    roots = _authorized_roots()
    if roots is None:
        return None
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return False
    for root in roots:
        if real == root or real.startswith(root.rstrip("/") + "/"):
            return True
    return False


def acl_denied(path, uid, mode="read"):
    """网关 ACL 明确拒绝即拦下；新目标改问最近已存在父目录；不按属主/进程权限兜底，路径须在注入的授权根内；子目录取证仅限写已存在目录本身，不得越过父目录拒绝。"""
    # 第一层：应用授权边界——checkUserACL 只反映 OS 权限（管理员对任意路径 writable=true），故按网关注入的授权根限制，界外一律拒绝。
    within = _within_authorized(path)
    if within is False:
        _yz_http_helpers.log("ACL denied: %s uid=%s mode=%s (outside authorized roots)" % (path, uid, mode))
        return True

    verdict = check_acl(path, uid, mode)
    if verdict is True:
        # 只有网关明确授权才放行。
        return False
    if verdict is None:
        # check_acl 仅无 token+开发开关时返回 None；此处再确认旁路激活，避免意外 None 被当成授权（fail-open），生产有 token 时条件恒假。
        if _dev_no_acl():
            return False
        _yz_http_helpers.log("ACL denied: %s uid=%s mode=%s (unknown verdict)" % (path, uid, mode))
        return True
    # verdict is False：网关明确拒绝，下面尝试授权继承取证（仅限写已存在目录本身）。
    if mode == "write":
        target = nearest_existing(path)
        if target != path and check_acl(target, uid, mode) is True:
            # 回退到的父目录也必须仍在授权边界内，避免经父目录越权写到边界外。
            if _within_authorized(target) is not False:
                return False
        # 子目录取证只对写已存在的目标目录生效；新建目标回退到父目录时不得取证，否则子目录授权会覆盖父目录的明确拒绝（越权新建）。
        if target == path and _children_prove_grant(target, uid, mode):
            return False
    _yz_http_helpers.log("ACL denied: %s uid=%s mode=%s" % (path, uid, mode))
    return True
