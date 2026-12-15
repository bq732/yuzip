# —— 职责：ACL 实现：缓存、check_acl、路径权限复核 ——
# ACL 查询结果短 TTL 缓存：browse 大目录会对每个条目各做一次 unix-socket 往返，
# 串行下千级条目要数秒且阻塞请求线程。只缓存读模式（写/删权限每次实时查询，收紧安全面）。
ACL_CACHE_TTL = float(os.environ.get("YUZIP_ACL_CACHE_TTL", "10"))
_ACL_CACHE = {}
_ACL_CACHE_LOCK = threading.Lock()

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
    with _ACL_CACHE_LOCK:
        _ACL_CACHE[cache_key] = (time.monotonic() + ACL_CACHE_TTL, value)

def check_acl(path, uid, mode="read"):
    """为当前网关用户调用 trim.file.checkUserACL：True 允许、False 拒绝。

    默认拒绝失败关闭；只有显式打开开发开关且没有网关 token 时才返回 None。
    """
    token = os.environ.get("TRIM_API_TOKEN", "")
    if not token:
        if os.environ.get("YUZIP_DEV_NO_ACL", "") in ("1", "true", "yes", "on"):
            # 仅本地开发显式放行；生产缺 token 必须拒绝。
            return None
        log("ACL check: missing TRIM_API_TOKEN, denying")
        return False
    if not valid_uid(uid):
        # 缺/非法网关注入的 uid：既说明请求并非来自网关，也保证下面 int(uid)
        # 不会因非数字或超长数字（Python 3.11+ int 位数上限）抛未捕获异常。
        log("ACL check: missing or invalid X-Trim-Userid, denying")
        return False
    # 读模式走缓存；缓存键含路径，每个条目独立。
    cache_key = ("read", path, uid) if mode == "read" else None
    if cache_key is not None:
        cached = _acl_cached(cache_key)
        if cached is not None:
            return cached
    payload = {
        "reqId": str(int(time.time() * 1000)),
        "req": "trim.file.checkUserACL",
        "appName": APP_NAME,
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
        s.settimeout(5)
        s.connect(API_SOCKET)
        s.sendall(req)
        chunks = []
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        s.close()
        raw = b"".join(chunks)
        payload = raw.split(b"\r\n\r\n", 1)[-1]
        result = json.loads(payload.decode("utf-8", "replace"))
        if result.get("code") != 0:
            log("ACL check failed: %s" % result.get("msg"))
            return False
        data = result.get("data") or {}
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            log("ACL check: unexpected response shape, denying")
            return False
        key = {"read": "readable", "write": "writable", "delete": "deletable"}.get(mode, "readable")
        result = bool(data.get(key, False))
        if cache_key is not None:
            _acl_cache_store(cache_key, result)
        return result
    except Exception as exc:
        # ACL 不可达必须拒绝，不能退化成所有人可读写。
        log("ACL check failed (%s), denying" % exc)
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

def _check_free_space(dest, need_bytes, job=None):
    """解压前检查目标盘剩余空间，不足则中止并给出明确提示。

    need_bytes 是预估的解压后总体积；再加一层预留空间给文件系统元数据与
    并发写入。取目标目录最近的存在祖先所在分区的 statvfs，兼容 dest 尚不存在
    的情况。statvfs 不可用（Windows 等）时不阻断，交给后续写入报错。
    """
    try:
        st = os.statvfs(nearest_existing(dest))
    except (AttributeError, OSError):
        return
    free = st.f_bavail * st.f_frsize   # 非 root 可用空间才算数
    need = need_bytes + EXTRACT_FREE_MARGIN
    if free >= need:
        return
    msg = ("目标磁盘剩余空间不足：需要约 %s（含 %s 预留），当前仅剩 %s，"
           "已中止解压，请先清理磁盘或更换输出目录"
           % (_human_bytes(need), _human_bytes(EXTRACT_FREE_MARGIN),
              _human_bytes(free)))
    if job is not None:
        _job_log(job, msg)
    raise ExtractLimitExceeded(msg)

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
    """网关对“已授权的共享目录根”有已知误报（writable=false，子目录正常）。

    fnOS 的授权按目录树继承，所以抽查最多 3 个已存在子目录：全部可写才认定该
    目录已授权。空目录没有可抽查的子目录、或任一子目录不可写时仍拒绝——
    宁可误拦，也不放行没有授权证据的写入。
    """
    if not os.path.isdir(path):
        return False
    children = _existing_child_dirs(path)
    if not children:
        return False
    if all(check_acl(child, uid, mode) is True for child in children):
        log("ACL: %s 被网关拒绝，但子目录均授予写权限，按授权继承放行" % path)
        return True
    return False


def acl_denied(path, uid, mode="read"):
    """网关 ACL 明确拒绝即拦下；尚未创建的新目标改问最近的已存在父目录。

    不再按属主或进程实际可写兜底：即使管理员/目录所有者，也要先被网关授予该路径
    的权限，否则进程权限会把文件写进没有单独授权的目录。路径不存在时网关同样
    返回 false，因此写入模式落不到目标时，只能以目标所在目录的权限为准，改问最近
    的已存在上级目录一次。开发开关下 check_acl 返回 None，视为放行。

    唯一的例外是网关对已授权共享目录根的已知误报：明确拒绝时，若该目录下已存在
    的子目录全部可写，按授权继承认定该目录已授权（见 _children_prove_grant）。
    该例外仅适用于写"已存在的目录本身"：新建目标（target != path）只能依赖最近
    存在父目录的明确授权，不得用子目录取证——父目录真无权限、仅个别子目录授权时，
    子目录取证会越权放行在父目录里新建文件。
    """
    if check_acl(path, uid, mode) is not False:
        return False
    if mode == "write":
        target = nearest_existing(path)
        if target != path and check_acl(target, uid, mode) is not False:
            return False
        # 子目录取证只对写已存在的目标目录本身生效；新建目标回退到了父目录，
        # 此处不得取证，否则会用子目录授权覆盖父目录的明确拒绝（越权新建）。
        if target == path and _children_prove_grant(target, uid, mode):
            return False
    log("ACL denied: %s uid=%s mode=%s" % (path, uid, mode))
    return True

