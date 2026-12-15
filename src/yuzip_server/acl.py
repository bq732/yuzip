# —— 职责：ACL 实现：缓存、check_acl、路径权限复核 ——
# ACL 查询结果短 TTL 缓存：browse 大目录会对每个条目各做一次 unix-socket 往返，
# 串行下千级条目要数秒且阻塞请求线程。只缓存读模式（写/删权限每次实时查询，收紧安全面）。
ACL_CACHE_TTL = float(os.environ.get("YUZIP_ACL_CACHE_TTL", "10"))
ACL_POOL_SIZE = int(os.environ.get("YUZIP_ACL_POOL_SIZE", "16"))  # 目录浏览/统计并发上限
_ACL_CACHE = {}
_ACL_CACHE_LOCK = threading.Lock()

def _dev_no_acl(token=None):
    """是否显式打开了本地开发 ACL 旁路（无网关 token + 开发开关）。

    check_acl 与 acl_denied 的 None 判定共用此逻辑，集中一处避免 env 配置漂移。
    生产环境 token 存在时恒为 False，未知状态绝不 fail-open。
    """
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
    with _ACL_CACHE_LOCK:
        _ACL_CACHE[cache_key] = (time.monotonic() + ACL_CACHE_TTL, value)

def check_acl(path, uid, mode="read"):
    """为当前网关用户调用 trim.file.checkUserACL：True 允许、False 拒绝。

    默认拒绝失败关闭；只有显式打开开发开关且没有网关 token 时才返回 None。
    """
    token = os.environ.get("TRIM_API_TOKEN", "")
    if not token:
        if _dev_no_acl(token):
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
    # 无需 os.path.isdir 预判：_existing_child_dirs 内部已 scandir，空目录/非目录
    # 都返回空列表早早退出，省掉一次 stat。
    children = _existing_child_dirs(path)
    if not children:
        return False
    if all(check_acl(child, uid, mode) is True for child in children):
        log("ACL: %s 被网关拒绝，但子目录均授予写权限，按授权继承放行" % path)
        return True
    return False


# 授权根单一缓存：大目录浏览时数百条目共享一次 stat/read/realpath 结果。
# 缓存键为「两个 env 快照 + 授权文件 mtime」签名：用户改/撤销授权令 mtime 变化即
# 立即失效重算，无需 TTL 兜底，不引入授权生效延迟。None/[]/[...] 三级语义完整保留
# （None=无配置来源跳过边界检查；[]=零授权 fail-closed；[...]=正常边界）。
_AUTH_ROOTS_CACHE = {"sig": None, "roots": None}
_AUTH_ROOTS_LOCK = threading.Lock()


def _auth_paths_file():
    """config_callback 落盘的授权路径文件；按当前 TRIM_PKGVAR 计算。"""
    return os.path.join(os.environ.get("TRIM_PKGVAR") or "/tmp/YuZip-var",
                        "accessible_paths")


def _authorized_roots():
    """返回应用被授权可访问的目录根（realpath 规范化、去重、保序）。

    fnOS 把"用户授权给本应用的个人目录"与"应用声明的共享目录"分别通过
    TRIM_DATA_ACCESSIBLE_PATHS / TRIM_DATA_SHARE_PATHS 注入进程，均为冒号分隔的
    多条路径。checkUserACL 只判断系统用户自身的 OS 权限（管理员/属主对任意路径
    writable=true），并不包含"本应用是否被授权访问这个目录"这一层——这正是
    "在任意目录都能写入"的根因。因此必须在这里把路径额外限制到授权根内。

    环境变量是进程启动时注入的快照；用户在应用设置里改授权后，cmd/config_callback
    会把最新路径写入 accessible_paths 文件。文件一旦存在即视为用户改过授权的权威
    来源、忽略 env 快照——这样新增目录和被撤销的目录都能即时生效；文件不存在时
    才回退到 env 注入的启动快照。

    返回值：None = 没有任何配置来源（dev/test，跳过边界检查）；
    [] = 有配置但零授权（fail-closed，拒绝一切）；[...] = 正常边界 enforcement。
    """
    # 大目录浏览会对成百上千个条目各调一次 acl_denied → 本函数。若每次都
    # stat 授权文件并对候选根逐一 realpath，累积的系统调用会拖慢响应。这里按
    # 「环境变量快照 + 授权文件 mtime」做签名缓存：签名变化（含用户改授权/
    # 撤销导致的文件 mtime 变化）立即失效重算，不用 TTL，不引入授权生效延迟。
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
        # 串行化读盘+缓存：browse 大目录并发调用时，若各自 stat->read->store 不加锁，
        # 慢线程可能用过期的旧根覆盖快线程刚写入的新根，使撤销的授权重新生效。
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
            # 环境变量注入的是冒号分隔的多条路径。
            candidates = []
            for var in (env_a, env_s):
                for part in var.split(":"):
                    part = part.strip()
                    if part:
                        candidates.append(part)
        else:
            roots = None   # 无任何配置来源：dev/test 场景，跳过边界检查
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
    """路径是否落在应用授权目录内。

    True  = 在授权根内；
    False = 已配置授权但路径不在其中，或授权为空（越界/无授权，须拒绝）；
    None  = 完全没有配置来源（dev/test），无法据此判断，跳过检查。

    必须现算 realpath：候选路径本身可能是软链（如浏览项指向授权根之外），省略
    会 fail-open。统一走 realpath 同时消解符号链接与 ..，按完整目录边界比较，
    避免 /vol1/share 的前缀误放行 /vol1/share-other。
    """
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
    """网关 ACL 明确拒绝即拦下；尚未创建的新目标改问最近的已存在父目录。

    不再按属主或进程实际可写兜底：即使管理员/目录所有者，也要先被网关授予该路径
    的权限，否则进程权限会把文件写进没有单独授权的目录。路径不存在时网关同样
    返回 false，因此写入模式落不到目标时，只能以目标所在目录的权限为准，改问最近
    的已存在上级目录一次。开发开关下 check_acl 返回 None，视为放行。

     第一层还会按 fnOS 注入的应用授权目录（TRIM_DATA_ACCESSIBLE_PATHS /
    TRIM_DATA_SHARE_PATHS）做边界检查：网关用户权限再高，路径不在授权根内也拒绝。

    唯一的例外是网关对已授权共享目录根的已知误报：明确拒绝时，若该目录下已存在
    的子目录全部可写，按授权继承认定该目录已授权（见 _children_prove_grant）。
    该例外仅适用于写"已存在的目录本身"：新建目标（target != path）只能依赖最近
    存在父目录的明确授权，不得用子目录取证——父目录真无权限、仅个别子目录授权时，
    子目录取证会越权放行在父目录里新建文件。
    """
    # 第一层：应用授权目录边界。checkUserACL 只反映系统用户 OS 权限，管理员对
    # 任意路径 writable=true；这里按网关注入的授权根把路径限制住，边界外一律拒绝。
    within = _within_authorized(path)
    if within is False:
        log("ACL denied: %s uid=%s mode=%s (outside authorized roots)" % (path, uid, mode))
        return True

    verdict = check_acl(path, uid, mode)
    if verdict is True:
        # 只有网关明确授权才放行。
        return False
    if verdict is None:
        # check_acl 仅在「无网关 token + 显式开发开关」时返回 None。此处再确认一次
        # 旁路确实激活，避免任何意外的 None（未知状态）被当成授权（fail-open）：
        # 生产环境 token 存在时该条件恒为假，None 一律拒绝。
        if _dev_no_acl():
            return False
        log("ACL denied: %s uid=%s mode=%s (unknown verdict)" % (path, uid, mode))
        return True
    # verdict is False：网关明确拒绝，下面尝试授权继承取证（仅限写已存在目录本身）。
    if mode == "write":
        target = nearest_existing(path)
        if target != path and check_acl(target, uid, mode) is True:
            # 回退到的父目录也必须仍在授权边界内，避免经父目录越权写到边界外。
            if _within_authorized(target) is not False:
                return False
        # 子目录取证只对写已存在的目标目录本身生效；新建目标回退到了父目录，
        # 此处不得取证，否则会用子目录授权覆盖父目录的明确拒绝（越权新建）。
        if target == path and _children_prove_grant(target, uid, mode):
            return False
    log("ACL denied: %s uid=%s mode=%s" % (path, uid, mode))
    return True
