# —— 职责：任务队列：任务视图、worker、提交与调度 ——
def _clearable(job):
    result = job.get("result") or {}
    return (job.get("done") and job.get("ok") and not job.get("cancelled")
            and not result.get("partial") and not result.get("nestedPartial")
            and not result.get("skipped") and not result.get("originalDeleteError")
            and not job.get("_nested_retry"))


def sweep_jobs():
    now = time.time()
    with JOBS_LOCK:
        users = collections.defaultdict(list)
        for jid, job in list(JOBS.items()):
            if not job.get("done"):
                continue
            finished = job.get("finished") or now
            if now - finished > JOB_KEEP_SECONDS:
                JOBS.pop(jid)
            else:
                users[job.get("uid")].append((not _clearable(job), finished, jid))
        for rows in users.values():
            for _, _, jid in sorted(rows)[:max(0, len(rows) - JOB_MAX)]:
                JOBS.pop(jid)


_activity = threading.Event()
_active_file = os.path.join(os.path.dirname(TEMP_JOURNAL), "active-tasks.json")


def _checkpoint():
    # 只保存账号、任务编号、类型和开始时间，不保存可执行参数、标题或文件名。
    with JOBS_LOCK:
        rows = [[j["uid"], jid, j["kind"], j["started"]] for jid, j in JOBS.items()
                if not j.get("done") and valid_uid(j.get("uid"))]
    tmp = None
    try:
        if not rows:
            if os.path.exists(_active_file):
                os.unlink(_active_file)
            return
        folder = os.path.dirname(_active_file)
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder)
        with os.fdopen(fd, "w") as stream:
            json.dump(rows, stream)
        os.replace(tmp, _active_file)
        tmp = None
    except OSError:
        log("未能保存活动任务摘要")
    finally:
        if tmp:
            _unlink_quiet(tmp)


def _restore_interrupted():
    try:
        with open(_active_file) as stream:
            rows = json.load(stream)
        for uid, jid, kind, started in rows:
            if not valid_uid(uid) or kind not in ("extract", "archive", "test"):
                continue
            title = {"extract": "解压", "archive": "压缩", "test": "检测"}[kind]
            new = new_job(kind, title + " · " + str(jid)[:12], uid)
            _job_update(JOBS[new], queued=False, done=True, interrupted=True,
                        started=float(started), finished=time.time(),
                        error="服务重启前任务未结束。请检查输出目录，确认后手动重新提交。")
        _checkpoint()
    except (OSError, TypeError, ValueError):
        return


def _activity_writer():
    while True:
        _activity.wait()
        time.sleep(0.15)
        _activity.clear()
        _checkpoint()


def _job_state(job):
    if not job.get("done"):
        if job.get("_pwd_wait"):
            return "waiting"
        if job.get("queued"):
            return "queued"
        return "committing" if job.get("stage") == "正在提交文件" else "running"
    if job.get("interrupted"):
        return "interrupted"
    if job.get("cancelled"):
        return "cancelled"
    if job.get("needConfirm") or job.get("needPassword"):
        return "waiting"
    if job.get("ok"):
        return "success" if _clearable(job) else "partial"
    return "continued" if job.get("confirmResolved") else "failed"


def _history_maintenance():
    while True:
        time.sleep(60)
        sweep_jobs()
        with _SELECTION_LOCK:
            for key, row in list(_SELECTIONS.items()):
                if row[3] < time.monotonic():
                    _SELECTIONS.pop(key)


def _job_summary(job):
    result = job.get("result")
    return {"id": job["id"], "kind": job["kind"], "title": job["title"],
            "state": _job_state(job), "errorType": job.get("errorType"),
            "expiresAt": (job.get("finished") or 0) + JOB_KEEP_SECONDS if job.get("done") else None,
            "batchId": job.get("batchId"), "clearable": bool(_clearable(job)),
            "nestedTotal": (result or {}).get("nestedTotal", 0)}


def _summary_result(result):
    if not result:
        return result
    skip = {"nestedDetails", "nestedFailed", "nestedSkipped", "nestedDepthLimited",
            "outputLog", "corrupted", "entries"}
    if "dest" in result:
        skip.add("output")
    return {key: value for key, value in result.items() if key not in skip}


def _seal_job_params(params):
    """把提交参数里明文密码换成密文再存入 job，避免明文在 job 内存驻留 1 小时；体积超限确认后需原密码重提，故不能丢弃，且绝不进入 job_view。"""
    if not params:
        return None
    sealed = dict(params)
    pwd = sealed.get("password")
    if isinstance(pwd, str) and pwd:
        sealed["password"] = _vault_enc(pwd)
        # 标记过 Vault 条目 id：确认重提时据此还原，避免误把用户明文密码当密文。
        sealed["_sealedPassword"] = True
    return sealed

def _unseal_job_params(params):
    """取回 job 提交参数：若密码被封存则解密还原，供确认重提使用。"""
    if not params:
        return None
    out = dict(params)
    if out.pop("_sealedPassword", False):
        out["password"] = _vault_dec(out.get("password"))
    return out

def new_job(kind, title="", uid=None, params=None):
    jid = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        JOBS[jid] = {
            "id": jid, "kind": kind, "title": title or kind, "done": False, "ok": False,
            "progress": 0, "stage": "", "log": collections.deque(maxlen=300), "error": None, "result": None,
            "proc": None, "procs": [], "cancelled": False,
            "queued": True, "started": time.time(), "finished": None,
            "uid": str(uid) if uid is not None else None,
            # 保留提交参数供体积超限确认后重提：参数存在服务端，前端刷新（后端仍在）后依然能处理，不依赖前端 jobParams；密码封存为密文，避免明文长期驻留内存。
            "params": _seal_job_params(params),
        }
    sweep_jobs()
    _activity.set()
    return jid

def job_view(jid, uid=None, compact=False):
    with JOBS_LOCK:
        job = JOBS.get(jid)
        if not job:
            return None
        owner = job.get("uid")
        if owner is not None and str(uid) != owner:
            return None
        wait = job.get("_pwd_wait")
        return {
            **_job_summary(job),
            "done": job["done"], "ok": job["ok"], "progress": job["progress"],
            "stage": job.get("stage", ""),
            "log": [] if compact else list(job["log"])[-60:], "error": job["error"],
            "result": _summary_result(job["result"]) if compact else job["result"],
            "cancelled": job.get("cancelled", False),
            "queued": job.get("queued", False),
            "started": job.get("started", 0),
            "elapsed": round((job.get("finished") or time.time()) - job.get("started", 0), 1),
            # 需要密码时置位，界面据此弹输入框而非报错。
            "needPassword": job.get("needPassword", False),
            # 体积超限时置位，界面据此弹确认框让用户决定是否继续解压。
            "needConfirm": job.get("needConfirm", False),
            # 超限任务是否已被用户处理（继续或取消）：处理后前端不再弹框/标"待确认"，可显示终态，避免僵尸状态。
            "confirmResolved": job.get("confirmResolved", None),
            # 内层包等待输入密码时的提示（可选；前端据此弹密码框，不阻塞其他任务）。
            "passwordPrompt": ({"id": wait.get("promptId"), "name": wait.get("name") or "",
                                "message": wait.get("message") or ""} if wait else None),
        }

def list_jobs(uid=None, compact=False):
    """当前用户保留任务的快照，最新的在前，供监控面板使用。"""
    with JOBS_LOCK:
        ids = [jid for jid, j in JOBS.items() if j.get("uid") in (None, str(uid))]
    views = [job_view(jid, uid, compact) for jid in ids]
    views = [v for v in views if v]
    views.sort(key=lambda v: v.get("started", 0), reverse=True)
    return views

def worker(jid, fn, params):
    with JOBS_LOCK:
        job = JOBS.get(jid)
    if job is None:
        return
    _job_update(job, queued=False, _slot=getattr(_worker_local, "kind", None))
    # 排队中被取消则不起子进程，覆盖「已出队未开始」竞态。
    if job.get("cancelled"):
        _finish_batch_job(job)
        _job_update(job, error="任务已取消", done=True, finished=time.time(),
                    proc=None, procs=[])
        return
    try:
        result = fn(job, params)
        _job_update(job, result=result, ok=True, progress=100)
    except PasswordRequired as exc:
        _job_update(job, error=str(exc), needPassword=True)
        log("job %s needs password" % jid)
    except SizeConfirmRequired as exc:
        _job_update(job, error=str(exc), needConfirm=True,
                    result={"sizeBytes": exc.size_bytes})
        log("job %s needs size confirm" % jid)
    except Exception as exc:
        _run_partial_cleanup(job)
        if job.get("cancelled"):
            msg = "任务已取消"
        else:
            msg = "%s: %s" % (type(exc).__name__, exc)
        _job_update(job, error=msg, errorType=type(exc).__name__)
        log("job %s failed: %s" % (jid, type(exc).__name__))
    finally:
        _release_space(job)
        _job_pop(job, "_slot")
        if not (job.get("needPassword") or job.get("needConfirm")):
            _job_pop(job, "params")
        _job_pop(job, "_partial_cleanup")
        _finish_batch_job(job)
        _job_update(job, done=True, finished=time.time(), proc=None, procs=[])
        _release_claim(_job_pop(job, "_claim"))
        for tmp in _job_pop(job, "tempfiles", []):
            _unlink_quiet(tmp)

_worker_local = threading.local()
_slot_changed = threading.Condition(PARALLEL_LOCK)
_waiters = 0
_resuming = collections.Counter()


@contextlib.contextmanager
def _yield_slot(job):
    """等待交互时只保留栈，归还执行配额。继续前重新取得原类别名额。"""
    global _RUNNING, _RUNNING_LIGHT, _waiters
    kind = job.get("_slot")
    if not kind:
        yield
        return
    with _slot_changed:
        if _waiters >= 32:
            raise RuntimeError("等待输入的任务太多，请先处理已有任务后重试")
        _waiters += 1
        if kind == "heavy":
            _RUNNING -= 1
        else:
            _RUNNING_LIGHT -= 1
        _slot_changed.notify_all()
        pump_jobs_locked()
    try:
        yield
    finally:
        with _slot_changed:
            _resuming[kind] += 1
            while not job.get("cancelled") and (
                    _RUNNING >= heavy_limit() if kind == "heavy" else
                    _RUNNING_LIGHT >= light_limit(_RUNNING)):
                _slot_changed.wait(0.5)
            _resuming[kind] -= 1
            _waiters -= 1
            if kind == "heavy":
                _RUNNING += 1
            else:
                _RUNNING_LIGHT += 1


def submit_job(jid, fn, params):
    """将任务排队，并在对应类别的槽位空闲时启动它。"""
    kind = job_slot_kind(fn, params)
    with PARALLEL_LOCK:
        _JOB_QUEUE.append((jid, fn, params, kind))
        pump_jobs_locked()

def pump_jobs():
    with PARALLEL_LOCK:
        pump_jobs_locked()

_last_owner = {}


def pump_jobs_locked():
    """按类别启动任务，调用方须持有 PARALLEL_LOCK；扫整队挑第一个能进槽的任务而非 popleft，heavy 占满时后面的 light 仍能启动。"""
    global _RUNNING, _RUNNING_LIGHT
    heavy_cap = heavy_limit()
    started = True
    while started and _JOB_QUEUE and _waiters < 32:
        started = False
        # 每轮按 heavy 占用重算 light 配额，启动后 break 重来。
        light_lim = light_limit(_RUNNING)
        # 按类别轮换账号，同一账号内部保持队列顺序。
        for item in sorted(_JOB_QUEUE, key=lambda it: _last_owner.get(it[3]) == it[2].get("uid")):
            jid, fn, params, kind = item
            if _resuming[kind]:
                continue
            if kind == "heavy":
                if _RUNNING >= heavy_cap:
                    continue
                _RUNNING += 1
            else:
                if _RUNNING_LIGHT >= light_lim:
                    continue
                _RUNNING_LIGHT += 1
            _last_owner[kind] = params.get("uid")
            _JOB_QUEUE.remove(item)
            started = True
            _spawn_worker(jid, fn, params, kind)
            break

def _spawn_worker(jid, fn, params, kind):
    def run():
        _worker_local.kind = kind
        try:
            worker(jid, fn, params)
        finally:
            _activity.set()
            global _RUNNING, _RUNNING_LIGHT
            with PARALLEL_LOCK:
                if kind == "heavy":
                    _RUNNING -= 1
                else:
                    _RUNNING_LIGHT -= 1
                _slot_changed.notify_all()
                pump_jobs_locked()
    threading.Thread(target=run, daemon=True).start()

def job_queue_info():
    with PARALLEL_LOCK:
        return {"max": get_parallel(), "running": _RUNNING,
                "queued": len(_JOB_QUEUE),
                "lightMax": light_limit(_RUNNING), "lightRunning": _RUNNING_LIGHT}


# MP4 头伪装 ZIP 时，从文件头往后有界扫描 PK 魔数的上限（16 MiB）。
MP4_ZIP_SCAN_LIMIT = ZIP_PREFIX_SCAN

