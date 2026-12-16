# —— 职责：任务队列：任务视图、worker、提交与调度 ——
def sweep_jobs():
    """清理旧的已完成任务，使长时间运行的服务不会无限膨胀。"""
    now = time.time()
    with JOBS_LOCK:
        dead = [jid for jid, j in JOBS.items()
                if j.get("done") and now - j.get("finished", now) > JOB_KEEP_SECONDS]
        for jid in dead:
            JOBS.pop(jid, None)
        if len(JOBS) > JOB_MAX:
            finished = sorted((j.get("finished", 0), jid) for jid, j in JOBS.items() if j.get("done"))
            for _, jid in finished[:len(JOBS) - JOB_MAX]:
                JOBS.pop(jid, None)

def _seal_job_params(params):
    """把提交参数里明文密码换成密文再存入 job，避免明文在 job 内存驻留 1 小时。

    体积超限确认后需要原密码重新提交，故不能简单丢弃；用密码库同一把密钥加密，
    仅服务端可读，且绝不进入 job_view（响应里从不含 params）。
    """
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
            "queued": True, "started": time.time(), "finished": None,  # queued→False，worker 启动时改为 False
            "uid": str(uid) if uid is not None else None,
            # 保留提交参数：体积超限确认后可据此重新提交。参数存在服务端，
            # 前端重开（仅刷新 Web、后端仍在）后依然能处理，不依赖前端内存里的 jobParams。
            # 密码封存为密文，避免明文长期驻留内存。
            "params": _seal_job_params(params),
        }
    sweep_jobs()
    return jid

def job_view(jid, uid=None):
    with JOBS_LOCK:
        job = JOBS.get(jid)
        if not job:
            return None
        owner = job.get("uid")
        if owner is not None and str(uid) != owner:
            return None
        wait = job.get("_pwd_wait")
        return {
            "id": job["id"], "kind": job["kind"], "title": job.get("title", job["kind"]),
            "done": job["done"], "ok": job["ok"], "progress": job["progress"],
            "stage": job.get("stage", ""),
            "log": list(job["log"])[-60:], "error": job["error"], "result": job["result"],
            "cancelled": job.get("cancelled", False),
            "queued": job.get("queued", False),
            "started": job.get("started", 0),
            "elapsed": round((job.get("finished") or time.time()) - job.get("started", 0), 1),
            # 需要密码时置位，界面据此弹输入框而非报错。
            "needPassword": job.get("needPassword", False),
            # 体积超限时置位，界面据此弹确认框让用户决定是否继续解压。
            "needConfirm": job.get("needConfirm", False),
            # 超限任务是否已被用户处理（确认继续或取消）。处理后前端不再弹框/标"待确认"，
            # 可据此显示"已确认继续解压"/"已取消"等终态，避免僵尸状态。
            "confirmResolved": job.get("confirmResolved", None),
            # 内层包等待输入密码时的提示（可选；前端据此弹密码框，不阻塞其他任务）。
            "passwordPrompt": ({"id": wait.get("promptId"), "name": wait.get("name") or "",
                                "message": wait.get("message") or ""} if wait else None),
        }

def list_jobs(uid=None):
    """当前用户保留任务的快照，最新的在前，供监控面板使用。"""
    with JOBS_LOCK:
        ids = list(JOBS)
    views = [job_view(jid, uid) for jid in ids]
    views = [v for v in views if v]
    views.sort(key=lambda v: v.get("started", 0), reverse=True)
    return views

def worker(jid, fn, params):
    with JOBS_LOCK:
        job = JOBS.get(jid)
    if job is None:
        return
    _job_update(job, queued=False)   # 已占用槽位，真正开始运行
    # 排队中被取消则不起子进程，覆盖「已出队未开始」竞态。
    if job.get("cancelled"):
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
        _job_update(job, error=msg)
        log("job %s failed: %s" % (jid, msg))
    finally:
        _job_pop(job, "_partial_cleanup")
        _job_update(job, done=True, finished=time.time(), proc=None, procs=[])
        _release_claim(_job_pop(job, "_claim"))
        for tmp in _job_pop(job, "tempfiles", []):
            _unlink_quiet(tmp)

def submit_job(jid, fn, params):
    """将任务排队，并在对应类别的槽位空闲时启动它。"""
    kind = job_slot_kind(fn, params)
    with PARALLEL_LOCK:
        _JOB_QUEUE.append((jid, fn, params, kind))
        pump_jobs_locked()

def pump_jobs():
    with PARALLEL_LOCK:
        pump_jobs_locked()

def pump_jobs_locked():
    """按类别启动任务，调用方须持有 PARALLEL_LOCK。

    扫整队挑第一个能进槽的任务而非 popleft，heavy 占满时后面的 light 仍能启动。
    """
    global _RUNNING, _RUNNING_LIGHT
    heavy_limit = get_parallel()
    started = True
    while started and _JOB_QUEUE:
        started = False
        # 每轮按 heavy 占用重算 light 配额，启动后 break 重来。
        light_lim = light_limit(_RUNNING)
        for item in list(_JOB_QUEUE):
            jid, fn, params, kind = item
            if kind == "heavy":
                if _RUNNING >= heavy_limit:
                    continue
                _RUNNING += 1
            else:
                if _RUNNING_LIGHT >= light_lim:
                    continue
                _RUNNING_LIGHT += 1
            _JOB_QUEUE.remove(item)
            started = True
            _spawn_worker(jid, fn, params, kind)
            break   # 计数已变，重新扫描

def _spawn_worker(jid, fn, params, kind):
    def run():
        try:
            worker(jid, fn, params)
        finally:
            global _RUNNING, _RUNNING_LIGHT
            with PARALLEL_LOCK:
                if kind == "heavy":
                    _RUNNING -= 1
                else:
                    _RUNNING_LIGHT -= 1
                pump_jobs_locked()   # 释放槽位后拉起下一个
    threading.Thread(target=run, daemon=True).start()

def job_queue_info():
    with PARALLEL_LOCK:
        return {"max": get_parallel(), "running": _RUNNING,
                "queued": len(_JOB_QUEUE),
                "lightMax": light_limit(_RUNNING), "lightRunning": _RUNNING_LIGHT}

# 操作

# MP4 头伪装 ZIP 时，从文件头往后有界扫描 PK 魔数的上限（16 MiB）。
MP4_ZIP_SCAN_LIMIT = ZIP_PREFIX_SCAN  # 统一取上面的命名常量


