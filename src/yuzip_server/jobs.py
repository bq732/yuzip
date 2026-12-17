# —— 职责：任务队列：任务视图、worker、提交与调度 ——

import collections
import threading
import time
import uuid

from . import config as _yz_config

def sweep_jobs():
    """清理旧的已完成任务，使长时间运行的服务不会无限膨胀。"""
    now = time.time()
    with _yz_core.JOBS_LOCK:
        dead = [jid for jid, j in _yz_core.JOBS.items()
                if j.get("done") and now - j.get("finished", now) > _yz_core.JOB_KEEP_SECONDS]
        for jid in dead:
            _yz_core.JOBS.pop(jid, None)
        if len(_yz_core.JOBS) > _yz_core.JOB_MAX:
            finished = sorted((j.get("finished", 0), jid) for jid, j in _yz_core.JOBS.items() if j.get("done"))
            for _, jid in finished[:len(_yz_core.JOBS) - _yz_core.JOB_MAX]:
                _yz_core.JOBS.pop(jid, None)

def _seal_job_params(params):
    """把提交参数里明文密码换成密文再存入 job，避免明文在 job 内存驻留 1 小时；体积超限确认后需原密码重提，故不能丢弃，且绝不进入 job_view。"""
    if not params:
        return None
    sealed = dict(params)
    pwd = sealed.get("password")
    if isinstance(pwd, str) and pwd:
        sealed["password"] = _yz_vault._vault_enc(pwd)
        # 标记过 Vault 条目 id：确认重提时据此还原，避免误把用户明文密码当密文。
        sealed["_sealedPassword"] = True
    return sealed

def _unseal_job_params(params):
    """取回 job 提交参数：若密码被封存则解密还原，供确认重提使用。"""
    if not params:
        return None
    out = dict(params)
    if out.pop("_sealedPassword", False):
        out["password"] = _yz_vault._vault_dec(out.get("password"))
    return out

def ephemeral_job(kind="list"):
    """临时任务载体：供不经过 worker 的同步接口（列目录/批量预检）直接调用。"""
    return {"id": "-", "kind": kind, "progress": 0, "log": [],
            "proc": None, "procs": [], "cancelled": False}

def new_job(kind, title="", uid=None, params=None):
    jid = uuid.uuid4().hex[:12]
    with _yz_core.JOBS_LOCK:
        _yz_core.JOBS[jid] = {
            "id": jid, "kind": kind, "title": title or kind, "done": False, "ok": False,
            "progress": 0, "stage": "", "log": collections.deque(maxlen=300), "error": None, "result": None,
            "proc": None, "procs": [], "cancelled": False,
            "queued": True, "started": time.time(), "finished": None,
            "uid": str(uid) if uid is not None else None,
            # 保留提交参数供体积超限确认后重提：参数存在服务端，前端刷新（后端仍在）后依然能处理，不依赖前端 jobParams；密码封存为密文，避免明文长期驻留内存。
            "params": _seal_job_params(params),
        }
    sweep_jobs()
    return jid

def job_view(jid, uid=None):
    with _yz_core.JOBS_LOCK:
        job = _yz_core.JOBS.get(jid)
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
            # 超限任务是否已被用户处理（继续或取消）：处理后前端不再弹框/标"待确认"，可显示终态，避免僵尸状态。
            "confirmResolved": job.get("confirmResolved", None),
            # 内层包等待输入密码时的提示（可选；前端据此弹密码框，不阻塞其他任务）。
            "passwordPrompt": ({"id": wait.get("promptId"), "name": wait.get("name") or "",
                                "message": wait.get("message") or ""} if wait else None),
        }

def _job_result_summary(result):
    """列表轮询只回结果里的展示字段，避免大结果/日志整包往返。"""
    if not isinstance(result, dict):
        return None
    keys = ("dest", "files", "volumes", "output", "note", "filenameEncoding")
    out = {k: result[k] for k in keys if k in result}
    return out or None

def _light_job_view(job):
    """轻量任务视图：不含 log/result/params，调用方已持有 JOBS_LOCK。"""
    wait = job.get("_pwd_wait")
    view = {
        "id": job["id"], "kind": job["kind"], "title": job.get("title", job["kind"]),
        "done": job["done"], "ok": job["ok"], "progress": job["progress"],
        "stage": job.get("stage", ""),
        "error": job["error"],
        "cancelled": job.get("cancelled", False),
        "queued": job.get("queued", False),
        "started": job.get("started", 0),
        "elapsed": round((job.get("finished") or time.time()) - job.get("started", 0), 1),
        "needPassword": job.get("needPassword", False),
        "needConfirm": job.get("needConfirm", False),
        "confirmResolved": job.get("confirmResolved", None),
        "passwordPrompt": ({"id": wait.get("promptId"), "name": wait.get("name") or "",
                            "message": wait.get("message") or ""} if wait else None),
    }
    summary = _job_result_summary(job.get("result"))
    if summary is not None:
        view["summary"] = summary
    return view

def list_jobs(uid=None):
    """当前用户保留任务的快照，最新的在前，供监控面板使用。"""
    uid_s = str(uid) if uid is not None else None
    with _yz_core.JOBS_LOCK:
        views = []
        for job in _yz_core.JOBS.values():
            owner = job.get("uid")
            if owner is not None and (uid_s is None or str(owner) != uid_s):
                continue
            views.append(_light_job_view(job))
    views.sort(key=lambda v: v.get("started", 0), reverse=True)
    return views

def worker(jid, fn, params):
    with _yz_core.JOBS_LOCK:
        job = _yz_core.JOBS.get(jid)
    if job is None:
        return
    _yz_core._job_update(job, queued=False)
    # 排队中被取消则不起子进程，覆盖「已出队未开始」竞态。
    if job.get("cancelled"):
        _yz_core._job_update(job, error="任务已取消", done=True, finished=time.time(),
                    proc=None, procs=[])
        return
    try:
        result = fn(job, params)
        _yz_core._job_update(job, result=result, ok=True, progress=100)
    except _yz_http_helpers.PasswordRequired as exc:
        _yz_core._job_update(job, error=str(exc), needPassword=True)
        _yz_http_helpers.log("job %s needs password" % jid)
    except _yz_extract.SizeConfirmRequired as exc:
        _yz_core._job_update(job, error=str(exc), needConfirm=True,
                    result={"sizeBytes": exc.size_bytes})
        _yz_http_helpers.log("job %s needs size confirm" % jid)
    except Exception as exc:
        _yz_extract._discard_job_stage(job)
        if job.get("cancelled"):
            msg = "任务已取消"
        else:
            msg = "%s: %s" % (type(exc).__name__, exc)
        _yz_core._job_update(job, error=msg)
        _yz_http_helpers.log("job %s failed: %s" % (jid, msg))
    finally:
        _yz_core._job_update(job, done=True, finished=time.time(), proc=None, procs=[])
        _yz_archive._release_claim(_yz_core._job_pop(job, "_claim"))
        _yz_vault._unlink_many_quiet(_yz_core._job_pop(job, "tempfiles", []))

def submit_job(jid, fn, params):
    """将任务排队，并在对应类别的槽位空闲时启动它。"""
    kind = _yz_core.job_slot_kind(fn, params)
    with _yz_core.PARALLEL_LOCK:
        _yz_core._JOB_QUEUE.append((jid, fn, params, kind))
        pump_jobs_locked()

def pump_jobs():
    with _yz_core.PARALLEL_LOCK:
        pump_jobs_locked()

def pump_jobs_locked():
    """按类别启动任务，调用方须持有 PARALLEL_LOCK；扫整队挑第一个能进槽的任务而非 popleft，heavy 占满时后面的 light 仍能启动。"""
    heavy_cap = _yz_core.heavy_limit()
    started = True
    while started and _yz_core._JOB_QUEUE:
        started = False
        # 每轮按 heavy 占用重算 light 配额，启动后 break 重来。
        light_lim = _yz_core.light_limit(_yz_core._RUNNING)
        for item in list(_yz_core._JOB_QUEUE):
            jid, fn, params, kind = item
            if kind == "heavy":
                if _yz_core._RUNNING >= heavy_cap:
                    continue
                _yz_core._RUNNING += 1
            else:
                if _yz_core._RUNNING_LIGHT >= light_lim:
                    continue
                _yz_core._RUNNING_LIGHT += 1
            _yz_core._JOB_QUEUE.remove(item)
            started = True
            _spawn_worker(jid, fn, params, kind)
            break

def _spawn_worker(jid, fn, params, kind):
    def run():
        try:
            worker(jid, fn, params)
        finally:
            with _yz_core.PARALLEL_LOCK:
                if kind == "heavy":
                    _yz_core._RUNNING -= 1
                else:
                    _yz_core._RUNNING_LIGHT -= 1
                pump_jobs_locked()
    threading.Thread(target=run, daemon=True).start()

def job_queue_info():
    with _yz_core.PARALLEL_LOCK:
        return {"max": _yz_core.get_parallel(), "running": _yz_core._RUNNING,
                "queued": len(_yz_core._JOB_QUEUE),
                "lightMax": _yz_core.light_limit(_yz_core._RUNNING), "lightRunning": _yz_core._RUNNING_LIGHT}


# MP4 头伪装 ZIP 时，从文件头往后有界扫描 PK 魔数的上限（16 MiB）。
MP4_ZIP_SCAN_LIMIT = _yz_config.ZIP_PREFIX_SCAN
