# —— 职责：任务队列：任务视图、worker、提交与调度 ——
import collections
import contextlib
import copy
import json
import os
import tempfile
import threading
import time
import uuid
from . import config as _yz_config
from . import core as _yz_core
from . import vault as _yz_vault

def _clearable(job):
    """已结束且无需处理、可随「清除已结束任务」批量移除的记录。"""
    result = job.get("result") or {}
    if not job.get("done") or job.get("_nested_retry"):
        return False
    if (result.get("partial") or result.get("nestedPartial") or result.get("skipped")
            or result.get("originalDeleteError") or result.get("originalDeferred")):
        return False
    if job.get("ok") and not job.get("cancelled"):
        return True
    # 已停止或已确认继续/取消的任务没有待处理动作；失败、中断、待输入与待确认仍需保留。
    return bool(job.get("cancelled") or job.get("confirmResolved"))


def _failed_retryable(job):
    """失败任务保留了提交参数时允许直接重试（如磁盘空间不足、权限或冲突处理后）。"""
    return bool(job.get("done") and not job.get("ok") and not job.get("cancelled")
                and not job.get("interrupted") and not job.get("needPassword")
                and not job.get("needConfirm") and job.get("params") is not None)


def sweep_jobs():
    now = time.time()
    with _yz_core.JOBS_LOCK:
        users = collections.defaultdict(list)
        for jid, job in list(_yz_core.JOBS.items()):
            if not job.get("done") or (job.get("result") or {}).get("originalDeferred"):
                continue
            finished = job.get("finished") or now
            if now - finished > _yz_core.JOB_KEEP_SECONDS:
                _yz_core.JOBS.pop(jid)
            else:
                users[job.get("uid")].append((not _clearable(job), finished, jid))
        for rows in users.values():
            for _, _, jid in sorted(rows)[:max(0, len(rows) - _yz_core.JOB_MAX)]:
                _yz_core.JOBS.pop(jid)


_activity = threading.Event()
_writer_stop = threading.Event()
_writer_thread = None
_checkpoint_lock = threading.Lock()
_active_file = os.path.join(os.path.dirname(_yz_vault.TEMP_JOURNAL), "active-tasks.json")


def _checkpoint():
    # 只保存账号、任务编号、类型和开始时间，不保存可执行参数、标题或文件名。
    with _checkpoint_lock:
        with _yz_core.JOBS_LOCK:
            rows = [[j["uid"], jid, j["kind"], j["started"]] for jid, j in _yz_core.JOBS.items()
                    if not j.get("done") and _yz_core.valid_uid(j.get("uid"))]
        _write_checkpoint(rows)


def _write_checkpoint(rows):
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
        _yz_http_helpers.log("未能保存活动任务摘要")
    finally:
        if tmp:
            _yz_vault._unlink_quiet(tmp)


def _restore_interrupted():
    try:
        with open(_active_file) as stream:
            rows = json.load(stream)
        for uid, jid, kind, started in rows:
            if not _yz_core.valid_uid(uid) or kind not in ("extract", "archive", "test"):
                continue
            title = {"extract": "解压", "archive": "压缩", "test": "检测"}[kind]
            new = new_job(kind, title + " · " + str(jid)[:12], uid)
            _yz_core._job_update(_yz_core.JOBS[new], queued=False, done=True, interrupted=True,
                        started=float(started), finished=time.time(),
                        error="服务重启前任务未结束。请检查输出目录，确认后手动重新提交。")
        _checkpoint()
    except (OSError, TypeError, ValueError):
        return


def _activity_writer():
    while not _writer_stop.is_set():
        if not _activity.wait(0.25):
            continue
        if _writer_stop.is_set():
            break
        time.sleep(0.15)
        _activity.clear()
        if not _writer_stop.is_set():
            _checkpoint()


def start_activity_writer():
    global _writer_thread
    _writer_stop.clear()
    _writer_thread = threading.Thread(target=_activity_writer, daemon=True)
    _writer_thread.start()


def stop_activity_writer():
    _writer_stop.set()
    _activity.set()
    thread = _writer_thread
    if thread is not None:
        thread.join(timeout=1.0)


def _job_state(job):
    if not job.get("done"):
        if job.get("_pwd_wait"):
            return "waiting"
        if job.get("queued"):
            return "queued"
        return "committing" if (job.get("stage") or "").endswith("正在提交文件") else "running"
    if job.get("interrupted"):
        return "interrupted"
    if job.get("cancelled"):
        return "cancelled"
    if job.get("needConfirm") or job.get("needPassword"):
        return "waiting"
    if job.get("ok"):
        if (job.get("result") or {}).get("originalDeferred"):
            return "settling"
        return "success" if _clearable(job) else "partial"
    return "continued" if job.get("confirmResolved") else "failed"


def _history_maintenance():
    while True:
        time.sleep(60)
        sweep_jobs()
        with _yz_listing._SELECTION_LOCK:
            for key, row in list(_yz_listing._SELECTIONS.items()):
                if row[3] < time.monotonic():
                    _yz_listing._SELECTIONS.pop(key)


def _job_summary(job):
    result = job.get("result")
    return {"id": job["id"], "kind": job["kind"], "title": job["title"],
            "retryable": bool(job.get("needPassword") or job.get("needConfirm")
                              or job.get("_nested_retry") or _failed_retryable(job)),
            "errorCode": job.get("errorCode"),
            "state": _job_state(job), "errorType": job.get("errorType"),
            "expiresAt": ((job.get("finished") or 0) + _yz_core.JOB_KEEP_SECONDS
                          if job.get("done") and not (result or {}).get("originalDeferred") else None),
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
    """把提交参数里的明文密码换成密文再存入 job；绝不进入 job_view。"""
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

def new_job(kind, title="", uid=None, params=None):
    jid = uuid.uuid4().hex[:12]
    with _yz_core.JOBS_LOCK:
        _yz_core.JOBS[jid] = {
            "id": jid, "kind": kind, "title": title or kind, "done": False, "ok": False,
            "progress": 0, "stage": "", "log": collections.deque(maxlen=300), "error": None, "result": None,
            "proc": None, "procs": [], "cancelled": False,
            "queued": True, "started": time.time(), "finished": None,
            "uid": str(uid) if uid is not None else None,
            # 保留提交参数供超限确认后重提；密码存密文，避免明文驻留。
            "params": _seal_job_params(params),
        }
    sweep_jobs()
    _activity.set()
    return jid

def job_view(jid, uid=None, compact=False):
    with _yz_core.JOBS_LOCK:
        job = _yz_core.JOBS.get(jid)
        if not job:
            return None
        owner = job.get("uid")
        if owner is not None and str(uid) != owner:
            return None
        wait = job.get("_pwd_wait")
        return {
            **_job_summary(job),
            "done": job["done"], "ok": job["ok"], "progress": job["progress"],
            "speedMBps": (0.0 if job["done"] or not job.get("_speed_bps")
                          or time.monotonic() - job.get("_speed_t", 0) > 3.0
                          else round(job["_speed_bps"] / 1048576.0, 1)),
            "stage": job.get("stage", ""),
            "runSeconds": job.get("runSeconds"),
            "timings": None if compact else dict(job.get("_timings", {})),
            "log": [] if compact else list(job["log"])[-60:], "error": job["error"],
            "result": (_summary_result(job["result"]) if compact
                       else copy.deepcopy(job["result"])),
            "cancelled": job.get("cancelled", False),
            "queued": job.get("queued", False),
            "started": job.get("started", 0),
            "elapsed": round((job.get("finished") or time.time()) - job.get("started", 0), 1),
            # 需要密码时置位，界面据此弹输入框而非报错。
            "needPassword": job.get("needPassword", False),
            # 体积超限时置位，界面据此弹确认框让用户决定是否继续解压。
            "needConfirm": job.get("needConfirm", False),
            # 超限任务是否已处理（继续/取消），处理后不再弹框。
            "confirmResolved": job.get("confirmResolved", None),
            # 内层包等待输入密码时的提示（可选；前端据此弹密码框，不阻塞其他任务）。
            "passwordPrompt": ({"id": wait.get("promptId"), "name": wait.get("name") or "",
                                "message": wait.get("message") or ""} if wait else None),
            # 只回显提交时的路径，供前端重新输入密码时判断会话密码归属，不回显任何密码参数。
            "path": ((job.get("params") or {}).get("path") or ""),
        }

def _list_jobs(uid=None, compact=False, limit=None):
    with _yz_core.JOBS_LOCK:
        owned = [(jid, job) for jid, job in _yz_core.JOBS.items()
                 if job.get("uid") in (None, str(uid))]
        if compact and limit is not None:
            active = []
            history = []
            for jid, job in owned:
                item = (jid, job.get("started", 0))
                if not job.get("done") or not _clearable(job):
                    active.append(item)
                else:
                    history.append(item)
            active.sort(key=lambda item: item[1], reverse=True)
            history.sort(key=lambda item: item[1], reverse=True)
            more = len(history) > limit
            ids = [jid for jid, _ in active] + [jid for jid, _ in history[:limit]]
        else:
            ids = [jid for jid, _ in owned]
            more = False
    views = [job_view(jid, uid, compact) for jid in ids]
    views = [v for v in views if v]
    if not (compact and limit is not None):
        views.sort(key=lambda v: v.get("started", 0), reverse=True)
    return views, more


def list_jobs(uid=None, compact=False, limit=None):
    """当前用户保留任务的快照，最新的在前，供监控面板使用。"""
    return _list_jobs(uid, compact, limit)[0]


def list_jobs_page(uid=None, compact=False, limit=40):
    """分页返回任务快照与是否还有更多历史记录，避免为被截断的历史任务构造完整视图。"""
    return _list_jobs(uid, compact, limit)


def job_batches(uid=None):
    """统计当前用户全部任务的批次进度，不受历史任务分页上限影响。"""
    with _yz_core.JOBS_LOCK:
        batches = {}
        for job in _yz_core.JOBS.values():
            if job.get("uid") not in (None, str(uid)) or not job.get("batchId"):
                continue
            batch = batches.setdefault(job["batchId"], {"total": 0, "done": 0})
            batch["total"] += 1
            batch["done"] += int(job.get("done") and _job_state(job) != "settling")
        return batches

def worker(jid, fn, params):
    with _yz_core.JOBS_LOCK:
        job = _yz_core.JOBS.get(jid)
    if job is None:
        return
    _yz_core._job_update(job, queued=False, _slot=getattr(_worker_local, "kind", None))
    # 排队中被取消则不起子进程，覆盖「已出队未开始」竞态。
    if job.get("cancelled"):
        _yz_batch._finish_batch_job(job)
        _yz_core._job_update(job, error="任务已取消", done=True, finished=time.time(),
                    proc=None, procs=[])
        with _yz_core.JOBS_LOCK:
            if job.pop("_remove_record", False):
                _yz_core.JOBS.pop(job.get("id"), None)
        _activity.set()
        return
    started = time.monotonic()
    try:
        result = fn(job, params)
        _yz_core._job_update(job, result=result, ok=True, progress=100)
    except _yz_http_helpers.PasswordRequired as exc:
        _yz_core._job_update(job, error=str(exc), needPassword=True, errorCode="password")
        _yz_http_helpers.log("job %s needs password" % jid)
    except _yz_extract.SizeConfirmRequired as exc:
        _yz_core._job_update(job, error=str(exc), needConfirm=True, errorCode="size",
                    result={"sizeBytes": exc.size_bytes})
        _yz_http_helpers.log("job %s needs size confirm" % jid)
    except Exception as exc:
        _yz_extract._run_partial_cleanup(job)
        if job.get("cancelled"):
            msg = "任务已取消"
        else:
            msg = "%s: %s" % (type(exc).__name__, exc)
        code = ("cancelled" if job.get("cancelled") else
                "space" if isinstance(exc, _yz_extract.ExtractLimitExceeded) else
                "permission" if isinstance(exc, PermissionError) or "权限" in msg else
                "conflict" if "冲突" in msg or "路径重复" in msg else
                "io" if isinstance(exc, OSError) else
                "input" if isinstance(exc, ValueError) else "processing")
        _yz_core._job_update(job, error=msg, errorType=type(exc).__name__, errorCode=code)
        _yz_http_helpers.log("job %s failed: %s" % (jid, type(exc).__name__))
    finally:
        _yz_core._job_update(job, runSeconds=round(time.monotonic() - started, 3))
        _yz_acl._release_space(job)
        _yz_core._job_pop(job, "_slot")
        # 保留失败任务参数，供「重试」按钮直接重提；成功或主动取消的任务不再保留。
        keep_params = bool(job.get("needPassword") or job.get("needConfirm")
                           or (not job.get("ok") and not job.get("cancelled")
                               and not job.get("interrupted")))
        if not keep_params:
            _yz_core._job_pop(job, "params")
        _yz_core._job_pop(job, "_partial_cleanup")
        _yz_batch._finish_batch_job(job)
        _yz_core._job_update(job, done=True, finished=time.time(), proc=None, procs=[])
        _yz_archive._release_claim(_yz_core._job_pop(job, "_claim"))
        _yz_vault._unlink_many_quiet(_yz_core._job_pop(job, "tempfiles", []))
        with _yz_core.JOBS_LOCK:
            if job.pop("_remove_record", False):
                _yz_core.JOBS.pop(job.get("id"), None)
        _activity.set()

_worker_local = threading.local()
_slot_changed = threading.Condition(_yz_core.PARALLEL_LOCK)
_waiters = 0
_waiting_by_uid = collections.Counter()
_sync_active = 0
_sync_pending = 0
_resuming = collections.Counter()


@contextlib.contextmanager
def _yield_slot(job):
    """等待交互时只保留栈，归还执行配额。继续前重新取得原类别名额。"""
    global _waiters
    kind = job.get("_slot")
    if not kind:
        yield
        return
    with _slot_changed:
        owner = str(job.get("uid"))
        if _waiters >= 32 or _waiting_by_uid[owner] >= 16:
            # 仅拒绝需要更多交互的任务。外层走补密码重提，内层保留来源和重试明细。
            raise _yz_http_helpers.PasswordRequired("等待输入的任务已满，请稍后补充密码")
        _waiting_by_uid[owner] += 1
        _waiters += 1
        if kind == "heavy":
            _yz_core._RUNNING -= 1
        else:
            _yz_core._RUNNING_LIGHT -= 1
        _slot_changed.notify_all()
        pump_jobs_locked()
    try:
        yield
    finally:
        with _slot_changed:
            _resuming[kind] += 1
            while not job.get("cancelled") and (
                    _yz_core._RUNNING + _sync_active >= _yz_core.heavy_limit() if kind == "heavy" else
                    _yz_core._RUNNING_LIGHT >= _yz_core.light_limit(_yz_core._RUNNING + _sync_active)):
                _slot_changed.wait(0.5)
            _resuming[kind] -= 1
            _waiters -= 1
            _waiting_by_uid[owner] -= 1
            if not _waiting_by_uid[owner]:
                del _waiting_by_uid[owner]
            if kind == "heavy":
                _yz_core._RUNNING += 1
            else:
                _yz_core._RUNNING_LIGHT += 1


def submit_job(jid, fn, params):
    """将任务排队，并在对应类别的槽位空闲时启动它。"""
    kind = _yz_core.job_slot_kind(fn, params)
    with _yz_core.PARALLEL_LOCK:
        _yz_core._JOB_QUEUE.append((jid, fn, params, kind))
        pump_jobs_locked()

def pump_jobs():
    with _yz_core.PARALLEL_LOCK:
        pump_jobs_locked()

_rotation = collections.defaultdict(collections.deque)


def _next_queued(kind):
    # 每一类槽按账号轮转。队列内部的置顶仅改变本账号的顺序。
    first = {}
    for item in _yz_core._JOB_QUEUE:
        if item[3] == kind:
            first.setdefault(str(item[2].get("uid")), item)
    ring = _rotation[kind]
    known = set(ring)
    ring.extend(uid for uid in first if uid not in known)
    while ring:
        owner = ring.popleft()
        if owner in first:
            ring.append(owner)
            return first[owner]
    return None


def pump_jobs_locked():
    """调用方持有 PARALLEL_LOCK。交互等待上限绝不阻塞普通任务。"""
    while _yz_core._JOB_QUEUE:
        running = _yz_core._RUNNING + _sync_active
        item = None
        if not _resuming["heavy"] and running + min(1, _sync_pending) < _yz_core.heavy_limit():
            item = _next_queued("heavy")
        if not item and not _resuming["light"] and _yz_core._RUNNING_LIGHT < _yz_core.light_limit(running):
            item = _next_queued("light")
        if not item:
            break
        if item[3] == "heavy":
            _yz_core._RUNNING += 1
        else:
            _yz_core._RUNNING_LIGHT += 1
        _yz_core._JOB_QUEUE.remove(item)
        try:
            _spawn_worker(*item)
        except Exception:
            if item[3] == "heavy":
                _yz_core._RUNNING -= 1
            else:
                _yz_core._RUNNING_LIGHT -= 1
            _yz_core._JOB_QUEUE.appendleft(item)
            _slot_changed.notify_all()
            break


@contextlib.contextmanager
def sync_slot(cancel=None):
    """同步探测和预检与重任务共享内存预算，不占用任务线程。"""
    global _sync_pending, _sync_active
    while not _yz_core.HEAVY_SYNC.acquire(timeout=.25):
        if cancel and cancel.is_set():
            raise RuntimeError("预检已取消")
    try:
        with _slot_changed:
            _sync_pending += 1
            try:
                while _yz_core._RUNNING + _sync_active >= _yz_core.heavy_limit() or _resuming["heavy"]:
                    if cancel and cancel.is_set():
                        raise RuntimeError("预检已取消")
                    _slot_changed.wait(.25)
                _sync_active += 1
            finally:
                _sync_pending -= 1
        try:
            yield
        finally:
            with _slot_changed:
                _sync_active -= 1
                _slot_changed.notify_all()
                pump_jobs_locked()
    finally:
        _yz_core.HEAVY_SYNC.release()


def _spawn_worker(jid, fn, params, kind):
    def run():
        _worker_local.kind = kind
        try:
            worker(jid, fn, params)
        finally:
            _activity.set()
            with _yz_core.PARALLEL_LOCK:
                if kind == "heavy":
                    _yz_core._RUNNING -= 1
                else:
                    _yz_core._RUNNING_LIGHT -= 1
                _slot_changed.notify_all()
                pump_jobs_locked()
    threading.Thread(target=run, daemon=True).start()

def job_queue_info():
    with _yz_core.PARALLEL_LOCK:
        return {"max": _yz_core.get_parallel(), "effectiveMax": _yz_core.heavy_limit(),
                "syncRunning": _sync_active, "waiting": _waiters, "running": _yz_core._RUNNING,
                "queued": len(_yz_core._JOB_QUEUE),
                "lightMax": _yz_core.light_limit(_yz_core._RUNNING + _sync_active), "lightRunning": _yz_core._RUNNING_LIGHT}


# MP4 头伪装 ZIP 时，从文件头往后有界扫描 PK 魔数的上限（16 MiB）。
MP4_ZIP_SCAN_LIMIT = _yz_config.ZIP_PREFIX_SCAN


def ephemeral_job(kind="list"):
    """临时任务载体：供不经过 worker 的同步接口（列目录/批量预检）直接调用。"""
    return {"id": "-", "kind": kind, "progress": 0, "log": [],
            "proc": None, "procs": [], "cancelled": False}
