# —— 职责：HTTP 服务：路由、UnixServer、启动清理与 main ——

import collections
import glob
import gzip
import hashlib
import json
import fcntl
import functools
import os
import re
import shutil
import signal
import socketserver
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler
from . import config as _yz_config, downloads

# stat 仅用于服务端复用已读文件。浏览器的地址与 ETag 由内容决定，重新打包不影响命中。
# 用有上限的 LRU，避免静态文件路径极多时缓存无限增长（其它缓存均有上限，此处补上）。
_STATIC_CACHE = collections.OrderedDict()
_STATIC_CACHE_MAX = 128
_STATIC_CACHE_LOCK = threading.Lock()
# 同步重接口信号量由 core.HEAVY_SYNC 统一持有，导入后注入 _HEAVY_API。
# 线程数上限：超过后新连接立即关闭，避免大量慢连接把进程拖进线程风暴。
_REQUEST_SLOTS = threading.BoundedSemaphore(64)

_prechecks = {}
_precheck_lock = threading.Lock()

def _request_is_admin(handler):
    """飞牛管理员身份以网关注入的 X-Trim-Isadmin 头为准（服务端只监听 0600 unix socket，客户端无法伪造）。"""
    return handler.headers.get("X-Trim-Isadmin", "").lower() == "true"


def _can_set_parallel(uid, admin=False):
    # 网关提供的 UID 与管理员头为准，不采信客户端提交的管理员标记。
    admins = os.environ.get("YUZIP_PARALLEL_ADMINS", "")
    return (_yz_acl._dev_no_acl() or bool(admin) or str(uid) == "0" or
            str(uid) in re.split(r"[,\s]+", admins.strip()))


def _static_file(target):
    """返回 (mtime_ns, size, etag, mime, data) 或 None。"""
    with _STATIC_CACHE_LOCK:
        cached = _STATIC_CACHE.get(target)
    try:
        st = os.stat(target)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    if cached is not None and cached[0] == key:
        with _STATIC_CACHE_LOCK:
            try:
                _STATIC_CACHE.move_to_end(target)
            except KeyError:
                pass
        return cached[1]
    ext = os.path.splitext(target)[1].lower()
    mime = {
        ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml",
        ".ico": "image/x-icon", ".json": "application/json; charset=utf-8",
    }.get(ext, "application/octet-stream")
    try:
        with open(target, "rb") as f:
            data = f.read()
    except OSError:
        return None
    etag = _content_tag(data)
    result = (st.st_mtime_ns, st.st_size, etag, mime, data)
    with _STATIC_CACHE_LOCK:
        _STATIC_CACHE[target] = (key, result)
        try:
            _STATIC_CACHE.move_to_end(target)
        except KeyError:
            pass
        while len(_STATIC_CACHE) > _STATIC_CACHE_MAX:
            _STATIC_CACHE.popitem(last=False)
    return result


def _content_tag(data):
    return '"' + hashlib.sha256(data).hexdigest() + '"'


def _page_config(uid, admin=False):
    """首屏只需要本地设置和功能列表。目录 ACL 留给内置文件浏览器。"""
    home = ""
    for guess in sorted(glob.glob("/vol*/%d" % int(uid))):
        if re.fullmatch(r"/vol\d+/%d" % int(uid), guess) and os.path.isdir(guess):
            home = guess
            break
    formats = ["7z", "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "gz", "bz2", "xz"]
    return {
        "ok": True, "app": _yz_config.APP_NAME,
        "codepages": _yz_codec.codepage_choices(),
        "formats": formats,
        "archiveCapabilities": {f: _yz_archive.archive_format_capabilities(f) for f in formats},
        "extractOnly": ["rar", "rar5", "arj", "lzh", "iso", "cab", "wim"],
        "home": home, "canSetParallel": _can_set_parallel(uid, admin=admin),
        "canRequestAccess": bool(os.environ.get("TRIM_API_TOKEN")),
        "settings": _yz_settings.get_settings(uid),
    }


_ASSETS = ("vendor/trimjs.js", "app.js", "style.css")


@functools.lru_cache(maxsize=2)
def _versioned_module(data, sdk_tag):
    # 模块的真实 import 与 HTML 中的预加载必须指向完全相同的 SDK 地址。
    data = data.replace(b"'./vendor/trimjs.js'", b"'./vendor/trimjs.js?v=" + sdk_tag[1:-1].encode() + b"'", 1)
    return _content_tag(data), data


def _asset(root, name):
    target = os.path.realpath(os.path.join(root, name))
    if not target.startswith(root + os.sep):
        return None
    item = _static_file(target)
    if not item:
        return None
    _, _, tag, mime, data = item
    if name == "app.js":
        sdk = _asset(root, "vendor/trimjs.js")
        if sdk:
            tag, data = _versioned_module(data, sdk[0])
    return tag, mime, data


@functools.lru_cache(maxsize=2)
def _render_entry(data, versions):
    # 入口只包含公开界面。版本取决于模板和实际引用的资源，同版本重新打包也能检测变化。
    for name, version in versions:
        ref = b'"' + name.encode() + b'"'
        data = data.replace(ref, ref[:-1] + b'?v=' + version.encode() + b'"')
    version = hashlib.sha256(data).hexdigest()
    data = data.replace(b'data-ui-version=""', b'data-ui-version="' + version.encode() + b'"', 1)
    return version, data


def _entry_html(root):
    template = _asset(root, "index.html")
    if not template:
        raise FileNotFoundError("index.html")
    versions = []
    for name in _ASSETS:
        asset = _asset(root, name)
        if asset:
            versions.append((name, asset[0][1:-1]))
    return _render_entry(template[2], tuple(versions))


def _accepts_gzip(value):
    for item in value.lower().split(","):
        coding, *params = item.strip().split(";")
        if coding.strip() == "gzip":
            return not any(re.fullmatch(r"\s*q\s*=\s*0(?:\.0*)?\s*", p) for p in params)
    return False


@functools.lru_cache(maxsize=6)
def _compressed_asset(data):
    return gzip.compress(data, compresslevel=5, mtime=0)


def _get_owned_job(jid, uid):
    """从 JOBS 取任务并校验 owner（越权视为不存在）；须持 JOBS_LOCK。"""
    job = _yz_core.JOBS.get(jid)
    if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
        return None
    return job


def _bad_request(handler, exc):
    """把异常信息作为 400 响应返回；本次请求已写响应则跳过。"""
    if getattr(handler, "_yz_responded", False):
        return
    _yz_http_helpers.error(handler, 400, str(exc))


def _value_error_as_400(fn):
    """未捕获的 ValueError 统一转 400。"""
    @functools.wraps(fn)
    def wrapper(handler, data, uid):
        try:
            return fn(handler, data, uid)
        except ValueError as exc:
            _bad_request(handler, exc)
    return wrapper


def _exception_as_400(fn):
    """未捕获的任意异常统一转 400。"""
    @functools.wraps(fn)
    def wrapper(handler, data, uid):
        try:
            return fn(handler, data, uid)
        except Exception as exc:
            _bad_request(handler, exc)
    return wrapper


def _cancel_job_procs(procs):
    """取消任务时终止子进程（terminate 等 5 秒，超时 kill）；返回是否有进程被确认停止。"""
    alive = []
    for p in procs:
        if p is None:
            continue
        try:
            if p.poll() is None:
                alive.append(p)
        except Exception:
            # poll 异常时仍交给 stop_procs 尽力 terminate/wait/kill。
            alive.append(p)
    if not alive:
        return False
    _yz_core.stop_procs(alive, timeout=5, kill_wait=True)
    stopped = False
    for p in alive:
        try:
            if p.poll() is not None:
                stopped = True
        except Exception:
            pass
    return stopped


def _resubmit_job(job, params, uid, **overrides):
    """按任务种类重建并提交新任务，返回新任务 id。"""
    kind = job["kind"].lstrip("/")
    if kind.startswith("api/"):
        kind = kind[4:]
    route_fn = {"extract": _yz_extract.do_extract, "archive": _yz_archive.do_archive, "test": _yz_extract.do_test_archive}.get(kind)
    if route_fn is None:
        raise ValueError("该任务类型不支持重试")
    submit_params = dict(params)
    submit_params["uid"] = uid
    submit_params.update(overrides)
    new_id = _yz_jobs.new_job(job["kind"], job.get("title", ""), uid, submit_params)
    if job.get("_retry_identity"):
        with _yz_core.JOBS_LOCK:
            _yz_core.JOBS[new_id].update(_retry_identity=job["_retry_identity"], _retry_nested=True)
    if job.get("_volume_set"):
        with _yz_core.JOBS_LOCK:
            _yz_core.JOBS[new_id]["_volume_set"] = job["_volume_set"]
            _yz_core.JOBS[new_id]["_volume_cleanup"] = job.get("_volume_cleanup", False)
        route_fn = _yz_batch.do_volume_set
    if isinstance(job.get("_settings_snapshot"), dict):
        with _yz_core.JOBS_LOCK:
            _yz_core.JOBS[new_id]["_settings_snapshot"] = dict(job["_settings_snapshot"])
    try:
        _yz_jobs.submit_job(new_id, route_fn, submit_params)
    except Exception:
        with _yz_core.PARALLEL_LOCK:
            for item in [i for i in _yz_core._JOB_QUEUE if i[0] == new_id]:
                try:
                    _yz_core._JOB_QUEUE.remove(item)
                except ValueError:
                    pass
        with _yz_core.JOBS_LOCK:
            job = _yz_core.JOBS.get(new_id)
            if job and not job.get("done"):
                job.update(done=True, ok=False, error="任务提交失败", errorCode="io",
                           finished=time.time(), queued=False)
                _yz_core.JOBS.pop(new_id, None)
        raise
    return new_id


def _resubmit_after_retry(job, params, uid, **overrides):
    """成功重提后移除旧记录，避免留下无按钮可操作的失败记录；失败时恢复可重试状态。"""
    old_id = job.get("id")
    try:
        new_id = _resubmit_job(job, params, uid, **overrides)
    except Exception:
        with _yz_core.JOBS_LOCK:
            job.pop("_retrying", None)
        raise
    with _yz_core.JOBS_LOCK:
        _yz_core.JOBS.pop(old_id, None)
    return new_id


def retry_job_with_password(jid, uid, password, encoding):
    """为缺密码任务补密码并重提，返回新任务 id；旧记录在重提成功后移除。"""
    if not isinstance(password, str) or not password:
        raise ValueError("密码必须是非空字符串")
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        params = _yz_jobs._unseal_job_params(job.get("params")) if job else None
        if not job or job.get("ok") or not job.get("needPassword") or params is None:
            job = None
        elif job.get("_retrying"):
            job = None
        else:
            job["_retrying"] = True
    if job is None:
        raise ValueError("该任务当前不接受密码重试")
    return _resubmit_after_retry(job, params, uid, password=password,
                                 passwordEncoding=encoding if isinstance(encoding, str) else "")


def retry_failed_job(jid, uid):
    """重试已失败且保留参数的任务（磁盘空间不足、权限、冲突等处理后直接重提）。"""
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        if job is not None and job.get("needPassword"):
            raise ValueError("密码必须是非空字符串")
        if job is not None and job.get("needConfirm"):
            raise ValueError("该任务需要先确认体积超限")
        params = _yz_jobs._unseal_job_params(job.get("params")) if job else None
        if (not job or not params or not _yz_jobs._failed_retryable(job)
                or job.get("_retrying")):
            job = None
        else:
            job["_retrying"] = True
    if job is None:
        raise ValueError("该任务当前不能重试")
    return _resubmit_after_retry(job, params, uid)


_admissions = {}
_admission_lock = threading.Lock()


def _reserve(uid, count):
    with _admission_lock, _yz_core.JOBS_LOCK:
        busy = sum(j.get("uid") == str(uid) and not j.get("done") for j in _yz_core.JOBS.values())
        if busy + count + _admissions.get(uid, 0) > 200:
            return False
        _admissions[uid] = _admissions.get(uid, 0) + count
        return True

def _release_admission(uid, count):
    with _admission_lock:
        _admissions[uid] -= count
        if not _admissions[uid]:
            del _admissions[uid]


@_value_error_as_400
def _post_downloads(handler, data, uid):
    if handler.headers.get_content_type() != "application/json":
        raise ValueError("下载联动只接受 JSON 请求")
    try:
        result = downloads.download_action(str(int(uid)), data)
    except (OSError, TypeError, KeyError):
        raise ValueError("无法读取下载器或保存配置，请检查应用状态") from None
    _yz_http_helpers.json_response(handler, 200, {"ok": True, **result})


@_value_error_as_400
def _post_settings(handler, data, uid):
    patch = {key: data[key] for key in _yz_settings.FEATURE_DEFAULTS if key in data}
    if not patch:
        _yz_http_helpers.error(handler, 400, "没有可更新的设置项")
        return
    updated = _yz_settings.update_settings(patch, uid)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "settings": updated})
    return

def _post_job_password(handler, data, uid):
    # 内层包等待用户输入密码：提交密码继续或跳过该包；校验 promptId 防止过期提交。
    jid = data.get("id", "")
    action = (data.get("action") or "ok").strip().lower()
    pwd = data.get("password")
    enc = data.get("passwordEncoding")
    err = None
    response = None
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        wait = job.get("_pwd_wait") if job else None
        prompt_id = wait.get("promptId") if wait else None
        if (not job or not wait or prompt_id != data.get("promptId")
                or wait.get("event") is None):
            err = (400, "该任务当前不需要输入密码")
        elif wait.get("result") is not None:
            err = (409, "该密码提示已处理，请等待任务继续")
        elif action in ("skip", "cancel", "cancelled"):
            wait["result"] = {"action": "skip"}
            wait["event"].set()
            response = {"ok": True, "action": "skip"}
        elif not isinstance(pwd, str) or not pwd:
            err = (400, "密码必须是非空字符串")
        elif enc is not None and not isinstance(enc, str):
            err = (400, "passwordEncoding 必须是字符串")
        else:
            wait["result"] = {"action": "ok", "password": pwd,
                              "passwordEncoding": (enc or "").strip()}
            wait["event"].set()
            response = {"ok": True, "action": "ok"}
    if err is not None:
        _yz_http_helpers.error(handler, *err)
        return
    _yz_http_helpers.json_response(handler, 200, response)
    return

def _post_jobs_clear(handler, data, uid):
    selected = data.get("ids")
    if selected is not None and (not isinstance(selected, list) or
                                 any(not isinstance(i, str) for i in selected)):
        _yz_http_helpers.error(handler, 400, "无效的任务列表")
        return
    with _yz_core.JOBS_LOCK:
        ids = [j for j, v in _yz_core.JOBS.items() if _yz_jobs._clearable(v) and str(v.get("uid")) == str(uid)
               and (selected is None or j in selected)]
        if not data.get("preview"):
            for jid in ids:
                _yz_core.JOBS.pop(jid, None)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "ids": ids})
    return

@_value_error_as_400
def _post_parallel(handler, data, uid):
    action = data.get("action") or "get"
    if action == "set":
        if not _can_set_parallel(uid, admin=_request_is_admin(handler)):
            _yz_http_helpers.error(handler, 403, "只有飞牛管理员或获授权账号可以修改全局并发")
            return
        try:
            n = _yz_core.set_parallel(data.get("max"))
        except ValueError as exc:
            # 已回 400 须立刻 return，否则 n 未绑定抛错并重复写响应。
            _yz_http_helpers.error(handler, 400, str(exc))
            return
        _yz_jobs.pump_jobs()
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "max": n, **_yz_jobs.job_queue_info()})
        return
    _yz_http_helpers.json_response(handler, 200, {"ok": True, **_yz_jobs.job_queue_info()})
    return

@_exception_as_400
def _post_batch_precheck(handler, data, uid):
    paths = data.get("paths")
    if not isinstance(paths, list) or not paths:
        _yz_http_helpers.error(handler, 400, "paths 必须是非空数组")
        return
    key = (str(uid), data.get("id") or uuid.uuid4().hex)
    event = threading.Event()
    with _precheck_lock:
        if key in _prechecks:
            _yz_http_helpers.error(handler, 409, "重复预检")
            return
        _prechecks[key] = event
    try:
        # precheck_batch 逐包占用 HEAVY_SYNC，避免外层重复占槽。
        result = _yz_extract.precheck_batch(
            paths, password=data.get("password") or "",
            password_encoding=data.get("passwordEncoding") or "",
            codepage=data.get("codepage") or "", uid=uid, cancel=event)
    except Exception as exc:
        _yz_http_helpers.error(handler, 400, str(exc))
        return
    finally:
        with _precheck_lock:
            _prechecks.pop(key, None)
    _yz_http_helpers.json_response(handler, 200, result)
    return

def _post_batch_extract(handler, data, uid):
    if data.get("members") is not None or "selection" in data:
        _yz_http_helpers.error(handler, 400, "批量解压不接受成员选择，请逐包选择")
        return
    paths = data.get("paths")
    if not isinstance(paths, list) or not paths:
        _yz_http_helpers.error(handler, 400, "paths 必须是非空数组")
        return
    if not all(isinstance(p, str) and p for p in paths):
        _yz_http_helpers.error(handler, 400, "批次路径不能为空")
        return
    ids, requests = [], []
    # 批次提交时统一读取并固定设置快照；子任务与配对任务都只使用该快照。
    base_settings = _yz_settings.get_settings(uid)
    try:
        for path_item in paths:
            params = dict(data)
            params.pop("paths", None)
            params["path"] = path_item
            params["uid"] = data["uid"]  # 保持与通用 /api/extract 一致的 int uid
            # autoRename 以用户勾选为准；未传时保持旧的批量默认（自动重命名）。
            params["autoRename"] = bool(data.get("autoRename", True))
            # 每个子任务用各自压缩包文件名作标题，与单个解压「解压 xxx.zip」一致，队列里一眼看出是哪一包。
            file_title = "解压 " + os.path.basename(str(path_item))
            jid = _yz_jobs.new_job("extract", file_title, uid, params)
            ids.append(jid)
            requests.append(params)
    except Exception:
        with _yz_core.JOBS_LOCK:
            for jid in ids:
                job = _yz_core.JOBS.get(jid)
                if job and not job.get("done"):
                    job.update(done=True, ok=False, cancelled=True, queued=False,
                               error="批量任务创建失败", finished=time.time())
                    _yz_core.JOBS.pop(jid, None)
        raise
    prefs = dict(base_settings)
    opts = data.get("options")
    if isinstance(opts, dict):
        for key in ("recursiveExtract", "pairVolumes", "cleanupNested"):
            if type(opts.get(key)) is bool:
                prefs[key] = opts[key]
        if isinstance(opts.get("keepOriginal"), bool):
            prefs["deleteOriginal"] = not opts["keepOriginal"]
    batch = _yz_batch.ExtractionBatch(uid, ids, prefs)
    batch.settings_snapshot = dict(base_settings)
    batch.options = dict(opts) if isinstance(opts, dict) else {}
    with _yz_core.JOBS_LOCK:
        for jid in ids:
            _yz_core.JOBS[jid]["_batch"] = batch
            _yz_core.JOBS[jid]["batchId"] = ids[0]
            _yz_core.JOBS[jid]["_settings_snapshot"] = dict(base_settings)
    for jid, params in zip(ids, requests):
        _yz_jobs.submit_job(jid, _yz_extract.do_extract, params)
    _yz_http_helpers.json_response(handler, 202, {"ok": True, "ids": ids, "count": len(ids)})
    return

def _post_cancel(handler, data, uid):
    jid = data.get("id", "")
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        terminal = bool(job and job.get("done"))
        committing = bool(job and (job.get("_cleanup_committing") or job.get("_batch_accounted")))
        if not job or terminal or committing:
            procs, proc, wait = [], None, None
        else:
            # 状态与 wait/procs 快照在同一把锁下读取，避免错过任务线程刚登记的等待或进程。
            job["cancelled"] = True
            procs = list(job.get("procs") or [])
            proc = job.get("proc")
            wait = job.get("_pwd_wait")
            if wait is not None and wait.get("event") is not None:
                try:
                    wait["event"].set()
                except Exception:
                    pass
    if not job:
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "cancelled": False, "stopped": False})
        return
    if terminal:
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "cancelled": False, "done": True, "stopped": False})
        return
    if committing:
        _yz_http_helpers.error(handler, 409, "任务已进入最终提交阶段，无法停止")
        return
    # 排队中直接摘除，并同步收尾状态，避免永久留在队列中无法回收。
    with _yz_core.PARALLEL_LOCK:
        removed = False
        for queued in [item for item in _yz_core._JOB_QUEUE if item[0] == jid]:
            try:
                _yz_core._JOB_QUEUE.remove(queued)
                removed = True
            except ValueError:
                pass
        if removed:
            _yz_core._job_update(job, done=True, finished=time.time(),
                        error="任务已取消", queued=False)
    if removed:
        _yz_jobs._activity.set()
        _yz_core._job_pop(job, "params")
        _yz_batch._finish_batch_job(job)
    if proc and proc not in procs:
        procs.append(proc)
    stopped = _cancel_job_procs(procs)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "cancelled": True, "stopped": stopped})
    return

@_value_error_as_400
def _post_resolve_confirm(handler, data, uid):
    # 体积超限任务的处置：continue=带 sizeConfirmed 重提原任务，cancel=标记已取消；参数取自服务端 job["params"]，前端刷新后仍可处理。
    jid = data.get("id", "")
    action = data.get("action") or "continue"
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        params = _yz_jobs._unseal_job_params(job.get("params")) if job else None
        is_pending = bool(job and job.get("needConfirm") and not job.get("confirmResolved"))
        if not job or not is_pending or params is None:
            job = None
        elif action in ("cancel", "cancelled"):
            # 兼容两种写法：前端发 "cancelled"、历史接口/测试用 "cancel"，二者都表示取消。
            job.update(confirmResolved="cancelled", cancelled=True, params=None,
                       error="任务已取消", done=True, finished=time.time(),
                       needConfirm=False)
        else:
            job.update(confirmResolved="continued", needConfirm=False,
                       error="用户已确认继续解压，任务已重新提交")
    if job is None:
        _yz_http_helpers.error(handler, 400, "该任务当前不接受确认处理")
        return
    if action in ("cancel", "cancelled"):
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "action": "cancelled"})
        return
    # continue：待确认标记已在锁内消费，重复请求不会再重提。
    try:
        new_id = _resubmit_job(job, params, uid, sizeConfirmed=True)
    except ValueError as exc:
        with _yz_core.JOBS_LOCK:
            if _yz_core.JOBS.get(job["id"]) is job:
                job.update(confirmResolved=None, needConfirm=True)
        _yz_http_helpers.error(handler, 400, str(exc))
        return
    except Exception:
        with _yz_core.JOBS_LOCK:
            if _yz_core.JOBS.get(job["id"]) is job:
                job.update(confirmResolved=None, needConfirm=True)
        raise
    _yz_core._job_pop(job, "params")
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "action": "continued", "id": new_id})
    return

@_value_error_as_400
def _post_job_retry(handler, data, uid):
    # 服务端保留任务参数：缺密码任务补密码重提，其他失败任务直接按原参数重提。
    jid = data.get("id", "")
    password = data.get("password")
    if isinstance(password, str) and password:
        new_id = retry_job_with_password(jid, uid, password,
                                         data.get("passwordEncoding") or "")
    else:
        new_id = retry_failed_job(jid, uid)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "id": new_id})
    return


def _post_retry_password(handler, data, uid):
    # 密码错误后按任务 id 重试：参数与大小确认状态都在服务端任务里，页面刷新后也能提交；
    # 新密码只进入新任务的封存参数，旧任务作废，避免同一条需要密码任务被并发重复提交。
    jid = data.get("id", "")
    pwd = data.get("password")
    pwd_encoding = data.get("passwordEncoding") or ""
    if not isinstance(jid, str) or not jid:
        _yz_http_helpers.error(handler, 400, "缺少任务编号")
        return
    if not isinstance(pwd, str) or not pwd:
        _yz_http_helpers.error(handler, 400, "请输入密码")
        return
    if not isinstance(pwd_encoding, str):
        _yz_http_helpers.error(handler, 400, "密码编码必须是字符串")
        return
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        claimable = bool(job and job.get("done") and job.get("needPassword")
                         and not job.get("ok") and not job.get("cancelled")
                         and not job.get("passwordRetried"))
        raw_params = dict(job.get("params") or {}) if claimable else None
        retry_kind = job.get("kind", "") if claimable else ""
        retry_title = job.get("title", "") if claimable else ""
        if claimable:
            # 幂等占位：并发两个提交只有一个能通过上面的检查。
            job["passwordRetried"] = True
    if not claimable:
        _yz_http_helpers.error(handler, 400, "该任务当前不接受重新输入密码")
        return
    kind = str(retry_kind).lstrip("/")
    if kind.startswith("api/"):
        kind = kind[4:]
    if kind not in ("extract", "archive"):
        with _yz_core.JOBS_LOCK:
            job.pop("passwordRetried", None)
        _yz_http_helpers.error(handler, 400, "该任务类型不支持重新输入密码")
        return
    try:
        params = _yz_jobs._unseal_job_params(raw_params)
    except Exception:
        params = None
    if params is None:
        with _yz_core.JOBS_LOCK:
            job.pop("passwordRetried", None)
        _yz_http_helpers.error(handler, 400, "该任务缺少可重试的提交参数")
        return
    params = dict(params)
    # 旧任务已按单包 id 定位，不能再携带批量 paths 导致一次重提整批包。
    params.pop("paths", None)
    try:
        new_id = _resubmit_job(job, params, int(uid), password=pwd,
                               passwordEncoding=pwd_encoding)
    except Exception as exc:
        with _yz_core.JOBS_LOCK:
            job.pop("passwordRetried", None)
        _yz_http_helpers.error(handler, 400 if isinstance(exc, ValueError) else 500,
                               "重新提交密码失败: %s" % exc)
        return
    with _yz_core.JOBS_LOCK:
        if _yz_core.JOBS.get(jid) is job:
            _yz_core.JOBS.pop(jid, None)
    _yz_http_helpers.json_response(handler, 200, {
        "ok": True, "id": new_id, "path": params.get("path") or "",
        "title": retry_title, "kind": retry_kind,
    })
    return


def _post_job_delete(handler, data, uid):
    """删除单条任务记录：已结束直接移除；未结束先停止，收尾由 worker 移除记录。"""
    jid = data.get("id")
    if not isinstance(jid, str) or not jid:
        _yz_http_helpers.error(handler, 400, "无效的任务编号")
        return
    procs, proc, wait_event = [], None, None
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        if not job:
            _yz_http_helpers.json_response(handler, 200, {"ok": True, "removed": False})
            return
        if job.get("done"):
            # 已完成记录优先直接删除；_batch_accounted 在批内任务结束后仍会保留，不能据此拒绝。
            _yz_core.JOBS.pop(jid, None)
            _yz_http_helpers.json_response(handler, 200, {"ok": True, "removed": True})
            return
        if job.get("_cleanup_committing") or job.get("_batch_accounted"):
            _yz_http_helpers.error(handler, 409, "任务正在最终提交或批次收尾，暂不能删除记录")
            return
        # 未结束任务：标记取消并请求停止，完成后由 worker 移除记录。
        job["cancelled"] = True
        job["_remove_record"] = True
        procs = list(job.get("procs") or [])
        proc = job.get("proc")
        wait = job.get("_pwd_wait")
        if isinstance(wait, dict) and wait.get("event") is not None:
            wait_event = wait.get("event")
    if wait_event is not None:
        try:
            wait_event.set()
        except Exception:
            pass
    # 排队中任务摘除队列并立即移除记录，避免留下等待中的记录。
    removed = False
    with _yz_core.PARALLEL_LOCK:
        for queued in [item for item in _yz_core._JOB_QUEUE if item[0] == jid]:
            try:
                _yz_core._JOB_QUEUE.remove(queued)
                removed = True
            except ValueError:
                pass
    if removed:
        _yz_core._job_update(job, done=True, finished=time.time(),
                             error="任务已取消", queued=False)
        with _yz_core.JOBS_LOCK:
            _yz_core.JOBS.pop(jid, None)
        _yz_jobs._activity.set()
        _yz_core._job_pop(job, "params")
        _yz_batch._finish_batch_job(job)
        _yz_vault._unlink_many_quiet(_yz_core._job_pop(job, "tempfiles", []))
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "removed": True})
        return
    if proc is not None and proc not in procs:
        procs.append(proc)
    _cancel_job_procs(procs)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "removed": False,
                                                  "cancelling": True})
    return

def _list_flight_key(data):
    try:
        password = data.get("password") or ""
        encoding = (data.get("passwordEncoding") or "").strip()
        pwd_arg = _yz_settings.sevenz_password_arg(password, encoding)
        base = _yz_listing._list_cache_key(data.get("path"), pwd_arg)
        if base is None:
            return None
        return (base, (data.get("codepage") or "").strip())
    except Exception:
        return None

def _post_list(handler, data, uid):
    # 列目录很快，直接返回结果而非任务 ID。
    job = _yz_jobs.ephemeral_job("list")
    try:
        def _work():
            with _yz_jobs.sync_slot():
                result, _auto_src = _yz_settings.auto_list_with_password(job, data)
                if handler._path() == "/api/preview":
                    return _yz_extract.preview_overwrite(data, result["entries"], uid)
                _yz_listing._compact_listing(result, uid, data.get("paged"))
                return result
        result = _yz_listing.list_flight(_list_flight_key(data), _work)
    except _yz_http_helpers.PasswordRequired as exc:
        _yz_http_helpers.error(handler, 401, str(exc), needPassword=True)
        return
    except Exception as exc:
        _yz_http_helpers.error(handler, 400, str(exc))
        return
    finally:
        # /api/list 不经过 worker()，临时 SFX 切片在这里清理。
        _yz_vault._unlink_many_quiet(job.pop("tempfiles", []))
    result["ok"] = True
    _yz_http_helpers.json_response(handler, 200, result)
    return

@_exception_as_400
def _post_probe(handler, data, uid):
    try:
        with _yz_jobs.sync_slot():
            result = _yz_extract.probe_archive(data.get("path"), uid)
    except Exception as exc:
        _yz_http_helpers.error(handler, 400, str(exc))
        return
    result["ok"] = True
    _yz_http_helpers.json_response(handler, 200, result)
    return

@_exception_as_400
def _post_browse(handler, data, uid):
    try:
        result = _yz_pathutil.browse_dirs(data.get("path") or "", uid, offset=data.get("offset", 0),
                             limit=data.get("limit", 0), query=str(data.get("query") or ""),
                             dirs_only=bool(data.get("dirsOnly")))
    except Exception as exc:
        _yz_http_helpers.error(handler, 400, str(exc))
        return
    result["ok"] = True
    _yz_http_helpers.json_response(handler, 200, result)
    return

@_exception_as_400
def _post_stat(handler, data, uid):
    items = _yz_pathutil.stat_sources(data.get("paths") or [], uid)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "items": items})
    return

def _post_vault(handler, data, uid):
    action = data.get("action") or "list"
    try:
        existed = False
        if action == "list":
            items = _yz_vault.vault_list(uid)
        elif action == "match":
            pwd = data.get("password")
            if not isinstance(pwd, str) or not pwd:
                _yz_http_helpers.error(handler, 400, "密码必须是非空字符串")
                return
            enc = data.get("encoding")
            if enc is not None and not isinstance(enc, str):
                _yz_http_helpers.error(handler, 400, "密码编码必须是字符串")
                return
            item = _yz_vault.vault_match(uid, pwd, enc or "")
            _yz_http_helpers.json_response(handler, 200, {"ok": True, "item": item})
            return
        elif action == "import":
            incoming = data.get("items")
            if not isinstance(incoming, list) or not (0 < len(incoming) <= _yz_vault.VAULT_MAX):
                raise ValueError("无效的密码库或条目数量")
            with _yz_vault.VAULT_LOCK:
                db = _yz_vault._vault_load()
                items = db.setdefault(_yz_vault._vault_key(uid), [])
                seen = {(it.get("password"), _yz_vault.vault_entry_encoding(it))
                        for it in items if isinstance(it, dict)}
                for row in incoming:
                    if (not isinstance(row, dict) or not isinstance(row.get("password"), str)
                            or not row["password"] or not isinstance(row.get("label"), str)):
                        raise ValueError("条目格式错误")
                    enc_raw = row.get("encoding")
                    if enc_raw is not None and not isinstance(enc_raw, str):
                        raise ValueError("条目编码格式错误")
                    enc = _yz_vault.vault_normalize_encoding(enc_raw, row["password"])
                    if (row["password"], enc) not in seen:
                        label = _yz_vault._vault_unique_label(
                            _yz_vault._vault_normalize_label(row["label"]), items)
                        items.append(dict(id=uuid.uuid4().hex[:10], label=label,
                                          password=row["password"], encoding=enc))
                        seen.add((row["password"], enc))
                if len(items) > _yz_vault.VAULT_MAX:
                    raise ValueError("导入后超过容量，未保存")
                _yz_vault._vault_save(db)
        elif action == "reveal":
            item = next((it for it in _yz_vault.vault_list(uid) if it["id"] == data.get("id")), None)
            if not item:
                _yz_http_helpers.error(handler, 404, "密码条目已失效")
            else:
                _yz_http_helpers.json_response(handler, 200, {"ok": True, "password": item["password"],
                    "encoding": _yz_vault.vault_entry_encoding(item)})
            return
        elif action == "save":
            pwd = data.get("password")
            # API 边界校验类型：非字符串会让 _vault_enc 原样返回而明文落盘。
            if not isinstance(pwd, str) or not pwd:
                _yz_http_helpers.error(handler, 400, "密码必须是非空字符串")
                return
            enc = data.get("encoding", "")
            if enc is not None and not isinstance(enc, str):
                _yz_http_helpers.error(handler, 400, "密码编码必须是字符串")
                return
            is_new = _yz_vault.vault_remember(uid, pwd, data.get("label"), encoding=enc or "")
            items = _yz_vault.vault_list(uid)
            existed = not is_new
        elif action == "update":
            pwd = data.get("password")
            if not isinstance(pwd, str) or not pwd:
                _yz_http_helpers.error(handler, 400, "密码必须是非空字符串")
                return
            has_enc = "encoding" in data and data.get("encoding") is not None
            enc = data.get("encoding")
            if has_enc and not isinstance(enc, str):
                _yz_http_helpers.error(handler, 400, "密码编码必须是字符串")
                return
            if not _yz_vault.vault_update(uid, data.get("id"), pwd, data.get("label"),
                                          merge=False, encoding=enc if has_enc else None):
                _yz_http_helpers.error(handler, 400, "没有找到要修改的密码条目")
                return
            items = _yz_vault.vault_list(uid)
        elif action == "delete":
            _yz_vault.vault_forget(uid, data.get("id"))
            items = _yz_vault.vault_list(uid)
        else:
            _yz_http_helpers.error(handler, 400, "未知操作: %s" % action)
            return
    except Exception as exc:
        _yz_http_helpers.error(handler, 400 if isinstance(exc, ValueError) else 500, "密码库操作失败: %s" % exc)
        return
    safe = [{"id": it.get("id"), "label": it.get("label"),
             "encoding": _yz_vault.vault_entry_encoding(it)} for it in items]
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "items": safe, "capacity": _yz_vault.VAULT_MAX,
                              "existed": existed})
    return

def _post_recover(handler, data, uid):
    try:
        restored = _yz_commit.restore(uid, data.get("id", ""))
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "paths": restored})
    except (ValueError, OSError, RuntimeError) as exc:
        _yz_http_helpers.error(handler, 400, "恢复未完成，请核对恢复目录：" + str(exc))
    return


def _post_cancel_precheck(handler, data, uid):
    with _precheck_lock:
        event = _prechecks.get((str(uid), data.get("id")))
        if event:
            event.set()
    _yz_http_helpers.json_response(handler, 200, {"ok": True})
    return


def _post_prioritize(handler, data, uid):
    jid = data.get("id")
    with _yz_core.JOBS_LOCK:
        job = _yz_core.JOBS.get(jid) if isinstance(jid, str) else None
        own = job and job.get("uid") == str(uid)
    moved = False
    if own:
        with _yz_core.PARALLEL_LOCK:
            queued = next((v for v in _yz_core._JOB_QUEUE if v[0] == jid), None)
            if queued:
                _yz_core._JOB_QUEUE.remove(queued)
                _yz_core._JOB_QUEUE.appendleft(queued)
                moved = True
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "moved": moved})
    return


def _post_retry_nested(handler, data, uid):
    try:
        jid = _yz_nested.retry_nested(data.get("id"), data.get("token"), uid)
    except (OSError, ValueError) as exc:
        _yz_http_helpers.error(handler, 400, str(exc))
        return
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "id": jid})
    return


def _post_list_page(handler, data, uid):
    try:
        data["path"] = _yz_pathutil.safe_path(data["path"], must_exist=True)
        if _yz_acl.acl_denied(data["path"], uid):
            raise ValueError("没有归档读取权限")
        result = _yz_listing.list_page(data, uid)
        _yz_http_helpers.json_response(handler, 200, {"ok": True, **result})
    except (TypeError, ValueError, KeyError, OSError) as exc:
        _yz_http_helpers.error(handler, 400, str(exc))
    return


@_value_error_as_400
def _post_authorizations(handler, data, uid):
    action = data.get("action", "list")
    # 飞牛管理员身份统一由网关注入的 X-Trim-Isadmin 头确认：服务端只监听 0600 的
    # unix socket（默认仅属主网关可连），客户端无法直连伪造此头；飞牛管理员不一定是 uid 0。
    admin = _request_is_admin(handler)
    if action != "list" and handler.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
        raise ValueError("请使用 JSON 请求")
    if action in ("verify", "check-files", "check-delete"):
        paths = data.get("paths")
        if not isinstance(paths, list) or not 1 <= len(paths) <= 200:
            raise ValueError("一次请检查 1–200 项路径")
        verified = []
        for raw in paths:
            path = _yz_pathutil.safe_path(raw)
            if path != raw or "\0" in path:
                raise ValueError("请使用规范路径，不要使用符号链接")
            if action == "check-delete":
                if not _yz_acl.may_remove_original(path, uid):
                    raise ValueError("没有原包写入、删除或所在目录写入权限，请选择「本次保留原包」并重试")
            elif _yz_acl._single_file(path, uid, verify=action in ("verify", "check-files")):
                verified.append(path)
        _yz_http_helpers.json_response(handler, 200, {"ok": True, "files": verified})
        return
    if action not in ("list", "revoke", "revoke-shared"):
        raise ValueError("未知的授权操作")
    shared = action == "revoke-shared"
    if shared and not admin:
        _yz_http_helpers.error(handler, 403, "只有飞牛管理员能撤销共享授权")
        return
    path = None if action == "list" else data.get("path")
    if action != "list" and (not isinstance(path, str) or not path):
        raise ValueError("请指定要撤销的授权目录")
    result = _yz_acl.authorizations(uid, path, admin=admin, shared=shared)
    _yz_http_helpers.json_response(handler, 200, result)


# do_POST 路由表：path → 处理函数(handler, data, uid)。
# 公共部分（/api/ 前缀、JSON 解析、网关校验、未知接口 404）在 do_POST 统一处理，
# 各处理函数只负责参数校验与业务；/api/extract、/api/archive 留在末尾。
_POST_ROUTES = {
    "/api/list-page": _post_list_page,
    "/api/retry-nested": _post_retry_nested,
    "/api/prioritize": _post_prioritize,
    "/api/cancel-precheck": _post_cancel_precheck,
    "/api/recover": _post_recover,
    "/api/downloads": _post_downloads,
    "/api/settings": _post_settings,
    "/api/job-password": _post_job_password,
    "/api/jobs/clear": _post_jobs_clear,
    "/api/job-delete": _post_job_delete,
    "/api/parallel": _post_parallel,
    "/api/batch-precheck": _post_batch_precheck,
    "/api/batch-extract": _post_batch_extract,
    "/api/cancel": _post_cancel,
    "/api/resolve-confirm": _post_resolve_confirm,
    "/api/job-retry": _post_job_retry,
    "/api/retry-password": _post_retry_password,
    "/api/list": _post_list,
    "/api/preview": _post_list,
    "/api/probe": _post_probe,
    "/api/browse": _post_browse,
    "/api/stat": _post_stat,
    "/api/vault": _post_vault,
    "/api/authorizations": _post_authorizations,
}

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # UnixStreamServer 的 client_address 是字符串，address_string() 不能用。
        client = str(self.client_address) if self.client_address else "-"
        _yz_http_helpers.log("%s - %s" % (client, fmt % args))

    def _path(self):
        raw = urllib.parse.urlsplit(self.path).path
        if _yz_config.GATEWAY_PREFIX and raw.startswith(_yz_config.GATEWAY_PREFIX + "/"):
            raw = raw[len(_yz_config.GATEWAY_PREFIX):]
        elif _yz_config.GATEWAY_PREFIX and raw == _yz_config.GATEWAY_PREFIX:
            raw = "/"
        return urllib.parse.unquote(raw)

    def _uid(self):
        uid = self.headers.get("X-Trim-Userid", "")
        # 仅本地开发关 ACL 时补默认 uid；有 token 时忽略开发开关。
        if not uid and _yz_acl._dev_no_acl():
            return "1000"
        return uid

    def do_GET(self):
        path = self._path()
        if path == "/api/ping":
            # 界面探活用，不起子进程，可频繁调用。
            _yz_http_helpers.json_response(self, 200, {"ok": True, "app": _yz_config.APP_NAME})
            return
        if path == "/api/recoveries":
            uid = self._uid()
            if not _yz_core.valid_uid(uid):
                _yz_http_helpers.error(self, 401, "无效账号")
                return
            _yz_http_helpers.json_response(self, 200, {"ok": True, "items": _yz_commit.recoveries(uid)})
            return
        if path in ("/api/config", "/api/browse-roots"):
            uid = self._uid()
            if not _yz_core.valid_uid(uid):
                _yz_http_helpers.error(self, 401, "缺少有效的网关用户身份")
                return
            if path == "/api/browse-roots":
                data = {"ok": True, "browseRoots": _yz_pathutil.authorized_roots(uid)}
            else:
                data = _page_config(uid, admin=_request_is_admin(self))
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                if query.get("startup") == ["1"]:
                    data["deferBrowseRoots"] = True
                    data["uiVersion"] = _entry_html(os.path.realpath(_yz_config.WWW_DIR))[0]
                else:
                    data["browseRoots"] = _yz_pathutil.authorized_roots(uid)
            _yz_http_helpers.json_response(self, 200, data)
            return
        if path in ("/api/jobs", "/api/job", "/api/job/log"):
            uid = self._uid()
            if not _yz_core.valid_uid(uid):
                _yz_http_helpers.error(self, 401, "缺少有效的网关用户身份")
                return
        if path == "/api/jobs":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            compact = query.get("compact") == ["1"]
            if compact:
                raw_limit = query.get("limit", [""])[0]
                limit = min(200, int(raw_limit[:3])) if raw_limit.isdigit() else 40
                rows, more = _yz_jobs.list_jobs_page(uid, True, limit)
                r = {"ok": True, "jobs": rows, "batches": _yz_jobs.job_batches(uid), "more": more}
                if query.get("since"):
                    r["ids"] = [j["id"] for j in rows]
                    r["jobs"] = [j for j in rows if not j["clearable"]
                                 or j["id"] not in query["since"][0].split(",")]
            else:
                rows = _yz_jobs.list_jobs(uid, False)
                r = {"ok": True, "jobs": rows, "batches": _yz_jobs.job_batches(uid)}
            r.update(_yz_jobs.job_queue_info())
            if "downloads" in query:
                snapshot = downloads.download_snapshot(uid, query["downloads"][0])
                if snapshot:
                    r["downloads"] = snapshot
            _yz_http_helpers.json_response(self, 200, r)
            return
        if path == "/api/job":
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            jid = q.get("id", [""])[0]
            view = _yz_jobs.job_view(jid, uid)
            if not view:
                _yz_http_helpers.error(self, 404, "任务不存在")
            else:
                _yz_http_helpers.json_response(self, 200, {"ok": True, "job": view})
            return
        if path == "/api/job/log":
            # 按需取完整日志（轮询只回末尾 60 行）。
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            jid = q.get("id", [""])[0]
            with _yz_core.JOBS_LOCK:
                job = _get_owned_job(jid, uid)
                lines = list(job["log"]) if job else None
            if lines is None:
                _yz_http_helpers.error(self, 404, "任务不存在")
            else:
                _yz_http_helpers.json_response(self, 200, {"ok": True, "log": lines})
            return
        if path.startswith("/api/"):
            _yz_http_helpers.error(self, 404, "未知接口")
            return
        rel = path.lstrip("/") or "index.html"
        www_root = os.path.realpath(_yz_config.WWW_DIR)
        target = os.path.realpath(os.path.join(_yz_config.WWW_DIR, rel))
        if not target.startswith(www_root + os.sep) and target != www_root:
            _yz_http_helpers.error(self, 403, "forbidden")
            return
        if os.path.isdir(target):
            target = os.path.realpath(os.path.join(target, "index.html"))
            if not target.startswith(www_root + os.sep):
                _yz_http_helpers.error(self, 403, "forbidden")
                return
        if not os.path.isfile(target):
            _yz_http_helpers.error(self, 404, "not found")
            return
        name = os.path.relpath(target, www_root)
        asset = _asset(www_root, name)
        if asset is None:
            _yz_http_helpers.error(self, 404, "not found")
            return
        etag, mime, data = asset
        cache = "private, no-cache"
        if name == "index.html":
            _, data = _entry_html(www_root)
            etag = _content_tag(data)
            cache = "private, max-age=86400"
        elif name in _ASSETS:
            # 只有与当前内容严格匹配的地址才可直接复用，旧地址和无版本地址仍需校验。
            query = urllib.parse.urlsplit(self.path).query
            if query == "v=" + etag[1:-1]:
                cache = "private, max-age=31536000, immutable"
        compress = (len(data) > 1024 and mime.startswith("text/")
                    and _accepts_gzip(self.headers.get("Accept-Encoding", "")))
        # 同一资源可能通过不同编码到达浏览器，使用弱验证器并按编码区分缓存。
        validator = "W/" + etag
        tags = {item.strip().removeprefix("W/") for item in self.headers.get("If-None-Match", "").split(",")}
        unchanged = cache != "no-store" and (etag in tags or "*" in tags)
        self.send_response(304 if unchanged else 200)
        self.send_header("ETag", validator)
        self.send_header("Vary", "Accept-Encoding")
        self.send_header("Cache-Control", cache)
        if unchanged:
            self.end_headers()
            return
        if compress:
            data = _compressed_asset(data) if name in _ASSETS or name == "index.html" else gzip.compress(data, compresslevel=3, mtime=0)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self._yz_responded = False  # 每次请求重置，供 _bad_request 判断是否已开始写响应
        path = self._path()
        if not path.startswith("/api/"):
            _yz_http_helpers.error(self, 404, "未知接口")
            return
        try:
            data = _yz_http_helpers.read_json(self)
        except Exception as exc:
            _yz_http_helpers.error(self, 400, "请求格式错误: %s" % exc)
            return
        uid = self._uid()
        if not _yz_core.valid_uid(uid):
            _yz_http_helpers.error(self, 401, "缺少有效的网关用户身份")
            return
        if not isinstance(data, dict):
            _yz_http_helpers.error(self, 400, "请求必须为对象")
            return
        if "id" in data and not isinstance(data["id"], str):
            _yz_http_helpers.error(self, 400, "无效的编号")
            return
        data["uid"] = int(uid)
        # 禁止客户端提供内部的身份、临时文件或重试标记。
        data = {k: v for k, v in data.items() if not k.startswith("_")}
        if path not in ("/api/extract", "/api/test", "/api/archive", "/api/batch-extract"):
            return Handler._dispatch(self, path, data, uid)
        paths = data.get("paths")
        count = len(paths) if path == "/api/batch-extract" and isinstance(paths, list) else 1
        if not _reserve(uid, count):
            _yz_http_helpers.error(self, 429, "账号最多同时提交 200 项，请等待部分任务完成后再试")
            return
        try:
            return Handler._dispatch(self, path, data, uid)
        finally:
            _release_admission(uid, count)

    def _dispatch(self, path, data, uid):
        if isinstance(data.get("password"), dict):
            ref = data["password"].get("vaultId")
            item = next((it for it in _yz_vault.vault_list(uid) if it.get("id") == ref and ref), None)
            if not item:
                _yz_http_helpers.error(self, 400, "密码条目已失效，请重新选择")
                return
            data["password"] = item["password"]
            data["passwordEncoding"] = _yz_vault.vault_entry_encoding(item)
        data.pop("_selection_identity", None)
        data.pop("_download", None)
        data.pop("_downloadSize", None)
        if path in ("/api/extract", "/api/preview"):
            try:
                _yz_listing._resolve_selection(data, uid)
            except (OSError, TypeError, KeyError, ValueError) as exc:
                _yz_http_helpers.error(self, 400, str(exc))
                return

        if path in ("/api/batch-precheck", "/api/batch-extract") and isinstance(data.get("paths"), list) and len(data["paths"]) > 200:
            _yz_http_helpers.error(self, 400, "单批最多 200 个外包，请分批提交")
            return
        handler = _POST_ROUTES.get(path)
        if handler is not None:
            return handler(self, data, uid)

        routes = {"/api/extract": _yz_extract.do_extract, "/api/archive": _yz_archive.do_archive, "/api/test": _yz_extract.do_test_archive}
        fn = routes.get(path)
        if not fn:
            _yz_http_helpers.error(self, 404, "未知接口")
            return
        jid = _yz_jobs.new_job(path.rsplit("/", 1)[-1], data.get("title") or "", uid, data)
        if path == "/api/extract":
            with _yz_core.JOBS_LOCK:
                _yz_core.JOBS[jid]["_settings_snapshot"] = _yz_settings.get_settings(uid)
        _yz_jobs.submit_job(jid, fn, data)
        _yz_http_helpers.json_response(self, 202, {"ok": True, "id": jid})

class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 128

    def process_request(self, request, client_address):
        if not _REQUEST_SLOTS.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            _REQUEST_SLOTS.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _REQUEST_SLOTS.release()
    allow_reuse_address = True

# 启动时清理上次崩溃遗留的临时文件，只扫本应用前缀。
STALE_TEMP_SECONDS = 3600
# 保留旧前缀清扫（新版不再生成，但旧版本残留仍需清理）。
_STALE_TEMP_PREFIXES = ("YuZip-split-", "YuZip-tar-", "YuZip-sfx-", ".YuZip-stream-",
                        ".YuZip-bak-", ".YuZip-over-", ".YuZip-aes-")

def sweep_stale_tempfiles():
    """删除上次异常退出遗留且超时的临时归档/暂存目录。"""
    cutoff = time.time() - STALE_TEMP_SECONDS
    tmpdir = tempfile.gettempdir()
    for prefix in _STALE_TEMP_PREFIXES:
        for path in glob.glob(os.path.join(tmpdir, prefix + "*")):
            try:
                if os.stat(path).st_mtime >= cutoff:
                    continue
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    os.unlink(path)
            except OSError:
                pass
    _sweep_journal(cutoff)

def _sweep_journal(cutoff):
    """处理日志里的用户目录临时产物；.YuZip-bak- 不入日志，留给用户人工检查。"""
    try:
        with _yz_vault._TEMP_JOURNAL_LOCK, open(_yz_vault.TEMP_JOURNAL, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return
    kept = []
    changed = False
    for line in lines:
        path = line.rstrip("\n")
        if not path:
            continue
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            changed = True   # 已不存在：正常清理过但日志未及删除，丢掉该行
            continue
        if mtime >= cutoff:
            kept.append(line)
            continue
        changed = True
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                os.unlink(path)
            except OSError:
                pass
    if changed:
        try:
            with _yz_vault._TEMP_JOURNAL_LOCK, open(_yz_vault.TEMP_JOURNAL, "w", encoding="utf-8") as fh:
                fh.writelines(kept)
        except OSError:
            pass

def _terminate_job_procs():
    """停机时终结仍在运行的 7z 子进程，避免遗留孤儿进程继续写盘。"""
    with _yz_core.JOBS_LOCK:
        procs = []
        for job in _yz_core.JOBS.values():
            procs.extend(p for p in (job.get("procs") or []) if p)
            if job.get("proc"):
                procs.append(job["proc"])
    _yz_core.stop_procs(procs, timeout=3)

def main():
    if not os.path.isfile(_yz_config.SEVENZ):
        _yz_http_helpers.log("ERROR: 7zzs not found at %s" % _yz_config.SEVENZ)
        sys.exit(1)
    # 开发开关会跳过 ACL 并注入默认 uid，必须在启动日志里显眼提示，防止误入生产。
    if _yz_acl._dev_no_acl():
        _yz_http_helpers.log("WARNING: YUZIP_DEV_NO_ACL 已开启且无 TRIM_API_TOKEN —— ACL 已禁用、请求将使用默认 uid，切勿用于生产")
    sweep_stale_tempfiles()
    os.makedirs(os.path.dirname(_yz_config.SOCKET_PATH), exist_ok=True)
    # 单实例锁：防止重复启动时第二个进程删掉正在运行实例的 Unix socket 文件。
    lock_fd = os.open(_yz_config.SOCKET_PATH + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock_fd)
        _yz_http_helpers.log("ERROR: another yuzip server is already running")
        sys.exit(1)
    if os.path.exists(_yz_config.SOCKET_PATH):
        os.unlink(_yz_config.SOCKET_PATH)
    server = UnixServer(_yz_config.SOCKET_PATH, Handler)
    _yz_jobs._restore_interrupted()
    _yz_jobs.start_activity_writer()
    threading.Thread(target=_yz_jobs._history_maintenance, daemon=True).start()
    os.chmod(_yz_config.SOCKET_PATH, _yz_config.SOCKET_MODE)
    _yz_http_helpers.log("serving %s on %s (www=%s, socket mode=%o)" % (_yz_config.GATEWAY_PREFIX, _yz_config.SOCKET_PATH, _yz_config.WWW_DIR, _yz_config.SOCKET_MODE))
    # SIGTERM 转 KeyboardInterrupt 走优雅退出，给任务几秒收尾。
    def _on_sigterm(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        downloads.start_downloads()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _yz_jobs.stop_activity_writer()
        downloads.stop_downloads()
        _yz_jobs._checkpoint()
        _yz_vault._flush_vault_hits()
        _terminate_job_procs()
        server.server_close()
        if os.path.exists(_yz_config.SOCKET_PATH):
            os.unlink(_yz_config.SOCKET_PATH)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)
