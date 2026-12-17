# —— 职责：HTTP 服务：路由、UnixServer、启动清理与 main ——

import collections
import glob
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
from http.server import BaseHTTPRequestHandler

from . import config as _yz_config

# 静态资源按 (mtime_ns, size) 缓存内容，配 If-Modified-Since 回 304。
# 用有上限的 LRU，避免静态文件路径极多时缓存无限增长（其它缓存均有上限，此处补上）。
_STATIC_CACHE = collections.OrderedDict()
_STATIC_CACHE_MAX = 128
# 同步重接口信号量由 core.HEAVY_SYNC 统一持有，导入后注入 _HEAVY_API。
# 线程数上限：超过后新连接立即关闭，避免大量慢连接把进程拖进线程风暴。
_REQUEST_SLOTS = threading.BoundedSemaphore(64)

def _static_file(target):
    """返回 (mtime_ns, size, etag, mime, data) 或 None。"""
    cached = _STATIC_CACHE.get(target)
    try:
        st = os.stat(target)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    if cached is not None and cached[0:2] == key:
        # 多线程下 stat 期间该键可能已被淘汰，忽略 KeyError。
        try:
            _STATIC_CACHE.move_to_end(target)
        except KeyError:
            pass
        return cached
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
    # ETag 用 mtime_ns+size 拼出，足够区分版本且无需对整包算哈希。
    etag = '"%x-%x"' % key
    result = (st.st_mtime_ns, st.st_size, etag, mime, data)
    _STATIC_CACHE[target] = result
    try:
        _STATIC_CACHE.move_to_end(target)
    except KeyError:
        pass
    while len(_STATIC_CACHE) > _STATIC_CACHE_MAX:
        _STATIC_CACHE.popitem(last=False)
    return result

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
    kind = job["kind"].strip("/")
    route_fn = {"extract": _yz_extract.do_extract, "archive": _yz_archive.do_archive}.get(kind)
    if route_fn is None:
        raise ValueError("该任务类型不支持重试")
    submit_params = dict(params)
    submit_params["uid"] = uid
    submit_params.update(overrides)
    new_id = _yz_jobs.new_job(job["kind"], job.get("title", ""), uid, submit_params)
    _yz_jobs.submit_job(new_id, route_fn, submit_params)
    return new_id


def retry_job_with_password(jid, uid, password, encoding):
    """为缺密码任务补密码并重提，返回新任务 id；锁内消费待重试标记，重复请求不生效。"""
    if not isinstance(password, str) or not password:
        raise ValueError("密码必须是非空字符串")
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        params = _yz_jobs._unseal_job_params(job.get("params")) if job else None
        if not job or job.get("ok") or not job.get("needPassword") or params is None:
            job = None
        else:
            job.update(needPassword=False, error="密码已提交，任务已重新提交")
    if job is None:
        raise ValueError("该任务当前不接受密码重试")
    return _resubmit_job(job, params, uid, password=password,
                         passwordEncoding=encoding if isinstance(encoding, str) else "")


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
    with _yz_core.JOBS_LOCK:
        for jid in [j for j, v in _yz_core.JOBS.items()
                    if v.get("done") and str(v.get("uid")) == str(uid)]:
            _yz_core.JOBS.pop(jid, None)
    _yz_http_helpers.json_response(handler, 200, {"ok": True})
    return

@_value_error_as_400
def _post_parallel(handler, data, uid):
    action = data.get("action") or "get"
    if action == "set":
        n = _yz_core.set_parallel(data.get("max"))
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
    # 并发预算由 precheck_batch 内逐包 HEAVY_SYNC 控制，外层不再占槽。
    result = _yz_extract.precheck_batch(
        paths, password=data.get("password") or "",
        password_encoding=data.get("passwordEncoding") or "",
        codepage=data.get("codepage") or "", uid=uid)
    _yz_http_helpers.json_response(handler, 200, result)
    return

def _post_batch_extract(handler, data, uid):
    paths = data.get("paths")
    if not isinstance(paths, list) or not paths:
        _yz_http_helpers.error(handler, 400, "paths 必须是非空数组")
        return
    ids = []
    for path_item in paths:
        params = dict(data)
        params["path"] = path_item
        params["uid"] = data["uid"]  # 保持与通用 /api/extract 一致的 int uid
        # autoRename 以用户勾选为准；未传时保持旧的批量默认（自动重命名）。
        params["autoRename"] = bool(data.get("autoRename", True))
        # 每个子任务用各自压缩包文件名作标题，与单个解压一致。
        file_title = "解压 " + os.path.basename(str(path_item))
        jid = _yz_jobs.new_job("extract", file_title, uid, params)
        _yz_jobs.submit_job(jid, _yz_extract.do_extract, params)
        ids.append(jid)
    _yz_http_helpers.json_response(handler, 202, {"ok": True, "ids": ids, "count": len(ids)})
    return

def _post_cancel(handler, data, uid):
    jid = data.get("id", "")
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        terminal = bool(job and job.get("done"))
        if not job or terminal:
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
    # 排队中直接摘除，并同步收尾状态，避免永久留在队列中无法回收。
    with _yz_core.PARALLEL_LOCK:
        for queued in [item for item in _yz_core._JOB_QUEUE if item[0] == jid]:
            try:
                _yz_core._JOB_QUEUE.remove(queued)
            except ValueError:
                pass
        if job and job.get("queued"):
            _yz_core._job_update(job, done=True, finished=time.time(),
                        error="任务已取消", queued=False)
    if proc and proc not in procs:
        procs.append(proc)
    stopped = _cancel_job_procs(procs)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "cancelled": bool(job), "stopped": stopped})
    return

@_value_error_as_400
def _post_resolve_confirm(handler, data, uid):
    # 体积超限处置：continue 带 sizeConfirmed 重提，cancel 标记取消。
    jid = data.get("id", "")
    action = data.get("action") or "continue"
    with _yz_core.JOBS_LOCK:
        job = _get_owned_job(jid, uid)
        params = _yz_jobs._unseal_job_params(job.get("params")) if job else None
        is_pending = bool(job and job.get("needConfirm") and not job.get("confirmResolved"))
        if not job or not is_pending or params is None:
            job = None
        elif action in ("cancel", "cancelled"):
            # 兼容 cancelled 与 cancel 两种写法。
            job.update(confirmResolved="cancelled", cancelled=True,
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
    new_id = _resubmit_job(job, params, uid, sizeConfirmed=True)
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "action": "continued", "id": new_id})
    return

@_value_error_as_400
def _post_job_retry(handler, data, uid):
    # 服务端保留任务参数，刷新后仍可为缺密码任务补密码重提，不依赖前端内存。
    new_id = retry_job_with_password(data.get("id", ""), uid,
                                     data.get("password") or "",
                                     data.get("passwordEncoding") or "")
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "id": new_id})
    return

def _post_list(handler, data, uid):
    # 列目录很快，直接返回结果而非任务 ID。
    job = _yz_jobs.ephemeral_job("list")
    try:
        with _HEAVY_API:
            result, _auto_src = _yz_settings.auto_list_with_password(job, data)
    except _yz_http_helpers.PasswordRequired as exc:
        _yz_http_helpers.error(handler, 401, str(exc), needPassword=True)
        return
    except Exception as exc:
        _bad_request(handler, exc)
        return
    finally:
        # /api/list 不经过 worker()，临时 SFX 切片在这里清理。
        _yz_vault._unlink_many_quiet(job.pop("tempfiles", []))
    result["ok"] = True
    _yz_http_helpers.json_response(handler, 200, result)
    return

@_exception_as_400
def _post_probe(handler, data, uid):
    with _HEAVY_API:
        result = _yz_extract.probe_archive(data.get("path"), uid)
    result["ok"] = True
    _yz_http_helpers.json_response(handler, 200, result)
    return

@_exception_as_400
def _post_browse(handler, data, uid):
    result = _yz_pathutil.browse_dirs(data.get("path") or "", uid)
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
        elif action == "save":
            pwd = data.get("password")
            # API 边界校验类型：非字符串会让 _vault_enc 原样返回而明文落盘。
            if not isinstance(pwd, str) or not pwd:
                _yz_http_helpers.error(handler, 400, "密码必须是非空字符串")
                return
            is_new = _yz_vault.vault_remember(uid, pwd, data.get("label"))
            items = _yz_vault.vault_list(uid)
            existed = not is_new
        elif action == "update":
            pwd = data.get("password")
            if not isinstance(pwd, str) or not pwd:
                _yz_http_helpers.error(handler, 400, "密码必须是非空字符串")
                return
            if not _yz_vault.vault_update(uid, data.get("id"), pwd,
                                data.get("label")):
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
        _yz_http_helpers.error(handler, 500, "密码库操作失败: %s" % exc)
        return
    # 密码只会回传给拥有该密码的网关用户。
    safe = [{"id": it.get("id"), "label": it.get("label"),
             "password": it.get("password")}
            for it in items]
    _yz_http_helpers.json_response(handler, 200, {"ok": True, "items": safe,
                              "existed": existed})
    return

# do_POST 路由表：path → 处理函数(handler, data, uid)。
# 公共部分（/api/ 前缀、JSON 解析、网关校验、未知接口 404）在 do_POST 统一处理，
# 各处理函数只负责参数校验与业务；/api/extract、/api/archive 留在末尾。
_POST_ROUTES = {
    "/api/settings": _post_settings,
    "/api/job-password": _post_job_password,
    "/api/jobs/clear": _post_jobs_clear,
    "/api/parallel": _post_parallel,
    "/api/batch-precheck": _post_batch_precheck,
    "/api/batch-extract": _post_batch_extract,
    "/api/cancel": _post_cancel,
    "/api/resolve-confirm": _post_resolve_confirm,
    "/api/job-retry": _post_job_retry,
    "/api/list": _post_list,
    "/api/probe": _post_probe,
    "/api/browse": _post_browse,
    "/api/stat": _post_stat,
    "/api/vault": _post_vault,
}

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60  # 空闲 keep-alive / 读请求超时，避免慢连接长期占用线程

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
        if path == "/api/config":
            uid = self._uid()
            if not _yz_core.valid_uid(uid):
                _yz_http_helpers.error(self, 401, "缺少有效的网关用户身份")
                return
            home = ""
            for guess in sorted(glob.glob("/vol*/%d" % int(uid))):
                if re.fullmatch(r"/vol\d+/%d" % int(uid), guess) and os.path.isdir(guess):
                    home = guess
                    break
            formats = ["7z", "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "gz", "bz2", "xz"]
            _yz_http_helpers.json_response(self, 200, {
                "ok": True, "app": _yz_config.APP_NAME,
                "codepages": _yz_codec.codepage_choices(),
                "formats": formats,
                "archiveCapabilities": {f: _yz_archive.archive_format_capabilities(f) for f in formats},
                "extractOnly": ["rar", "rar5", "arj", "lzh", "iso", "cab", "wim"],
                "home": home,
                "browseRoots": _yz_pathutil.authorized_roots(uid),
                "settings": _yz_settings.get_settings(uid),
            })
            return
        if path in ("/api/jobs", "/api/job/log"):
            uid = self._uid()
            if not _yz_core.valid_uid(uid):
                _yz_http_helpers.error(self, 401, "缺少有效的网关用户身份")
                return
        if path == "/api/jobs":
            r = {"ok": True, "jobs": _yz_jobs.list_jobs(uid)}
            r.update(_yz_jobs.job_queue_info())
            _yz_http_helpers.json_response(self, 200, r)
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
        cached = _static_file(target)
        if cached is None:
            _yz_http_helpers.error(self, 404, "not found")
            return
        _mtime_ns, _size, etag, mime, data = cached
        # 命中 If-None-Match：内容未变，回 304 省掉整包传输。
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("ETag", etag)
        self.send_header("Last-Modified", self.date_time_string(_mtime_ns // 1_000_000_000))
        self.send_header("Cache-Control", "no-cache")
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
        data["uid"] = int(uid)
        handler = _POST_ROUTES.get(path)
        if handler is not None:
            handler(self, data, uid)
            return

        routes = {"/api/extract": _yz_extract.do_extract, "/api/archive": _yz_archive.do_archive}
        fn = routes.get(path)
        if not fn:
            _yz_http_helpers.error(self, 404, "未知接口")
            return
        jid = _yz_jobs.new_job(path.rsplit("/", 1)[-1], data.get("title") or "", uid, data)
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
    os.chmod(_yz_config.SOCKET_PATH, _yz_config.SOCKET_MODE)
    _yz_http_helpers.log("serving %s on %s (www=%s, socket mode=%o)" % (_yz_config.GATEWAY_PREFIX, _yz_config.SOCKET_PATH, _yz_config.WWW_DIR, _yz_config.SOCKET_MODE))
    # SIGTERM 转 KeyboardInterrupt 走优雅退出，给任务几秒收尾。
    def _on_sigterm(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _terminate_job_procs()
        server.server_close()
        if os.path.exists(_yz_config.SOCKET_PATH):
            os.unlink(_yz_config.SOCKET_PATH)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)
