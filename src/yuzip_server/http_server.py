# —— 职责：HTTP 服务：Handler 路由、UnixServer、启动清理与 main ——
# 静态资源缓存：开页即读盘并全量重下在 NAS 下拖慢首屏；按 (mtime_ns, size) 缓存内容、配 If-Modified-Since 回 304，文件一变缓存键随之变化。
_STATIC_CACHE = {}
# 列表/预检/探测走线程内同步执行，单独限并发，避免占满线程拖垮任务队列。
_HEAVY_API = threading.BoundedSemaphore(2)

def _static_file(target):
    """返回 (mtime_ns, size, etag, mime, data) 或 None（读取失败）。"""
    cached = _STATIC_CACHE.get(target)
    try:
        st = os.stat(target)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    if cached is not None and cached[0:2] == key:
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
    return result

def _resubmit_job(job, params, uid, **overrides):
    """按任务种类重建并提交新任务，返回新任务 id。"""
    kind = job["kind"].lstrip("/")
    if kind.startswith("api/"):
        kind = kind[4:]
    route_fn = {"extract": do_extract, "archive": do_archive, "test": do_test_archive}.get(kind)
    if route_fn is None:
        raise ValueError("该任务类型不支持重试")
    submit_params = dict(params)
    submit_params["uid"] = uid
    submit_params.update(overrides)
    new_id = new_job(job["kind"], job.get("title", ""), uid, submit_params)
    if job.get("_retry_identity"):
        with JOBS_LOCK:
            JOBS[new_id].update(_retry_identity=job["_retry_identity"], _retry_nested=True)
    if job.get("_volume_set"):
        with JOBS_LOCK:
            JOBS[new_id]["_volume_set"] = job["_volume_set"]
        route_fn = do_volume_set
    submit_job(new_id, route_fn, submit_params)
    return new_id


def retry_job_with_password(jid, uid, password, encoding):
    """为缺密码任务补密码并重提，返回新任务 id；锁内消费待重试标记，重复请求不生效。"""
    if not isinstance(password, str) or not password:
        raise ValueError("密码必须是非空字符串")
    with JOBS_LOCK:
        job = JOBS.get(jid)
        if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
            job = None
        params = _unseal_job_params(job.get("params")) if job else None
        if not job or job.get("ok") or not job.get("needPassword") or params is None:
            job = None
        else:
            job.update(needPassword=False, params=None, error="密码已提交，任务已重新提交")
    if job is None:
        raise ValueError("该任务当前不接受密码重试")
    return _resubmit_job(job, params, uid, password=password,
                         passwordEncoding=encoding if isinstance(encoding, str) else "")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # UnixStreamServer 用字符串作 client_address，而 address_string() 无法对字符串做索引。
        client = str(self.client_address) if self.client_address else "-"
        log("%s - %s" % (client, fmt % args))

    def _path(self):
        raw = urllib.parse.urlsplit(self.path).path
        if GATEWAY_PREFIX and raw.startswith(GATEWAY_PREFIX + "/"):
            raw = raw[len(GATEWAY_PREFIX):]
        elif GATEWAY_PREFIX and raw == GATEWAY_PREFIX:
            raw = "/"
        return urllib.parse.unquote(raw)

    def _uid(self):
        uid = self.headers.get("X-Trim-Userid", "")
        # 仅本地开发关 ACL 时补默认 uid 让纯浏览器直连能走通 full chain；有 token（生产）时忽略开发开关，避免绕过网关身份注入。
        if not uid and _dev_no_acl():
            return "1000"
        return uid

    def do_GET(self):
        path = self._path()
        if path == "/api/ping":
            # 界面探活用，不起子进程，可频繁调用。
            json_response(self, 200, {"ok": True, "app": APP_NAME})
            return
        if path == "/api/config":
            uid = self._uid()
            if not valid_uid(uid):
                error(self, 401, "缺少有效的网关用户身份")
                return
            home = ""
            for guess in sorted(glob.glob("/vol*/%d" % int(uid))):
                if re.fullmatch(r"/vol\d+/%d" % int(uid), guess) and os.path.isdir(guess):
                    home = guess
                    break
            formats = ["7z", "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "gz", "bz2", "xz"]
            json_response(self, 200, {
                "ok": True, "app": APP_NAME,
                "codepages": codepage_choices(),
                "formats": formats,
                "archiveCapabilities": {f: archive_format_capabilities(f) for f in formats},
                "extractOnly": ["rar", "rar5", "arj", "lzh", "iso", "cab", "wim"],
                "home": home,
                "browseRoots": authorized_roots(uid),
                "settings": get_settings(uid),
            })
            return
        if path in ("/api/jobs", "/api/job", "/api/job/log"):
            uid = self._uid()
            if not valid_uid(uid):
                error(self, 401, "缺少有效的网关用户身份")
                return
        if path == "/api/jobs":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            compact = query.get("compact") == ["1"]
            rows = list_jobs(uid, compact)
            r = {"ok": True, "jobs": rows}
            if compact:
                limit = min(200, int(query.get("limit", ["40"])[0][:3])) if query.get("limit", [""])[0].isdigit() else 40
                active = [j for j in rows if not j["done"] or not j["clearable"]]
                history = [j for j in rows if j["clearable"]]
                r.update(jobs=active + history[:limit], more=len(history) > limit)
                if query.get("since"):
                    r["ids"] = [j["id"] for j in r["jobs"]]
                    r["jobs"] = [j for j in r["jobs"] if not j["clearable"]
                                 or j["id"] not in query["since"][0].split(",")]
            r.update(job_queue_info())
            json_response(self, 200, r)
            return
        if path == "/api/job":
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            jid = q.get("id", [""])[0]
            view = job_view(jid, uid)
            if not view:
                error(self, 404, "任务不存在")
            else:
                json_response(self, 200, {"ok": True, "job": view})
            return
        if path == "/api/job/log":
            # 按需取完整日志（轮询只回末尾 60 行）。
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            jid = q.get("id", [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
                    job = None
                lines = list(job["log"]) if job else None
            if lines is None:
                error(self, 404, "任务不存在")
            else:
                json_response(self, 200, {"ok": True, "log": lines})
            return
        if path.startswith("/api/"):
            error(self, 404, "未知接口")
            return
        rel = path.lstrip("/") or "index.html"
        www_root = os.path.realpath(WWW_DIR)
        target = os.path.realpath(os.path.join(WWW_DIR, rel))
        if not target.startswith(www_root + os.sep) and target != www_root:
            error(self, 403, "forbidden")
            return
        if os.path.isdir(target):
            target = os.path.realpath(os.path.join(target, "index.html"))
            if not target.startswith(www_root + os.sep):
                error(self, 403, "forbidden")
                return
        if not os.path.isfile(target):
            error(self, 404, "not found")
            return
        cached = _static_file(target)
        if cached is None:
            error(self, 404, "not found")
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
        path = self._path()
        if not path.startswith("/api/"):
            error(self, 404, "未知接口")
            return
        try:
            data = read_json(self)
        except Exception as exc:
            error(self, 400, "请求格式错误: %s" % exc)
            return
        uid = self._uid()
        if not valid_uid(uid):
            error(self, 401, "缺少有效的网关用户身份")
            return
        if not isinstance(data, dict):
            error(self, 400, "请求必须为对象")
            return
        if "id" in data and not isinstance(data["id"], str):
            error(self, 400, "无效的编号")
            return
        data["uid"] = int(uid)
        if path in ("/api/extract", "/api/test", "/api/archive", "/api/batch-extract"):
            paths = data.get("paths")
            count = len(paths) if path == "/api/batch-extract" and isinstance(paths, list) else 1
            with JOBS_LOCK:
                busy = sum(j.get("uid") == str(uid) and not j.get("done") for j in JOBS.values())
            if busy + count > 200:
                error(self, 429, "账号最多同时提交 200 项，请等待部分任务完成后再试")
                return

        if isinstance(data.get("password"), dict):
            ref = data["password"].get("vaultId")
            item = next((it for it in vault_list(uid) if it.get("id") == ref and ref), None)
            if not item:
                error(self, 400, "密码条目已失效，请重新选择")
                return
            data["password"] = item["password"]
        data.pop("_selection_identity", None)
        if path == "/api/extract":
            try:
                _resolve_selection(data, uid)
            except (OSError, TypeError, KeyError, ValueError) as exc:
                error(self, 400, str(exc))
                return

        if path == "/api/settings":
            patch = {key: data[key] for key in FEATURE_DEFAULTS if key in data}
            if not patch:
                error(self, 400, "没有可更新的设置项")
                return
            try:
                updated = update_settings(patch, uid)
            except ValueError as exc:
                error(self, 400, str(exc))
                return
            json_response(self, 200, {"ok": True, "settings": updated})
            return

        if path == "/api/job-password":
            # 内层包等待用户输入密码：提交密码继续或跳过该包；校验 promptId 防止过期提交。
            jid = data.get("id", "")
            action = (data.get("action") or "ok").strip().lower()
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
                    job = None
                wait = job.get("_pwd_wait") if job else None
                prompt_id = wait.get("promptId") if wait else None
            if (not job or not wait or prompt_id != data.get("promptId")
                    or wait.get("event") is None):
                error(self, 400, "该任务当前不需要输入密码")
                return
            if action in ("skip", "cancel", "cancelled"):
                wait["result"] = {"action": "skip"}
                wait["event"].set()
                json_response(self, 200, {"ok": True, "action": "skip"})
                return
            pwd = data.get("password")
            if not isinstance(pwd, str) or not pwd:
                error(self, 400, "密码必须是非空字符串")
                return
            enc = data.get("passwordEncoding")
            if enc is not None and not isinstance(enc, str):
                error(self, 400, "passwordEncoding 必须是字符串")
                return
            wait["result"] = {"action": "ok", "password": pwd,
                              "passwordEncoding": (enc or "").strip()}
            wait["event"].set()
            json_response(self, 200, {"ok": True, "action": "ok"})
            return

        if path == "/api/jobs/clear":
            selected = data.get("ids")
            if selected is not None and (not isinstance(selected, list) or
                                         any(not isinstance(i, str) for i in selected)):
                error(self, 400, "无效的任务列表")
                return
            with JOBS_LOCK:
                ids = [j for j, v in JOBS.items() if _clearable(v) and str(v.get("uid")) == str(uid)
                       and (selected is None or j in selected)]
                if not data.get("preview"):
                    for jid in ids:
                        JOBS.pop(jid, None)
            json_response(self, 200, {"ok": True, "ids": ids})
            return

        if path == "/api/parallel":
            action = data.get("action") or "get"
            if action == "set":
                try:
                    n = set_parallel(data.get("max"))
                except ValueError as exc:
                    # 已回 400 须立刻 return，否则 n 未绑定抛错并重复写响应。
                    error(self, 400, str(exc))
                    return
                pump_jobs()
                json_response(self, 200, {"ok": True, "max": n, **job_queue_info()})
                return
            json_response(self, 200, {"ok": True, **job_queue_info()})
            return

        if path in ("/api/batch-precheck", "/api/batch-extract") and isinstance(data.get("paths"), list) and len(data["paths"]) > 200:
            error(self, 400, "单批最多 200 个外包，请分批提交")
            return
        if path == "/api/batch-precheck":
            paths = data.get("paths")
            if not isinstance(paths, list) or not paths:
                error(self, 400, "paths 必须是非空数组")
                return
            try:
                with _HEAVY_API:
                    result = precheck_batch(
                        paths, password=data.get("password") or "",
                        password_encoding=data.get("passwordEncoding") or "",
                        codepage=data.get("codepage") or "", uid=uid)
            except Exception as exc:
                error(self, 400, str(exc))
                return
            json_response(self, 200, result)
            return

        if path == "/api/batch-extract":
            if data.get("members") is not None or "selection" in data:
                error(self, 400, "批量解压不接受成员选择，请逐包选择")
                return
            paths = data.get("paths")
            if not isinstance(paths, list) or not paths:
                error(self, 400, "paths 必须是非空数组")
                return
            if not all(isinstance(p, str) and p for p in paths):
                error(self, 400, "批次路径不能为空")
                return
            ids, requests = [], []
            for path_item in paths:
                params = dict(data)
                params.pop("paths", None)
                params["path"] = path_item
                params["uid"] = data["uid"]  # 保持与通用 /api/extract 一致的 int uid
                # autoRename 以用户勾选为准；未传时保持旧的批量默认（自动重命名）。
                params["autoRename"] = bool(data.get("autoRename", True))
                # 每个子任务用各自压缩包文件名作标题，与单个解压「解压 xxx.zip」一致，队列里一眼看出是哪一包。
                file_title = "解压 " + os.path.basename(str(path_item))
                jid = new_job("extract", file_title, uid, params)
                ids.append(jid)
                requests.append(params)
            prefs = get_settings(uid)
            opts = data.get("options")
            if isinstance(opts, dict) and type(opts.get("recursiveExtract")) is bool:
                prefs["recursiveExtract"] = opts["recursiveExtract"]
            batch = ExtractionBatch(uid, ids, prefs)
            with JOBS_LOCK:
                for jid in ids:
                    JOBS[jid]["_batch"] = batch
                    JOBS[jid]["batchId"] = ids[0]
            for jid, params in zip(ids, requests):
                submit_job(jid, do_extract, params)
            json_response(self, 202, {"ok": True, "ids": ids, "count": len(ids)})
            return

        if path == "/api/prioritize":
            jid = data.get("id")
            with JOBS_LOCK:
                job = JOBS.get(jid) if isinstance(jid, str) else None
                own = job and job.get("uid") == str(uid)
            moved = False
            if own:
                with PARALLEL_LOCK:
                    queued = next((v for v in _JOB_QUEUE if v[0] == jid), None)
                    if queued:
                        _JOB_QUEUE.remove(queued)
                        _JOB_QUEUE.appendleft(queued)
                        moved = True
            json_response(self, 200, {"ok": True, "moved": moved})
            return

        if path == "/api/cancel":
            jid = data.get("id", "")
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and (job.get("done") or (job.get("uid") is not None and str(job["uid"]) != str(uid))):
                    job = None
                if job:
                    job["cancelled"] = True
                procs = list(job.get("procs") or []) if job else []
                proc = job.get("proc") if job else None
            wait = job.get("_pwd_wait") if job else None
            if wait is not None and wait.get("event") is not None:
                try:
                    wait["event"].set()
                except Exception:
                    pass
            # 排队中直接摘除，并同步收尾状态，避免永久留在队列中无法回收。
            with PARALLEL_LOCK:
                removed = False
                for queued in [item for item in _JOB_QUEUE if job and item[0] == jid]:
                    try:
                        _JOB_QUEUE.remove(queued)
                        removed = True
                    except ValueError:
                        pass
                if removed:
                    _job_update(job, done=True, finished=time.time(),
                                error="任务已取消", queued=False)
            if removed:
                _activity.set()
                _job_pop(job, "params")
                _finish_batch_job(job)
            if proc and proc not in procs:
                procs.append(proc)
            alive = [p for p in procs if p and p.poll() is None]
            for p in alive:
                try:
                    p.terminate()
                except Exception:
                    pass
            stopped = False
            for p in alive:
                try:
                    p.wait(timeout=5)
                    stopped = True
                except Exception:
                    try:
                        p.kill()
                        stopped = True
                    except Exception:
                        pass
            json_response(self, 200, {"ok": True, "cancelled": bool(job), "stopped": stopped})
            return

        if path == "/api/resolve-confirm":
            # 体积超限任务的处置：continue=带 sizeConfirmed 重提原任务，cancel=标记已取消；参数取自服务端 job["params"]，前端刷新后仍可处理。
            jid = data.get("id", "")
            action = data.get("action") or "continue"
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
                    job = None
                params = _unseal_job_params(job.get("params")) if job else None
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
                error(self, 400, "该任务当前不接受确认处理")
                return
            if action in ("cancel", "cancelled"):
                json_response(self, 200, {"ok": True, "action": "cancelled"})
                return
            # continue：待确认标记已在锁内消费，重复请求不会再重提。
            try:
                new_id = _resubmit_job(job, params, uid, sizeConfirmed=True)
            except ValueError as exc:
                error(self, 400, str(exc))
                return
            _job_pop(job, "params")
            json_response(self, 200, {"ok": True, "action": "continued", "id": new_id})
            return

        if path == "/api/retry-nested":
            try:
                jid = retry_nested(data.get("id"), data.get("token"), uid)
            except (OSError, ValueError) as exc:
                error(self, 400, str(exc))
                return
            json_response(self, 200, {"ok": True, "id": jid})
            return

        if path == "/api/job-retry":
            # 服务端保留任务参数，刷新后仍可为缺密码任务补密码重提，不依赖前端内存。
            try:
                new_id = retry_job_with_password(data.get("id", ""), uid,
                                                 data.get("password") or "",
                                                 data.get("passwordEncoding") or "")
            except ValueError as exc:
                error(self, 400, str(exc))
                return
            json_response(self, 200, {"ok": True, "id": new_id})
            return

        if path == "/api/list":
            # 列目录很快，直接返回结果而非任务 ID。
            job = {"id": "-", "kind": "list", "progress": 0, "log": [],
                   "proc": None, "procs": [], "cancelled": False}
            try:
                with _HEAVY_API:
                    result, _auto_src = auto_list_with_password(job, data)
                    _compact_listing(result, uid)
            except PasswordRequired as exc:
                error(self, 401, str(exc), needPassword=True)
                return
            except Exception as exc:
                error(self, 400, str(exc))
                return
            finally:
                # /api/list 不经过 worker()，临时 SFX 切片在这里清理。
                for tmp in job.pop("tempfiles", []):
                    _unlink_quiet(tmp)
            result["ok"] = True
            json_response(self, 200, result)
            return

        if path == "/api/probe":
            try:
                with _HEAVY_API:
                    result = probe_archive(data.get("path"), uid)
            except Exception as exc:
                error(self, 400, str(exc))
                return
            result["ok"] = True
            json_response(self, 200, result)
            return

        if path == "/api/browse":
            try:
                result = browse_dirs(data.get("path") or "", uid, offset=data.get("offset", 0),
                                     limit=data.get("limit", 0), query=str(data.get("query") or ""),
                                     dirs_only=bool(data.get("dirsOnly")))
            except Exception as exc:
                error(self, 400, str(exc))
                return
            result["ok"] = True
            json_response(self, 200, result)
            return

        if path == "/api/stat":
            try:
                items = stat_sources(data.get("paths") or [], uid)
            except Exception as exc:
                error(self, 400, str(exc))
                return
            json_response(self, 200, {"ok": True, "items": items})
            return

        if path == "/api/vault":
            action = data.get("action") or "list"
            try:
                existed = False
                if action == "list":
                    items = vault_list(uid)
                elif action == "import":
                    incoming = data.get("items")
                    if not isinstance(incoming, list) or not (0 < len(incoming) <= VAULT_MAX):
                        raise ValueError("无效的密码库或条目数量")
                    with VAULT_LOCK:
                        db = _vault_load()
                        items = db.setdefault(_vault_key(uid), [])
                        seen = {it["password"] for it in items}
                        for row in incoming:
                            if (not isinstance(row, dict) or not isinstance(row.get("password"), str)
                                    or not row["password"] or not isinstance(row.get("label"), str)):
                                raise ValueError("条目格式错误")
                            if row["password"] not in seen:
                                items.append(dict(id=uuid.uuid4().hex[:10], label=row["label"], password=row["password"]))
                                seen.add(row["password"])
                        if len(items) > VAULT_MAX:
                            raise ValueError("导入后超过容量，未保存")
                        _vault_save(db)
                elif action == "reveal":
                    item = next((it for it in vault_list(uid) if it["id"] == data.get("id")), None)
                    if not item:
                        error(self, 404, "密码条目已失效")
                    else:
                        json_response(self, 200, {"ok": True, "password": item["password"]})
                    return
                elif action == "save":
                    pwd = data.get("password")
                    # API 边界校验类型：非字符串会让 _vault_enc 原样返回而明文落盘。
                    if not isinstance(pwd, str) or not pwd:
                        error(self, 400, "密码必须是非空字符串")
                        return
                    is_new = vault_remember(uid, pwd, data.get("label"))
                    items = vault_list(uid)
                    existed = not is_new
                elif action == "update":
                    pwd = data.get("password")
                    if not isinstance(pwd, str) or not pwd:
                        error(self, 400, "密码必须是非空字符串")
                        return
                    if not vault_update(uid, data.get("id"), pwd,
                                        data.get("label"), merge=False):
                        error(self, 400, "没有找到要修改的密码条目")
                        return
                    items = vault_list(uid)
                elif action == "delete":
                    vault_forget(uid, data.get("id"))
                    items = vault_list(uid)
                else:
                    error(self, 400, "未知操作: %s" % action)
                    return
            except Exception as exc:
                error(self, 400 if isinstance(exc, ValueError) else 500, "密码库操作失败: %s" % exc)
                return
            safe = [{"id": it.get("id"), "label": it.get("label")} for it in items]
            json_response(self, 200, {"ok": True, "items": safe, "capacity": VAULT_MAX,
                                      "existed": existed})
            return

        routes = {"/api/extract": do_extract, "/api/archive": do_archive, "/api/test": do_test_archive}
        fn = routes.get(path)
        if not fn:
            error(self, 404, "未知接口")
            return
        jid = new_job(path.rsplit("/", 1)[-1], data.get("title") or "", uid, data)
        submit_job(jid, fn, data)
        json_response(self, 202, {"ok": True, "id": jid})

class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

# 启动时只跑一次，清理上次崩溃遗留的临时文件；只扫系统临时目录的本应用前缀，避免误伤用户目录同名文件。
STALE_TEMP_SECONDS = 3600
# 保留 YuZip-tar-/YuZip-sfx- 前缀：新版不再生成，但旧版本崩溃遗留的目录仍需清扫，删掉前缀会让它们永远残留。
_STALE_TEMP_PREFIXES = ("YuZip-split-", "YuZip-tar-", "YuZip-sfx-", ".YuZip-stream-",
                        ".YuZip-bak-", ".YuZip-over-", ".YuZip-aes-")

def sweep_stale_tempfiles():
    """删除上次异常退出遗留、且已超过 STALE_TEMP_SECONDS 的临时归档/暂存目录。"""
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
    """处理日志里的用户目录临时产物（.YuZip-over-/.YuZip-aes-）；.YuZip-bak- 不入日志——回滚失败时备份要留给用户人工检查，不能被清扫删掉。"""
    try:
        with _TEMP_JOURNAL_LOCK, open(TEMP_JOURNAL, "r", encoding="utf-8") as fh:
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
            with _TEMP_JOURNAL_LOCK, open(TEMP_JOURNAL, "w", encoding="utf-8") as fh:
                fh.writelines(kept)
        except OSError:
            pass

def _terminate_job_procs():
    """停机时终结仍在运行的 7z 子进程，避免遗留孤儿进程继续写盘。"""
    with JOBS_LOCK:
        procs = []
        for job in JOBS.values():
            procs.extend(p for p in (job.get("procs") or []) if p)
            if job.get("proc"):
                procs.append(job["proc"])
    for p in procs:
        try:
            if p.poll() is None:
                p.terminate()
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(timeout=3)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass

def main():
    if not os.path.isfile(SEVENZ):
        log("ERROR: 7zzs not found at %s" % SEVENZ)
        sys.exit(1)
    # 开发开关会跳过 ACL 并注入默认 uid，必须在启动日志里显眼提示，防止误入生产。
    if _dev_no_acl():
        log("WARNING: YUZIP_DEV_NO_ACL 已开启且无 TRIM_API_TOKEN —— ACL 已禁用、请求将使用默认 uid，切勿用于生产")
    sweep_stale_tempfiles()
    if os.path.exists(SOCKET_PATH):
        os.unlink(SOCKET_PATH)
    os.makedirs(os.path.dirname(SOCKET_PATH), exist_ok=True)
    server = UnixServer(SOCKET_PATH, Handler)
    _restore_interrupted()
    threading.Thread(target=_activity_writer, daemon=True).start()
    threading.Thread(target=_history_maintenance, daemon=True).start()
    os.chmod(SOCKET_PATH, SOCKET_MODE)
    log("serving %s on %s (www=%s, socket mode=%o)" % (GATEWAY_PREFIX, SOCKET_PATH, WWW_DIR, SOCKET_MODE))
    # fnOS stop 发 SIGTERM（cmd-main 等 5 秒才 SIGKILL）：转成 KeyboardInterrupt 走既有优雅退出，给运行中任务几秒收尾。
    def _on_sigterm(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _checkpoint()
        _flush_vault_hits()
        _terminate_job_procs()
        server.server_close()
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)
