"""下载联动。按用户和下载器查询完成记录，从不枚举监控目录。"""
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
import uuid

from . import acl, core, download_sources as sources, extract, format as formats, jobs, listing, pathutil, settings, splitstream

_DOWNLOAD_STOP = threading.Event()
_DOWNLOAD_LOCKS = [threading.Lock() for _ in range(64)]
_DOWNLOAD_STATUS = {}
_DOWNLOAD_VIEWS = {}
_DOWNLOAD_USERS = set()
_DOWNLOAD_GUARD = threading.Lock()
_BAIDU_RULE_VERSION = 2


def download_snapshot(uid, revision):
    # 任务页轮询只读内存快照，不等待下载器网络请求。
    with _DOWNLOAD_GUARD:
        view = _DOWNLOAD_VIEWS.get(str(int(uid)))
        if view and view["revision"] != revision:
            return view


def _check_provider(state, provider):
    if provider not in tuple(sources.PROVIDERS):
        raise ValueError("请选择下载器")
    error = state.get("providerErrors", {}).get(provider)
    if error:
        raise ValueError(error)


def _download_store(uid):
    return os.path.join(sources.DOWNLOAD_VAR, "downloads-%d.json" % int(uid))


def _load_downloads(uid):
    try:
        with open(_download_store(uid), encoding="utf8") as stream:
            state = json.load(stream)
        # 旧会话无法确认最初授予的范围，暂停使用，保留监控和去重记录。
        state.pop("baiduOnly", None)
        if state["connected"] and "providerErrors" not in state:
            state["connected"] = False
            state["loginError"] = "授权范围已收窄。请在飞牛中撤销旧的雨压缩授权，再按需授权下载器。监控记录已保留。"
        return state
    except FileNotFoundError:
        return {"connected": False, "rules": [], "submitted": []}


def _save_downloads(uid, state):
    os.makedirs(sources.DOWNLOAD_VAR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=sources.DOWNLOAD_VAR, prefix=".YuZip-download-")
    try:
        with os.fdopen(fd, "w", encoding="utf8") as stream:
            json.dump(state, stream, ensure_ascii=False, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, _download_store(uid))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    with _DOWNLOAD_GUARD:
        if state["connected"] and any(r["enabled"] for r in state["rules"]):
            _DOWNLOAD_USERS.add(uid)
        else:
            _DOWNLOAD_USERS.discard(uid)


def _download_directory(value, uid, mode):
    if not isinstance(value, str):
        raise ValueError("请指定有效目录")
    path = value.strip().rstrip("/")
    if pathutil.safe_path(path, must_exist=True) != path or not os.path.isdir(path):
        raise ValueError("请选择实际目录，不支持链接和相对路径")
    if acl.acl_denied(path, uid, mode):
        raise ValueError("请检查监控目录读取和输出目录写入授权")
    return path


def _download_matches(rule, folder):
    return folder == rule["source"] or (rule["recursive"] and folder.startswith(rule["source"] + "/"))


def _download_rule(data, uid, rules):
    provider = data.get("provider")
    if provider not in tuple(sources.PROVIDERS) or not isinstance(data.get("recursive", False), bool):
        raise ValueError("请选择下载器及子目录选项")
    source = _download_directory(data.get("source"), uid, "read")
    dest = data.get("dest", "")
    output = _download_directory(dest or source, uid, "write")
    rule = dict(id=data.get("id") or uuid.uuid4().hex, provider=provider, source=source,
                dest=output if dest else "", recursive=data.get("recursive", False), enabled=True)
    for other in rules:
        if other["id"] == rule["id"] or other["provider"] != provider:
            continue
        if (_download_matches(other, source) or _download_matches(rule, other["source"])):
            raise ValueError("该下载器已有覆盖相同目录的监控任务，请编辑原任务")
    return rule


def verify_download(path, dest, uid, expected=None):
    """授权、文件身份与归档边界在排队及执行时均须成立。"""
    if pathutil.safe_path(path, must_exist=True) != path or os.path.realpath(dest) != dest:
        raise ValueError("文件或输出目录指向链接")
    if acl.acl_denied(path, uid) or acl.check_acl(path, uid, fresh=True) is False:
        raise ValueError("没有下载文件读取权限")
    st = os.lstat(path)
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not st.st_size
            or (expected is not None and st.st_size != expected)):
        raise ValueError("下载文件类型或字节数与任务不符")
    _download_directory(dest, uid, "write")
    identity = listing.selection_identity(path)
    if acl._needs_siblings(path):
        raise ValueError("请手动处理分卷压缩包")
    fmt = formats.detect_format(path)
    if not fmt or fmt == "iso":
        raise ValueError("未能按内容识别压缩包，请手动检查")
    if path.lower().endswith(".exe"):
        if fmt not in ("zip", "7z", "rar", "rar5"):
            raise ValueError("未能确认自解压包")
    elif fmt in ("zip", "7z") and not splitstream.verified_archive_span([path]):
        raise ValueError("归档边界不完整，请手动检查")
    if identity != listing.selection_identity(path):
        raise ValueError("下载文件已经变化")
    return identity


def _queue_download(uid, rule, state, path, size):
    from . import http_server
    dest = rule["dest"] or os.path.dirname(path)
    identity = verify_download(path, dest, uid, size)
    # 不同下载器重复报告同一文件，以及程序重启、历史重新排序均不重复入队。
    fingerprint = hashlib.sha256(repr(identity[1:5]).encode()).hexdigest()
    if fingerprint in state["submitted"]:
        return False
    if not http_server._reserve(uid, 1):
        raise RuntimeError("任务队列已满，稍后重试")
    try:
        prefs = settings.get_settings(uid)
        params = {"uid": int(uid), "path": path, "dest": dest, "_download": True,
                  "_selection_identity": identity, "autoRename": True, "overwrite": False,
                  "threads": int(prefs["defaultThreads"]), "options": {"keepOriginal": True,
                                                                     "pairVolumes": False}}
        # 先保存去重记录，崩溃重启也不会自动重放不可确认的提交。
        state["submitted"] = (state["submitted"] + [fingerprint])[-4096:]
        _save_downloads(uid, state)
        title = sources.PROVIDERS[rule["provider"]] + " · " + os.path.basename(path)
        jid = jobs.new_job("extract", title, uid, params)
        with core.JOBS_LOCK:
            core.JOBS[jid]["_settings_snapshot"] = prefs
        jobs.submit_job(jid, extract.do_extract, params)
        return True
    finally:
        http_server._release_admission(uid, 1)


def _set_download_baseline(rule, rows, upgrading=False):
    # 旧版会漏掉部分百度记录。首次升级只登记历史，避免把恢复识别的旧下载批量解压。
    if rule["provider"] == "baidu":
        rule["baiduVersion"] = _BAIDU_RULE_VERSION
    previous = [key for key in rule.get("seen", []) if key not in rows][-1024:] if upgrading else []
    rule["seen"] = previous + list(rows)
    rule["last"] = ("升级后已同步" if upgrading else "已登记") + " %d 条历史记录，仅处理后续新下载" % len(rows)


def _download_check(uid, state, rules):
    """同一账号每轮对每个下载器只取一次完整快照。查询失败不清空基线。"""
    for provider in sources.PROVIDERS:
        group = [r for r in rules if r["enabled"] and r["provider"] == provider]
        if not group or _DOWNLOAD_STOP.is_set():
            continue
        try:
            _check_provider(state, provider)
            stats = {}
            rows = sources.completed_tasks(uid, provider, stats)
            summary = sources.baidu_summary(stats)
            files = {}
            for rule in group:
                if provider == "baidu" and rule.get("baiduVersion") != _BAIDU_RULE_VERSION:
                    _set_download_baseline(rule, rows, upgrading=True)
                    _save_downloads(uid, state)
                    _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), "", summary)
                    continue
                known = set(rule["seen"])
                new = [key for key in rows if key not in known]
                added = skipped = matched = 0
                reason = ""
                for key in new:
                    if _DOWNLOAD_STOP.is_set():
                        return
                    if key not in files:
                        files[key] = list(sources.completed_files(uid, provider, rows[key]))
                    for path, size in files[key]:
                        if not _download_matches(rule, os.path.dirname(path)):
                            continue
                        matched += 1
                        try:
                            if _DOWNLOAD_STOP.is_set():
                                return
                            added += int(_queue_download(uid, rule, state, path, size))
                        except (ValueError, OSError) as exc:
                            skipped += 1
                            reason = str(exc) if isinstance(exc, ValueError) else "文件不可访问"
                if new:
                    # 包含当前所有完成记录，额外保留近期从下载器中消失的 ID。
                    rule["seen"] = [k for k in rule["seen"] if k not in rows][-1024:] + list(rows)
                    rule["last"] = "新增 %d 条完成记录，提交 %d 个压缩包" % (len(new), added)
                    if skipped:
                        rule["last"] += "，跳过 %d 个（%s）" % (skipped, reason)
                    elif not matched:
                        rule["last"] += "，未匹配到监控范围内有完整路径和大小的独立压缩包"
                    _save_downloads(uid, state)
                _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), "", summary)
        except Exception as exc:
            message = (str(exc) if isinstance(exc, (ValueError, RuntimeError))
                       else "未能保存监控状态" if isinstance(exc, OSError) else "下载器返回异常，请检查连接")
            for rule in group:
                _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), message, "")
        _download_view(uid, state)


def _download_view(uid, state):
    result = []
    for rule in state["rules"]:
        checked, error, summary = _DOWNLOAD_STATUS.get((uid, rule["id"]), (None, "", ""))
        if rule["enabled"]:
            error = state.get("providerErrors", {}).get(rule["provider"], error)
        result.append({**{k: v for k, v in rule.items() if k not in ("seen", "baiduVersion")},
                       "checked": checked, "error": error, "summary": summary})
    view = {"connected": state["connected"], "sessionSaved": "providerErrors" in state, "rules": result,
            "providerErrors": dict(state.get("providerErrors", {})), "loginError": state.get("loginError", "")}
    with _DOWNLOAD_GUARD:
        previous = _DOWNLOAD_VIEWS.get(uid, {})
        if all(previous.get(k) == v for k, v in view.items()):
            return previous
        view["revision"] = uuid.uuid4().hex
        _DOWNLOAD_VIEWS[uid] = view
    return view


def download_action(uid, data):
    action = data.get("action", "list")
    lock = _DOWNLOAD_LOCKS[int(uid) % len(_DOWNLOAD_LOCKS)]
    with lock:
        state = _load_downloads(uid)
        rules = state["rules"]
        if action == "list":
            return _download_view(uid, state)
        if action == "authorize":
            return {"url": sources.authorize_url(uid)}
        if action in ("connect", "disconnect"):
            state["connected"] = False
            state.pop("providerErrors", None)
            state.pop("loginError", None)
            for rule in rules:
                _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
            _save_downloads(uid, state)
            _download_view(uid, state)
            if action == "connect":
                try:
                    state["providerErrors"] = sources.exchange_code(uid, data.get("code"))
                except ValueError as exc:
                    state["loginError"] = str(exc)
                    _save_downloads(uid, state)
                    _download_view(uid, state)
                    raise
                state["connected"] = len(state["providerErrors"]) < len(sources.PROVIDERS)
            else:
                sources.disconnect(uid)
        elif action == "probe":
            if "providerErrors" not in state:
                raise ValueError("请先连接当前飞牛账号")
            provider = data.get("provider")
            if provider not in tuple(sources.PROVIDERS):
                raise ValueError("请选择下载器")
            try:
                stats = {}
                count = sources.probe(uid, provider, stats)
            except ValueError as exc:
                if provider in state["providerErrors"]:
                    state["providerErrors"][provider] = str(exc)
                    _save_downloads(uid, state)
                    _download_view(uid, state)
                raise
            if state["providerErrors"].pop(provider, None):
                state["connected"] = True
                for rule in rules:
                    if rule["provider"] == provider:
                        _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
                _save_downloads(uid, state)
            return {**_download_view(uid, state), "probeCount": stats.get("received", count),
                    "probeSummary": sources.baidu_summary(stats)}
        else:
            rid = data.get("id")
            old = next((r for r in rules if r["id"] == rid), None)
            if not old and (rid or action != "save"):
                raise ValueError("监控任务已不存在，请刷新")
            if action == "remove":
                rules.remove(old)
            elif action == "pause":
                old["enabled"] = False
            elif not state["connected"]:
                raise ValueError("请先连接当前飞牛账号")
            elif action == "check":
                if not old["enabled"]:
                    raise ValueError("请先启用监控任务")
                _download_check(uid, state, [old])
                return _download_view(uid, state)
            elif action in ("save", "resume"):
                if not old and len(rules) >= 32:
                    raise ValueError("每个账号最多添加 32 项监控")
                rule = _download_rule(old if action == "resume" else data, uid, rules)
                _check_provider(state, rule["provider"])
                stats = {}
                rows = sources.completed_tasks(uid, rule["provider"], stats)
                _set_download_baseline(rule, rows)
                _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), "", sources.baidu_summary(stats))
                if old:
                    rules[rules.index(old)] = rule
                else:
                    rules.append(rule)
            else:
                raise ValueError("未知监控操作")
            if action in ("remove", "pause"):
                _DOWNLOAD_STATUS.pop((uid, rid), None)
        _save_downloads(uid, state)
        return _download_view(uid, state)


def _download_loop():
    from . import http_helpers
    while not _DOWNLOAD_STOP.wait(30):
        with _DOWNLOAD_GUARD:
            users = list(_DOWNLOAD_USERS)
        for uid in users:
            if _DOWNLOAD_STOP.is_set():
                return
            try:
                with _DOWNLOAD_LOCKS[int(uid) % len(_DOWNLOAD_LOCKS)]:
                    state = _load_downloads(uid)
                    if state["connected"]:
                        _download_check(uid, state, state["rules"])
            except Exception as exc:
                http_helpers.log("download check failed (%s)" % type(exc).__name__)


def start_downloads():
    # 只恢复应用私有配置索引，不访问任何下载目录。
    try:
        names = os.listdir(sources.DOWNLOAD_VAR)
    except OSError:
        names = []
    for name in names:
        match = re.fullmatch(r"downloads-([0-9]+)\.json", name)
        if match:
            uid = match[1]
            try:
                state = _load_downloads(uid)
                if state["connected"] and any(r["enabled"] for r in state["rules"]):
                    _DOWNLOAD_USERS.add(uid)
            except (OSError, ValueError, KeyError, TypeError):
                continue
    threading.Thread(target=_download_loop, name="download-monitor", daemon=True).start()


def stop_downloads():
    _DOWNLOAD_STOP.set()
