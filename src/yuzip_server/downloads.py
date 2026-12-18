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
_RULE_OPTIONS = (
    "defaultPolicy", "defaultThreads", "autoPassword", "passwordOrder",
    "recursiveExtract", "recursiveDepth", "recursiveLimit", "nestedBudgetMiB",
    "protectResources", "detectHiddenArchives", "cleanupNested", "keepHiddenCarriers",
)


def _rule_options(data, uid):
    follow = data.get("followGlobal", False)
    remove = data.get("deleteOriginal", False)
    overrides = data.get("options", {})
    if not isinstance(follow, bool) or not isinstance(remove, bool) or not isinstance(overrides, dict):
        raise ValueError("监控任务的解压配置无效")
    if any(key not in _RULE_OPTIONS for key in overrides):
        raise ValueError("监控任务含有不支持的解压选项")
    base = settings.get_settings(uid)
    # 旧客户端不传选项时维持自动重命名，不因全局策略变动开启覆盖。
    if "followGlobal" not in data:
        base["defaultPolicy"] = "rename"
    return dict(followGlobal=follow, deleteOriginal=remove, options={
        key: settings._coerce_setting(key, overrides.get(key, base[key])) for key in _RULE_OPTIONS
    })


def _effective_settings(rule, uid):
    prefs = settings.get_settings(uid)
    if "followGlobal" not in rule:
        prefs["defaultPolicy"] = "rename"
    elif not rule["followGlobal"]:
        prefs.update({k: settings._coerce_setting(k, rule["options"][k]) for k in _RULE_OPTIONS})
    # 删除原包是每项监控独立的明确授权。不能随全局设置意外开启。
    prefs.update(deleteOriginal=rule.get("deleteOriginal") is True, pairVolumes=False)
    return prefs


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


def _download_directory(value, uid, mode, label="输出目录"):
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("请指定有效目录")
    path = value.strip().rstrip("/")
    if pathutil.safe_path(path) != path:
        raise ValueError(label + "不能使用链接或相对路径")
    # 监控需要完整目录授权，不接受单文件授权、缓存读权限或子目录写入兜底。
    if acl._within_authorized(path, uid, "write") is False:
        raise ValueError(label + "未获得目录授权，请重新选择并授权")
    if not os.path.isdir(path):
        raise ValueError(label + "不存在或不是文件夹")
    required = (os.R_OK if mode == "read" else os.W_OK) | os.X_OK
    if acl.check_acl(path, uid, mode, fresh=True) is False or not os.access(path, required):
        raise ValueError(label + ("不可读，请检查读取权限" if mode == "read" else "不可写，请检查写入权限"))
    return path


def _download_matches(rule, folder):
    return folder == rule["source"] or (rule["recursive"] and folder.startswith(rule["source"] + "/"))


def _validate_directories(data, uid):
    source = _download_directory(data.get("source"), uid, "read", "监控目录")
    dest = data.get("dest", "")
    if not isinstance(dest, str):
        raise ValueError("输出目录无效")
    if not dest.strip() or data.get("deleteOriginal"):
        label = "删除原包所需的监控目录" if data.get("deleteOriginal") else "原地解压所需的监控目录"
        _download_directory(source, uid, "write", label)
    return source, _download_directory(dest, uid, "write") if dest.strip() else ""


def _download_rule(data, uid, rules):
    provider = data.get("provider")
    if provider not in tuple(sources.PROVIDERS) or not isinstance(data.get("recursive", False), bool):
        raise ValueError("请选择下载器及子目录选项")
    options = _rule_options(data, uid)
    source, output = _validate_directories(data, uid)
    rule = dict(id=data.get("id") or uuid.uuid4().hex, provider=provider, source=source,
                dest=output, recursive=data.get("recursive", False), enabled=True, **options)
    for other in rules:
        if other["id"] == rule["id"] or other["provider"] != provider:
            continue
        if (_download_matches(other, source) or _download_matches(rule, other["source"])):
            raise ValueError("该下载器已有覆盖相同目录的监控任务，请编辑原任务")
    return rule


def verify_download(path, dest, uid, expected=None, remove=False):
    """授权、文件身份与归档边界在排队及执行时均须成立。"""
    if pathutil.safe_path(path, must_exist=True) != path or os.path.realpath(dest) != dest:
        raise ValueError("文件或输出目录指向链接")
    if (acl._within_authorized(path, uid, "write") is False or acl.acl_denied(path, uid)
            or acl.check_acl(path, uid, fresh=True) is False or not os.access(path, os.R_OK)):
        raise ValueError("没有下载文件读取权限")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("下载文件不是独立的普通文件")
    if not st.st_size or (expected is not None and st.st_size != expected):
        raise ValueError("文件大小不符（本地 %d 字节，任务 %s 字节）" % (st.st_size, expected))
    _download_directory(dest, uid, "write")
    if remove and not acl.may_remove_original(path, uid):
        raise ValueError("缺少原包写入、删除或所在目录写入权限")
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


def _queue_download(uid, rule, state, path, size, prefs, task_key):
    from . import http_server
    dest = rule["dest"] or os.path.dirname(path)
    marker = hashlib.sha256(repr((task_key, path, size)).encode()).hexdigest()
    if marker in state.get("delivered", ()):
        return False
    identity = verify_download(path, dest, uid, size, prefs["deleteOriginal"])
    # 不同下载器重复报告同一文件，以及程序重启、历史重新排序均不重复入队。
    fingerprint = hashlib.sha256(repr(identity[1:5]).encode()).hexdigest()
    if fingerprint in state["submitted"]:
        return False
    if not http_server._reserve(uid, 1):
        raise RuntimeError("任务队列已满，稍后重试")
    try:
        policy = prefs["defaultPolicy"]
        params = {"uid": int(uid), "path": path, "dest": dest, "_download": True,
                  "_downloadSize": size, "_selection_identity": identity,
                  "autoRename": policy == "rename", "overwrite": policy == "overwrite",
                  "threads": int(prefs["defaultThreads"]),
                  "options": {"keepOriginal": not prefs["deleteOriginal"], "pairVolumes": False}}
        # 先保存去重记录，崩溃重启也不会自动重放不可确认的提交。
        title = sources.PROVIDERS[rule["provider"]] + " · " + os.path.basename(path)
        jid = jobs.new_job("extract", title, uid, params)
        with core.JOBS_LOCK:
            core.JOBS[jid]["_settings_snapshot"] = dict(prefs)
        before = state["submitted"], state.get("delivered", [])
        state["submitted"] = (before[0] + [fingerprint])[-4096:]
        state["delivered"] = (before[1] + [marker])[-4096:]
        try:
            _save_downloads(uid, state)
            jobs.submit_job(jid, extract.do_extract, params)
        except Exception:
            with core.JOBS_LOCK:
                core.JOBS.pop(jid, None)
            state["submitted"], state["delivered"] = before
            _save_downloads(uid, state)
            raise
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


def _check_rule(uid, state, rule, rows, files, *, history=False):
    provider = rule["provider"]
    _validate_directories({**rule, "deleteOriginal": False} if history else rule, uid)
    if not history and provider == "baidu" and rule.get("baiduVersion") != _BAIDU_RULE_VERSION:
        _set_download_baseline(rule, rows, upgrading=True)
        _save_downloads(uid, state)
        return ""
    prefs = _effective_settings(rule, uid)
    if history:
        # 人工补查可能包含较早的记录，不能覆盖文件或删除原包。
        prefs.update(deleteOriginal=False, defaultPolicy="rename")
    known = set(rule["seen"])
    new = [key for key in rows if history or key not in known]
    if not new:
        return ""
    added = skipped = matched = 0
    reason = ""
    pending = {}
    for key in new:
        if _DOWNLOAD_STOP.is_set():
            return ""
        if key not in files:
            # 保留同一下载中已经确认的文件和明细错误，其他监控共用这次查询。
            items = []
            problem = ""
            try:
                items.extend(sources.completed_files(uid, provider, rows[key]))
            except (ValueError, OSError) as exc:
                problem = str(exc) if isinstance(exc, ValueError) else "下载明细暂不可用"
            files[key] = items, problem
        items, problem = files[key]
        for path, size in items:
            if not _download_matches(rule, os.path.dirname(path)):
                continue
            matched += 1
            if _DOWNLOAD_STOP.is_set():
                return ""
            try:
                added += int(_queue_download(uid, rule, state, path, size, prefs, key))
            except (ValueError, OSError) as exc:
                skipped += 1
                reason = str(exc) if isinstance(exc, ValueError) else "文件暂不可访问"
                if not history:
                    pending[key] = rule.get("pending", {}).get(key, 0) + 1
        if problem:
            skipped += 1
            reason = problem
            if not history:
                pending[key] = rule.get("pending", {}).get(key, 0) + 1
    if not history:
        # 一个文件暂时未落盘时不能消耗整条下载记录。已提交的同组文件由 delivered 去重。
        pending = {k: n for k, n in pending.items() if n < 10}
        rule["pending"] = pending
        rule["seen"] = ([k for k in rule["seen"] if k not in rows][-1024:]
                        + [k for k in rows if k not in pending])
    rule["last"] = ("补查" if history else "本次检查") + " %d 条完成记录，提交 %d 个压缩包" % (len(new), added)
    if skipped:
        rule["last"] += "，未提交 %d 个（%s）" % (skipped, reason)
        rule["last"] += "，下次重试" if pending else "，可在处理后补查历史"
    elif not matched:
        rule["last"] += "，未匹配到监控范围内有完整路径和大小的独立压缩包"
    elif not added:
        rule["last"] += "，匹配文件均已提交"
    _save_downloads(uid, state)
    return rule["last"] if skipped else ""


def _check_error(exc):
    if isinstance(exc, (ValueError, RuntimeError)):
        return str(exc)
    return "监控检查失败，请检查目录、下载器及应用数据权限"


def _download_check(uid, state, rules, *, history=False):
    """每个下载器只取一次完整快照。目录和单项异常不能阻塞同账号其他监控。"""
    for provider in sources.PROVIDERS:
        group = [r for r in rules if r["enabled"] and r["provider"] == provider]
        if not group or _DOWNLOAD_STOP.is_set():
            continue
        try:
            _check_provider(state, provider)
            stats = {}
            # 同一账号的多个监控共用列表与详情。所有监控都已处理的历史项无需反复查详情。
            known = set.intersection(*(set(r["seen"]) for r in group)) if not history else set()
            rows = sources.completed_tasks(uid, provider, stats, known=known)
            summary = sources.task_summary(stats)
        except Exception as exc:
            for rule in group:
                _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), _check_error(exc), "")
            continue
        files = {}
        for rule in group:
            try:
                error = _check_rule(uid, state, rule, rows, files, history=history)
            except Exception as exc:
                error = _check_error(exc)
            _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), error, summary)
    _download_view(uid, state)


def _download_view(uid, state):
    result = []
    for rule in state["rules"]:
        checked, error, summary = _DOWNLOAD_STATUS.get((uid, rule["id"]), (None, "", ""))
        if rule["enabled"]:
            error = state.get("providerErrors", {}).get(rule["provider"], error)
        result.append({**{k: v for k, v in rule.items() if k not in ("seen", "baiduVersion", "pending")},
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
    if action == "validate":
        if data.get("field") == "source":
            _download_directory(data.get("source"), uid, "read", "监控目录")
        elif data.get("field") == "dest":
            _download_directory(data.get("dest"), uid, "write")
        else:
            _validate_directories(data, uid)
        return {"verified": True}
    lock = _DOWNLOAD_LOCKS[int(uid) % len(_DOWNLOAD_LOCKS)]
    with lock:
        state = _load_downloads(uid)
        rules = state["rules"]
        if action == "list":
            return _download_view(uid, state)
        if action == "diagnose":
            if "providerErrors" not in state:
                raise ValueError("请先连接当前飞牛账号")
            return {"report": sources.diagnose(uid, data.get("provider"))}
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
                    "probeSummary": sources.task_summary(stats)}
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
            elif action in ("check", "history"):
                if not old["enabled"]:
                    raise ValueError("请先启用监控任务")
                _download_check(uid, state, [old], history=action == "history")
                return _download_view(uid, state)
            elif action in ("save", "resume"):
                if not old and len(rules) >= 32:
                    raise ValueError("每个账号最多添加 32 项监控")
                rule = _download_rule(old if action == "resume" else data, uid, rules)
                if action == "resume" and "followGlobal" not in old:
                    # 保留旧监控的兼容策略，恢复监控不能改动其解压偏好。
                    for key in ("followGlobal", "options", "deleteOriginal"):
                        rule.pop(key, None)
                _check_provider(state, rule["provider"])
                same_scope = old and all(rule[k] == old[k] for k in ("provider", "source", "recursive"))
                if old and action == "save":
                    rule["enabled"] = old["enabled"]
                if same_scope and action == "save":
                    # 只编辑输出或解压选项不能吞掉两轮检查间完成的任务。
                    for key in ("seen", "baiduVersion", "pending", "last"):
                        if key in old:
                            rule[key] = old[key]
                    _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
                else:
                    stats = {}
                    rows = sources.completed_tasks(uid, rule["provider"], stats)
                    _set_download_baseline(rule, rows)
                    if rule["enabled"]:
                        _DOWNLOAD_STATUS[uid, rule["id"]] = (time.time(), "", sources.task_summary(stats))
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
