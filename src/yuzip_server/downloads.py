"""下载联动。共享每个下载器的轮询结果，按监控任务匹配并提交解压。"""
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from . import acl, core, download_sources as sources, extract, format as formats, jobs, listing, pathutil, settings, splitstream

_DOWNLOAD_STOP = threading.Event()
_DOWNLOAD_LOCKS = [threading.Lock() for _ in range(64)]
_DOWNLOAD_STATUS = {}
_DOWNLOAD_VIEWS = {}
_DOWNLOAD_USERS = set()
_DOWNLOAD_GUARD = threading.Lock()
_DOWNLOAD_VERSION = 3
_TASK_NEW, _TASK_DONE, _TASK_PENDING = 0, 1, 2
_MAX_TASKS = 4096
_MAX_PENDING_TRIES = 10
_CHECK_INTERVAL = 3
_CHECK_INTERVAL_MIN, _CHECK_INTERVAL_MAX = 1, 3600
_DOWNLOAD_NEXT = {}
_DOWNLOAD_ACTIVE = set()
_DOWNLOAD_ACTIVE_LOCK = threading.Lock()
_DOWNLOAD_POOL_SIZE = int(os.environ.get("YUZIP_DOWNLOAD_POOL_SIZE", "4"))
_DOWNLOAD_BASELINE_ONCE = set()
_DOWNLOAD_HISTORY = {}
_HISTORY_TOKEN_TTL = 600
_HISTORY_TOKEN_MAX = 32
_SEED_POLICIES = ("keep", "skip", "normal")
_RULE_OPTIONS = (
    "defaultPolicy", "defaultThreads", "autoPassword", "passwordOrder",
    "recursiveExtract", "recursiveDepth", "recursiveLimit", "nestedBudgetMiB",
    "protectResources", "detectHiddenArchives", "cleanupNested", "keepHiddenCarriers",
)
_FULL_DISK_SKIP_MARKERS = (
    "指向链接", "不是独立的普通文件", "未能按内容识别", "未能确认自解压",
    "归档边界", "分卷",
)


class DownloadPermissionError(ValueError):
    """下载路径或目标目录缺少读写授权。全盘监控下这类记录静默跳过。"""


class DownloadQueueFull(RuntimeError):
    """任务队列达到准入上限，等已提交任务完成后继续提交。"""


def _download_interval(state, default=_CHECK_INTERVAL):
    value = state.get("checkInterval", default) if isinstance(state, dict) else default
    if isinstance(value, bool) or not isinstance(value, int) or not _CHECK_INTERVAL_MIN <= value <= _CHECK_INTERVAL_MAX:
        return default
    return value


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


def _join_lines(parts):
    seen = []
    for part in parts:
        if part and part not in seen:
            seen.append(part)
    return "\n".join(seen)


def download_snapshot(uid, revision):
    # 任务页轮询只读内存快照，不等待下载器网络请求。
    with _DOWNLOAD_GUARD:
        view = _DOWNLOAD_VIEWS.get(str(int(uid)))
        if view and view["revision"] != revision:
            return {**view, "serverNow": time.time()}


def _check_provider(state, provider):
    if provider not in tuple(sources.PROVIDERS):
        raise ValueError("请选择下载器")
    error = state.get("providerErrors", {}).get(provider)
    if error:
        raise ValueError(error)


def _download_store(uid):
    return os.path.join(sources.DOWNLOAD_VAR, "downloads-%d.json" % int(uid))


def _monitor_for(state, provider):
    monitors = state.setdefault("monitors", {})
    monitor = monitors.get(provider)
    if (not isinstance(monitor, dict) or not isinstance(monitor.get("seq"), int)
            or not isinstance(monitor.get("tasks"), dict)):
        monitor = {"seq": 0, "tasks": {}}
        monitors[provider] = monitor
    return monitor


def _register_task(monitor, key):
    entry = monitor["tasks"].get(key)
    if isinstance(entry, list) and len(entry) >= 2 and isinstance(entry[0], int):
        return entry
    if len(monitor["tasks"]) >= _MAX_TASKS:
        _prune_tasks(monitor)
    monitor["seq"] += 1
    entry = [monitor["seq"], _TASK_NEW]
    monitor["tasks"][key] = entry
    return entry


def _prune_tasks(monitor):
    tasks = monitor["tasks"]
    if len(tasks) < _MAX_TASKS:
        return
    target = int(_MAX_TASKS * 0.9)
    removable = sorted((entry[0], key) for key, entry in tasks.items()
                       if isinstance(entry, list) and len(entry) >= 2 and entry[1] == _TASK_DONE)
    for _, key in removable:
        if len(tasks) <= target:
            break
        tasks.pop(key, None)


def _normalize_providers(value):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value:
        raise ValueError("请选择下载器")
    if any(not isinstance(provider, str) or provider not in sources.PROVIDERS for provider in value):
        raise ValueError("请选择下载器")
    chosen = set(value)
    return [provider for provider in sources.PROVIDERS if provider in chosen]


def _migrate_downloads(state):
    """把逐监控保存 seen/pending 的旧存储迁到共享下载器账本。"""
    state["version"] = _DOWNLOAD_VERSION
    state.setdefault("connected", False)
    state.setdefault("rules", [])
    state.setdefault("monitors", {})
    state.setdefault("submitted", [])
    state.setdefault("delivered", [])
    state.setdefault("dedupPaths", {})
    rules = state["rules"]
    migrated_pending = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        old_provider = rule.get("provider")
        if "providers" not in rule:
            rule["providers"] = [old_provider] if old_provider in sources.PROVIDERS else ["fnos"]
        try:
            rule["providers"] = _normalize_providers(rule["providers"])
        except ValueError:
            rule["providers"] = ["fnos"]
        rule.setdefault("source", "")
        rule.setdefault("dest", "")
        rule.setdefault("recursive", True)
        rule.setdefault("enabled", True)
        rule.pop("provider", None)
        seen = rule.pop("seen", [])
        pending = rule.pop("pending", {})
        version = rule.pop("baiduVersion", None)
        born = rule.get("born") if isinstance(rule.get("born"), dict) else {}
        primary = rule["providers"][0]
        for provider in rule["providers"]:
            monitor = _monitor_for(state, provider)
            born[provider] = monitor["seq"]
            if provider == "baidu" and version is None:
                born[provider] = None
        monitor = _monitor_for(state, primary)
        for key in seen if isinstance(seen, list) else ():
            if isinstance(key, str) and 0 < len(key) <= 128:
                entry = _register_task(monitor, key)
                entry[1] = _TASK_DONE
                entry[2:] = []
        if not (primary == "baidu" and version is None):
            born[primary] = monitor["seq"]
        for key, count in pending.items() if isinstance(pending, dict) else ():
            if not isinstance(key, str) or not (0 < len(key) <= 128):
                continue
            try:
                tries = int(count)
            except (TypeError, ValueError):
                tries = 1
            migrated_pending.append((primary, key, max(1, min(tries, _MAX_PENDING_TRIES - 1))))
        rule["born"] = {provider: born[provider] for provider in rule["providers"] if provider in born}
    for provider, key, tries in migrated_pending:
        monitor = _monitor_for(state, provider)
        monitor["seq"] += 1
        monitor["tasks"][key] = [monitor["seq"], _TASK_PENDING, tries]


def _load_downloads(uid):
    migrated = False
    try:
        with open(_download_store(uid), encoding="utf8") as stream:
            state = json.load(stream)
        # 旧会话无法确认最初授予的范围，暂停使用，保留监控和去重记录。
        if state.pop("baiduOnly", None) is not None:
            migrated = True
        if state.get("version") != _DOWNLOAD_VERSION:
            _migrate_downloads(state)
            migrated = True
        if state.get("connected") and "providerErrors" not in state:
            state["connected"] = False
            state["loginError"] = "授权范围已收窄。请在飞牛中撤销旧的雨压缩授权，再按需授权下载器。监控记录已保留。"
            migrated = True
    except FileNotFoundError:
        return {"version": _DOWNLOAD_VERSION, "connected": False, "rules": [],
                "monitors": {}, "submitted": [], "delivered": [], "dedupPaths": {}}
    state.setdefault("dedupPaths", {})
    if migrated:
        try:
            _write_downloads(uid, state)
        except OSError:
            pass
    return state


def _write_downloads(uid, state):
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


def _save_downloads(uid, state):
    state["version"] = _DOWNLOAD_VERSION
    _write_downloads(uid, state)
    with _DOWNLOAD_GUARD:
        if (("providerErrors" in state or state.get("connected"))
                and any(r.get("enabled") for r in state.get("rules", []))):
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
        raise DownloadPermissionError(label + "未获得目录授权，请重新选择并授权")
    if not os.path.isdir(path):
        raise ValueError(label + "不存在或不是文件夹")
    required = (os.R_OK if mode == "read" else os.W_OK) | os.X_OK
    if acl.check_acl(path, uid, mode, fresh=True) is False or not os.access(path, required):
        raise DownloadPermissionError(label + ("不可读，请检查读取权限" if mode == "read" else "不可写，请检查写入权限"))
    return path


def _download_matches(rule, folder):
    source = rule.get("source") or ""
    if not source:
        return True
    return folder == source or (rule.get("recursive") and folder.startswith(source + "/"))


def _validate_directories(data, uid):
    raw = data.get("source", "")
    if not isinstance(raw, str):
        raise ValueError("监控目录无效")
    source = _download_directory(raw, uid, "read", "监控目录") if raw.strip() else ""
    dest = data.get("dest", "")
    if not isinstance(dest, str):
        raise ValueError("输出目录无效")
    output = _download_directory(dest, uid, "write") if dest.strip() else ""
    if source and (not output or data.get("deleteOriginal")):
        label = "删除原包所需的监控目录" if data.get("deleteOriginal") else "原地解压所需的监控目录"
        _download_directory(source, uid, "write", label)
    return source, output


def _download_rule(data, uid, rules):
    raw_providers = data.get("providers") if "providers" in data else (
        [data.get("provider")] if "provider" in data else [])
    providers = _normalize_providers(raw_providers)
    recursive = data.get("recursive", False)
    if not isinstance(recursive, bool):
        raise ValueError("请选择下载器及子目录选项")
    options = _rule_options(data, uid)
    seed_policy = data.get("seedPolicy", "keep")
    if seed_policy not in _SEED_POLICIES:
        raise ValueError("请选择 BT 做种任务的处理策略")
    source, output = _validate_directories(data, uid)
    if not source:
        recursive = True
    return dict(id=data.get("id") or uuid.uuid4().hex, providers=providers, source=source,
                dest=output, recursive=recursive, seedPolicy=seed_policy, enabled=True, **options)


_DEDUP_LIMIT = 4096
_DEDUP_CHECK_PER_ROUND = 64


def _dedup_fingerprint(path):
    try:
        st = os.stat(path)
    except OSError:
        return ""
    return hashlib.sha256(repr((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)).encode()).hexdigest()


def _cleanup_dedup_paths(uid, state, *, full=False):
    """轮转清理原文件已不存在或身份已变化的去重记录，避免无效指纹长期占用。"""
    paths = state.get("dedupPaths")
    if not isinstance(paths, dict) or not paths:
        return False
    submitted = state.get("submitted")
    delivered = state.get("delivered")
    if not isinstance(submitted, list):
        submitted = state["submitted"] = []
    if not isinstance(delivered, list):
        delivered = state["delivered"] = []
    changed = False
    limit = len(paths) if full else min(_DEDUP_CHECK_PER_ROUND, len(paths))
    for _ in range(limit):
        if not paths:
            break
        key = next(iter(paths))
        path = paths.pop(key)
        kind, _, value = key.partition(":")
        if not isinstance(path, str) or not path:
            changed = True
            key_missing = True
        elif kind == "f":
            key_missing = value not in submitted or _dedup_fingerprint(path) != value
        elif kind == "m":
            key_missing = value not in delivered or not os.path.lexists(path)
        else:
            key_missing = True
        if key_missing:
            changed = True
            if kind == "f" and value in submitted:
                submitted.remove(value)
            elif kind == "m" and value in delivered:
                delivered.remove(value)
        else:
            # 仍有效的条目移到末尾，下一轮继续检查其余记录。
            paths[key] = path
    return changed


def _record_dedup(state, fingerprint, marker, path):
    submitted = (state.get("submitted", []) + [fingerprint])[-_DEDUP_LIMIT:]
    delivered = (state.get("delivered", []) + [marker])[-_DEDUP_LIMIT:]
    state["submitted"] = submitted
    state["delivered"] = delivered
    paths = state.setdefault("dedupPaths", {})
    paths["f:" + fingerprint] = path
    paths["m:" + marker] = path
    keep = {"f:" + value for value in submitted} | {"m:" + value for value in delivered}
    for key in list(paths):
        if key not in keep:
            paths.pop(key, None)


def verify_download(path, dest, uid, expected=None, remove=False):
    """授权、文件身份与归档边界在排队及执行时均须成立。"""
    if pathutil.safe_path(path, must_exist=True) != path or os.path.realpath(dest) != dest:
        raise ValueError("文件或输出目录指向链接")
    if acl._within_authorized(path, uid, "write") is False:
        raise DownloadPermissionError("没有下载文件读写权限")
    if (acl.acl_denied(path, uid) or acl.check_acl(path, uid, fresh=True) is False
            or not os.access(path, os.R_OK)):
        raise DownloadPermissionError("没有下载文件读取权限")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("下载文件不是独立的普通文件")
    if not st.st_size or (expected is not None and st.st_size != expected):
        raise ValueError("文件大小不符（本地 %d 字节，任务 %s 字节）" % (st.st_size, expected))
    _download_directory(dest, uid, "write")
    if remove and not acl.may_remove_original(path, uid):
        raise DownloadPermissionError("缺少原包写入、删除或所在目录写入权限")
    identity = listing.selection_identity(path)
    if path.lower().endswith(".001"):
        try:
            parts = splitstream.split_volume_parts(path)
        except (ValueError, OSError):
            raise ValueError("分卷压缩包不完整，请手动检查") from None
        if not parts or len(parts) < 2 or os.path.realpath(parts[0]) != os.path.realpath(path):
            raise ValueError("分卷压缩包不完整，请手动检查")
        with acl.fresh_scope():
            for part in parts:
                if pathutil.safe_path(part, must_exist=True) != part or os.path.islink(part):
                    raise ValueError("分卷文件指向链接")
                pst = os.lstat(part)
                if not stat.S_ISREG(pst.st_mode) or pst.st_nlink != 1:
                    raise ValueError("分卷文件不是独立的普通文件")
                if not pst.st_size:
                    raise ValueError("分卷文件为空")
                if acl._within_authorized(part, uid, "write") is False:
                    raise DownloadPermissionError("没有下载分卷读写权限")
                if (acl.acl_denied(part, uid) or acl.check_acl(part, uid, fresh=True) is False
                        or not os.access(part, os.R_OK)):
                    raise DownloadPermissionError("没有下载分卷读取权限")
                if remove and not acl.may_remove_original(part, uid):
                    raise DownloadPermissionError("缺少分卷原包写入、删除或所在目录写入权限")
        fmt = formats.detect_format(path)
        if not fmt or fmt == "iso":
            raise ValueError("未能按内容识别压缩包，请手动检查")
        if fmt in ("zip", "7z"):
            head = formats._head_bytes(path, 6)
            if fmt == "zip":
                at_start = head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
            else:
                at_start = head.startswith(formats.SEVENZ_SIGNATURE)
            if not at_start or not splitstream.verified_volume_span(parts):
                raise ValueError("分卷归档边界不完整，请手动检查")
        if identity != listing.selection_identity(path):
            raise ValueError("下载文件已经变化")
        return identity
    if acl._needs_siblings(path):
        raise ValueError("请手动处理分卷压缩包")
    fmt = formats.detect_format(path)
    if not fmt or fmt == "iso":
        raise ValueError("未能按内容识别压缩包，请手动检查")
    if path.lower().endswith(".exe"):
        if fmt not in ("zip", "7z", "rar", "rar5"):
            raise ValueError("未能确认自解压包")
    elif fmt in ("zip", "7z"):
        head = formats._head_bytes(path, 6)
        if fmt == "zip":
            prefix = 0 if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")) else splitstream.zip_prefix_offset(path)
        else:
            prefix = 0 if head.startswith(formats.SEVENZ_SIGNATURE) else formats._prefixed_7z_offset(path)
        if prefix < 0 or not splitstream.verified_archive_span([path], prefix=prefix):
            raise ValueError("归档边界不完整，请手动检查")
    if identity != listing.selection_identity(path):
        raise ValueError("下载文件已经变化")
    return identity


def _queue_download(uid, rule, state, path, size, prefs, task_key, provider):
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
        raise DownloadQueueFull("任务队列已满，稍后重试")
    try:
        policy = prefs["defaultPolicy"]
        params = {"uid": int(uid), "path": path, "dest": dest, "_download": True,
                  "_downloadSize": size, "_selection_identity": identity,
                  "autoRename": policy == "rename", "overwrite": policy == "overwrite",
                  "threads": int(prefs["defaultThreads"]),
                  "options": {"keepOriginal": not prefs["deleteOriginal"], "pairVolumes": False}}
        # 先保存去重记录，崩溃重启也不会自动重放不可确认的提交。
        title = sources.PROVIDERS[provider] + " · " + os.path.basename(path)
        jid = jobs.new_job("extract", title, uid, params)
        with core.JOBS_LOCK:
            core.JOBS[jid]["_settings_snapshot"] = dict(prefs)
        before = state["submitted"], state.get("delivered", [])
        before_paths = dict(state.get("dedupPaths") or {})
        _record_dedup(state, fingerprint, marker, path)
        try:
            _save_downloads(uid, state)
            jobs.submit_job(jid, extract.do_extract, params)
        except Exception:
            with core.JOBS_LOCK:
                core.JOBS.pop(jid, None)
            state["submitted"], state["delivered"] = before
            state["dedupPaths"] = before_paths
            _save_downloads(uid, state)
            raise
        return True
    finally:
        http_server._release_admission(uid, 1)


def _check_error(exc):
    if isinstance(exc, (ValueError, RuntimeError)):
        return str(exc)
    return "监控检查失败，请检查目录、下载器及应用数据权限"


def _missing_error(exc):
    message = str(exc)
    return "不存在" in message or "No such file" in message or "not found" in message.lower()


def _task_text(run):
    text = "本次检查 %d 条完成记录，提交 %d 个压缩包" % (run["inspected"], run["added"])
    if run["seeding"]:
        text += "，%d 个做种中的任务等待做种完成后再处理" % run["seeding"]
    if run["skipped"]:
        text += "，未提交 %d 个（%s）" % (run["skipped"], run["reasons"][-1])
    elif not run["matched"]:
        if run["seeding"]:
            pass
        elif run["deferred"]:
            text += "，匹配文件由范围更具体的监控处理"
        else:
            text += "，未匹配到监控范围内有完整路径和大小的独立压缩包"
    if run["missing"]:
        text += "，%d 个文件已不存在" % run["missing"]
    if run["queue_full"]:
        text += "，%d 个因任务队列暂满待下轮继续" % run["queue_full"]
    if run["pending"]:
        text += "，下次重试"
    elif run["skipped"]:
        text += "，可在处理后补查历史"
    if run["permission"]:
        text += "，跳过 %d 个无读写权限的下载" % run["permission"]
    if run["invalid"]:
        text += "，跳过 %d 个无法处理的下载" % run["invalid"]
    if run.get("history"):
        text += "，启动后另有 %d 条新增完成记录登记为历史（可补查历史）" % run["history"]
    if not run["added"] and run["matched"] and not (run["permission"] or run["invalid"]
                                                   or run["skipped"] or run["missing"]
                                                   or run["queue_full"] or run["seeding"]):
        text += "，匹配文件均已提交"
    return text


def _new_run():
    return {"inspected": 0, "added": 0, "skipped": 0, "reasons": [], "matched": False,
            "matched_scope": False, "deferred": False, "already": 0, "pending": False,
            "pending_errors": [], "permission": 0, "invalid": 0, "missing": 0, "queue_full": 0,
            "seeding": 0, "history": 0, "summaries": [], "provider_errors": [], "touched": False}


def _full_disk_skip_kind(exc):
    if isinstance(exc, DownloadPermissionError):
        return "permission"
    if isinstance(exc, ValueError) and not isinstance(exc, OSError):
        message = str(exc)
        if any(marker in message for marker in _FULL_DISK_SKIP_MARKERS):
            return "invalid"
    return ""


def _reconcile_provider(uid, state, provider, provider_rules, runs, order, prefs_cache, *,
                        full=False, baseline=False):
    """获取一次下载器完成记录，按所有订阅该下载器的监控复用并提交。"""
    monitor = _monitor_for(state, provider)
    stats = {}
    done_keys = {key for key, entry in monitor["tasks"].items()
                 if isinstance(entry, list) and len(entry) >= 2 and entry[1] == _TASK_DONE}
    registered = set(monitor["tasks"])
    unresolved = {key for key, entry in monitor["tasks"].items()
                  if isinstance(entry, list) and len(entry) >= 2 and entry[1] != _TASK_DONE}
    if provider == "baidu":
        rows = sources.completed_tasks(
            uid, provider, stats,
            known=() if (full or baseline) else registered,
            unresolved=() if (full or baseline) else unresolved)
    else:
        rows = sources.completed_tasks(uid, provider, stats,
                                       known=() if (full or baseline) else done_keys)
    single_ready, single_waiting = sources.single_volume_groups(uid, provider, rows)
    dirty = False
    new_keys = []
    for key in rows:
        monitor_entry = monitor["tasks"].get(key)
        if monitor_entry is None:
            _register_task(monitor, key)
            new_keys.append(key)
            dirty = True
    if baseline and new_keys:
        # 程序未运行期间完成的下载只登记历史，不自动提交，由用户补查历史后选择。
        for key in new_keys:
            entry = monitor["tasks"].get(key)
            if isinstance(entry, list) and len(entry) >= 2:
                entry[1] = _TASK_DONE
                entry[2:] = []
        for rule in provider_rules:
            run = runs[rule["id"]]
            run["history"] += len(new_keys)
            run["touched"] = True
    for rule in provider_rules:
        if rule.get("born", {}).get(provider, 0) is None:
            rule.setdefault("born", {})[provider] = monitor["seq"]
            rule["last"] = "升级后已同步 %d 条历史记录，仅处理后续新下载" % len(rows)
            runs[rule["id"]]["touched"] = True
            dirty = True
    summary = sources.task_summary(stats)
    for rule in provider_rules:
        run = runs[rule["id"]]
        run["touched"] = True
        if summary:
            run["summaries"].append(sources.PROVIDERS[provider] + " · " + summary)
    rows_keys = set(rows)
    # 飞牛列表每次都是完整返回；百度在完整列表（手动检查/启动基线/列表为空）或存在
    # 未处理登记且翻完所有页仍未找到时，可以确定下载器已删除完成记录，清理对应登记。
    complete_scan = (full or baseline or provider == "fnos"
                     or (provider == "baidu" and (
                         stats.get("received") == 0
                         or bool(unresolved and unresolved.isdisjoint(rows_keys)))))
    if complete_scan:
        for key in list(monitor["tasks"]):
            if key not in rows_keys:
                monitor["tasks"].pop(key, None)
                dirty = True
    else:
        for key, entry in list(monitor["tasks"].items()):
            if (isinstance(entry, list) and len(entry) >= 2 and entry[1] == _TASK_PENDING
                    and key not in rows_keys):
                entry[1] = _TASK_DONE
                entry[2:] = []
                dirty = True
    roots = None
    roots_loaded = not any(not rule["source"] for rule in provider_rules)
    for key, row in rows.items():
        if _DOWNLOAD_STOP.is_set():
            return dirty
        entry = monitor["tasks"].get(key)
        if not isinstance(entry, list) or len(entry) < 2:
            entry = _register_task(monitor, key)
            dirty = True
        if entry[1] == _TASK_DONE:
            continue
        seq = entry[0]
        eligible = [rule for rule in provider_rules if seq > (rule.get("born", {}).get(provider, 0) or 0)]
        seeding = sources.is_seeding(provider, row)
        if eligible and seeding:
            active = [rule for rule in eligible if rule.get("seedPolicy", "keep") != "skip"]
            if not active:
                # 全部命中监控选择跳过后仍保留该任务，策略变更或停止做种后可再处理。
                for rule in eligible:
                    run = runs[rule["id"]]
                    run["inspected"] += 1
                    run["seeding"] += 1
                continue
            eligible = active
        if not eligible:
            if entry[1] != _TASK_DONE:
                entry[1] = _TASK_DONE
                entry[2:] = []
                dirty = True
            continue
        for rule in eligible:
            runs[rule["id"]]["inspected"] += 1
        tries = entry[2] if entry[1] == _TASK_PENDING and len(entry) >= 3 else 0
        items = []
        problem = ""
        if key in single_ready:
            items.append(single_ready[key])
        else:
            try:
                for item in sources.completed_files(uid, provider, row):
                    items.append(item)
            except (ValueError, OSError) as exc:
                problem = str(exc) if isinstance(exc, ValueError) else "下载明细暂不可用"
        task_pending = []
        queue_full = False
        for path, size in items:
            if _DOWNLOAD_STOP.is_set():
                return dirty
            folder = os.path.dirname(path)
            candidates = [rule for rule in eligible if _download_matches(rule, folder)]
            if not candidates:
                continue
            for rule in candidates:
                runs[rule["id"]]["matched_scope"] = True
            # 监控任务列表顺序即优先级，可在界面手动上移/下移调整。
            owner = min(candidates, key=lambda rule: order.get(rule["id"], 0))
            run = runs[owner["id"]]
            for rule in candidates:
                if rule is not owner:
                    runs[rule["id"]]["deferred"] = True
            run["matched"] = True
            if not owner["source"]:
                if not roots_loaded:
                    roots = acl.directory_roots(uid, fresh=True)
                    roots_loaded = True
                if not sources.within_roots(folder, roots):
                    run["permission"] += 1
                    continue
            try:
                prefs = prefs_cache.get(owner["id"])
                if prefs is None:
                    prefs = prefs_cache[owner["id"]] = _effective_settings(owner, uid)
                if seeding and owner.get("seedPolicy", "keep") == "keep":
                    # 做种中的原包不删除，避免破坏做种；解压仍按监控设置执行。
                    prefs = {**prefs, "deleteOriginal": False}
                if _queue_download(uid, owner, state, path, size, prefs, key, provider):
                    run["added"] += 1
                else:
                    run["already"] += 1
            except (ValueError, OSError, RuntimeError) as exc:
                if isinstance(exc, DownloadQueueFull):
                    run["queue_full"] += 1
                    queue_full = True
                    continue
                if isinstance(exc, DownloadPermissionError):
                    run["permission"] += 1
                    if owner["source"]:
                        task_pending.append((owner["id"], str(exc)))
                    continue
                kind = _full_disk_skip_kind(exc) if not owner["source"] else ""
                if kind == "permission":
                    run["permission"] += 1
                    continue
                if kind == "invalid":
                    run["invalid"] += 1
                    continue
                message = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "文件暂不可访问"
                if _missing_error(exc):
                    run["missing"] += 1
                    task_pending.append((owner["id"], message))
                    continue
                run["skipped"] += 1
                run["reasons"].append(message)
                task_pending.append((owner["id"], message))
        if problem:
            for rule in eligible:
                run = runs[rule["id"]]
                run["skipped"] += 1
                run["reasons"].append(problem)
                task_pending.append((rule["id"], problem))
        folder_active = False
        if (not task_pending and not queue_full and provider == "baidu"
                and row.get("isDir") in (True, 1)):
            try:
                folder_active = sources.baidu_folder_active(uid, row)
            except (ValueError, OSError) as exc:
                message = str(exc) if isinstance(exc, ValueError) else "下载明细暂不可用"
                for rule in eligible:
                    run = runs[rule["id"]]
                    run["skipped"] += 1
                    run["reasons"].append(message)
                    task_pending.append((rule["id"], message))
        if task_pending:
            next_tries = tries + 1
            keep_pending = next_tries < _MAX_PENDING_TRIES
            if keep_pending:
                for rule_id, _ in task_pending:
                    runs[rule_id]["pending_errors"].append(rule_id)
            entry[1] = _TASK_PENDING if keep_pending else _TASK_DONE
            entry[2:] = [next_tries] if keep_pending else []
            dirty = True
        elif queue_full:
            # 队列暂满不消耗重试次数，保留为待处理，下一轮继续提交。
            if entry[1] == _TASK_PENDING:
                entry[1] = _TASK_NEW
                entry[2:] = []
                dirty = True
        elif folder_active or key in single_waiting:
            # 百度文件夹任务或独立下载分卷组未齐全时保留 NEW，待后续文件完成再处理。
            if entry[1] != _TASK_NEW or len(entry) > 2:
                entry[1] = _TASK_NEW
                entry[2:] = []
                dirty = True
        else:
            if entry[1] != _TASK_DONE:
                entry[1] = _TASK_DONE
                entry[2:] = []
                dirty = True
    return dirty


def _download_check(uid, state, rules, *, providers=None, full=False):
    """每个下载器只取一次完整快照，所有订阅它的启用监控共享处理。"""
    selected = [p for p in sources.PROVIDERS if providers is None or p in providers]
    order = {rule["id"]: index for index, rule in enumerate(rules)}
    runs = {rule["id"]: _new_run() for rule in rules}
    dirty = False
    prefs_cache = {}
    for provider in selected:
        if _DOWNLOAD_STOP.is_set():
            break
        provider_rules = [r for r in rules if r["enabled"] and provider in r["providers"]]
        if not provider_rules:
            # 没有启用的监控订阅该下载器时不查询，也不保留启动基线标记。
            _DOWNLOAD_BASELINE_ONCE.discard((uid, provider))
            continue
        stored = state.get("providerErrors", {}).get(provider)
        if stored:
            # 已保存的授权/网关错误自动重试，恢复后清除弹窗并继续检查，无需手动检测。
            try:
                sources.probe(uid, provider, first_only=True)
            except ValueError as exc:
                text = str(exc)
                if state["providerErrors"].get(provider) != text:
                    state["providerErrors"][provider] = text
                    dirty = True
                for rule in provider_rules:
                    run = runs[rule["id"]]
                    run["touched"] = True
                    # 错误已写入 state["providerErrors"]，视图中按下载器单独一行展示，避免重复。
                continue
            state["providerErrors"].pop(provider, None)
            state["connected"] = True
            state.pop("loginError", None)
            for rule in provider_rules:
                _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
            dirty = True
        try:
            _check_provider(state, provider)
        except ValueError as exc:
            for rule in provider_rules:
                run = runs[rule["id"]]
                run["touched"] = True
                run["provider_errors"].append(sources.PROVIDERS[provider] + " · " + str(exc))
            continue
        try:
            baseline = (uid, provider) in _DOWNLOAD_BASELINE_ONCE
            dirty = _reconcile_provider(uid, state, provider, provider_rules,
                                        runs, order, prefs_cache,
                                        full=full or baseline, baseline=baseline) or dirty
            _DOWNLOAD_BASELINE_ONCE.discard((uid, provider))
        except Exception as exc:
            message = sources.PROVIDERS[provider] + " · " + _check_error(exc)
            for rule in provider_rules:
                run = runs[rule["id"]]
                run["touched"] = True
                run["provider_errors"].append(message)
    if _cleanup_dedup_paths(uid, state, full=full):
        dirty = True
    now = time.time()
    for rule in rules:
        run = runs[rule["id"]]
        if not run["touched"]:
            continue
        local_error = ""
        if run["inspected"]:
            run["pending"] = bool(run["pending_errors"])
            text = _task_text(run)
            if rule.get("last") != text:
                rule["last"] = text
                dirty = True
            if run["skipped"] or run["missing"]:
                local_error = text
        elif run.get("history"):
            text = "启动后登记 %d 条新增完成记录为历史，仅处理后续新下载；如需处理这些记录请点「补查历史」" % run["history"]
            if rule.get("last") != text:
                rule["last"] = text
                dirty = True
        elif not run["provider_errors"] and (not rule.get("last") or str(rule.get("last")).startswith("本次检查")):
            # 没有待处理的新完成记录（或都已在之前提交过）时覆盖上一次检查统计，避免界面一直停留在旧结果。
            text = "本次检查没有新的完成记录"
            if rule.get("last") != text:
                rule["last"] = text
                dirty = True
        errors = list(run["provider_errors"])
        if local_error:
            errors.append(local_error)
        error_text = _join_lines(errors)
        summary = _join_lines(run["summaries"])
        _DOWNLOAD_STATUS[(uid, rule["id"])] = (now, error_text, summary)
    if dirty:
        _save_downloads(uid, state)
    _download_view(uid, state)


_HISTORY_POLICY_LABELS = {"rename": "同名文件自动重命名", "skip": "同名文件跳过", "overwrite": "同名文件覆盖"}
_HISTORY_SEED_LABELS = {"keep": "解压并保留原包", "skip": "等待做种完成后再处理",
                        "normal": "解压并按监控的删除原包设置"}


def _history_policy_text(rule, uid):
    prefs = _effective_settings(rule, uid)
    if rule.get("followGlobal") is True:
        scope = "跟随全局设置"
    elif rule.get("followGlobal") is False:
        scope = "独立设置"
    else:
        scope = "沿用监控配置"
    delete = "原包解压成功后删除" if prefs.get("deleteOriginal") else "原包解压成功后保留"
    policy = _HISTORY_POLICY_LABELS.get(prefs.get("defaultPolicy"), "同名文件自动重命名")
    parts = [scope, delete, policy]
    if "fnos" in rule["providers"]:
        seed = rule.get("seedPolicy", "keep")
        parts.append("BT 做种：" + _HISTORY_SEED_LABELS.get(seed, _HISTORY_SEED_LABELS["keep"]))
    return "；".join(parts)


def _history_preview(uid, state, rule):
    """只读预览补查历史结果：只列出相关错误、可添加压缩包和做种等待提示。"""
    lines = []
    internal = []
    candidates = []
    seen = set()
    for provider in rule["providers"]:
        label = sources.PROVIDERS[provider]
        try:
            _check_provider(state, provider)
            _validate_directories({**rule, "deleteOriginal": False}, uid)
        except Exception as exc:
            lines.append(label + " · " + _check_error(exc))
            continue
        stats = {}
        try:
            result = sources.scan(uid, provider, stats)
        except Exception as exc:
            lines.append(label + " · " + _check_error(exc))
            continue
        roots = acl.directory_roots(uid, fresh=True) if not rule["source"] else None
        seed_skipped = 0
        found = 0
        volume_ready, _volume_waiting = sources.single_volume_groups(uid, provider, result)
        for key, row in result.items():
            seeding = provider == "fnos" and sources.is_seeding(provider, row)
            if seeding and rule.get("seedPolicy", "keep") == "skip":
                seed_skipped += 1
                continue
            try:
                items = ([volume_ready[key]] if key in volume_ready
                         else list(sources.completed_files(uid, provider, row)))
            except (ValueError, OSError):
                continue
            for path, size in items:
                if not _download_matches(rule, os.path.dirname(path)):
                    continue
                if not rule["source"] and not sources.within_roots(os.path.dirname(path), roots):
                    continue
                dest = rule["dest"] or os.path.dirname(path)
                try:
                    identity = verify_download(path, dest, uid, size, False)
                except (ValueError, OSError, RuntimeError):
                    continue
                marker = hashlib.sha256(repr((key, path, size)).encode()).hexdigest()
                if marker in state.get("delivered", ()):
                    continue
                fingerprint = hashlib.sha256(repr(identity[1:5]).encode()).hexdigest()
                if fingerprint in state["submitted"]:
                    continue
                identity_key = (provider, key, path)
                if identity_key in seen:
                    continue
                seen.add(identity_key)
                index = len(internal)
                internal.append({"provider": provider, "key": key, "path": path, "size": size,
                                 "seeding": seeding})
                candidates.append({"id": str(index), "provider": label, "path": path, "size": size})
                found += 1
        if found:
            lines.append(label + " · 发现 %d 个可添加的压缩包" % found)
        if seed_skipped:
            lines.append(label + " · %d 个做种中的任务等待做种完成后再处理" % seed_skipped)
    if candidates:
        lines.append("共 %d 个可添加的压缩包；勾选后点击「添加所选任务」仅提交所选压缩包，并按当前监控策略处理（%s）。"
                     % (len(candidates), _history_policy_text(rule, uid)))
    else:
        lines.append("没有可添加的压缩包。")
    token = ""
    if internal:
        now = time.time()
        for stale in [key for key, value in _DOWNLOAD_HISTORY.items()
                      if not isinstance(value, dict) or now - value.get("time", 0) > _HISTORY_TOKEN_TTL]:
            _DOWNLOAD_HISTORY.pop(stale, None)
        while len(_DOWNLOAD_HISTORY) >= _HISTORY_TOKEN_MAX:
            oldest = min(_DOWNLOAD_HISTORY, key=lambda key: _DOWNLOAD_HISTORY[key].get("time", 0))
            _DOWNLOAD_HISTORY.pop(oldest, None)
        token = uuid.uuid4().hex
        _DOWNLOAD_HISTORY[token] = {"uid": uid, "rule": rule["id"], "items": internal, "time": now}
    return {"token": token, "lines": lines, "candidates": candidates}


def _history_add(uid, state, rule, token, ids):
    """按预览令牌添加用户主动选择的压缩包；重新执行权限、格式和去重校验。"""
    if not isinstance(token, str) or not token:
        raise ValueError("补查结果已失效，请重新补查历史")
    entry = _DOWNLOAD_HISTORY.get(token)
    if (not isinstance(entry, dict) or entry.get("uid") != uid or entry.get("rule") != rule["id"]
            or time.time() - entry.get("time", 0) > _HISTORY_TOKEN_TTL):
        raise ValueError("补查结果已过期或不属于当前监控，请重新补查历史")
    if not isinstance(ids, list) or not ids or len(ids) > len(entry["items"]):
        raise ValueError("请选择要添加的压缩包")
    selected = []
    for raw in ids:
        text = "" if isinstance(raw, bool) or raw is None else str(raw).strip()
        if not text.isdigit():
            raise ValueError("所选压缩包无效，请重新补查历史")
        index = int(text)
        if index < 0 or index >= len(entry["items"]):
            raise ValueError("所选压缩包无效，请重新补查历史")
        if index not in selected:
            selected.append(index)
    if not selected:
        raise ValueError("请选择要添加的压缩包")
    prefs = _effective_settings(rule, uid)
    added = already = 0
    errors = []
    for index in selected:
        item = entry["items"][index]
        if not _download_matches(rule, os.path.dirname(item["path"])):
            errors.append("部分压缩包已不在监控范围")
            continue
        item_prefs = prefs
        if item.get("seeding"):
            seed_policy = rule.get("seedPolicy", "keep")
            if seed_policy == "skip":
                errors.append("部分做种任务等待做种完成后再处理")
                continue
            if seed_policy == "keep":
                item_prefs = {**prefs, "deleteOriginal": False}
        try:
            if _queue_download(uid, rule, state, item["path"], item["size"], item_prefs,
                               item["key"], item["provider"]):
                added += 1
            else:
                already += 1
        except DownloadQueueFull as exc:
            errors.append(str(exc))
            break
        except (ValueError, OSError, RuntimeError) as exc:
            errors.append(str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "文件暂不可访问")
    _DOWNLOAD_HISTORY.pop(token, None)
    if added:
        _save_downloads(uid, state)
    return {"added": added, "already": already, "errors": _join_lines(errors)}


def _view_signature(view):
    """忽略每轮都会变化的 checked 与 nextCheck，避免无意义地刷新 revision。"""
    rules = tuple(tuple((key, value) for key, value in item.items() if key != "checked")
                  for item in view.get("rules", ()))
    return (view.get("connected"), view.get("sessionSaved"), rules,
            view.get("providerErrors"), view.get("loginError"), view.get("checkInterval"))


def _download_view(uid, state):
    result = []
    for rule in state["rules"]:
        checked, error, summary = _DOWNLOAD_STATUS.get((uid, rule["id"]), (None, "", ""))
        if rule["enabled"]:
            provider_errors = []
            for provider in rule["providers"]:
                err = state.get("providerErrors", {}).get(provider)
                if err:
                    provider_errors.append(sources.PROVIDERS[provider] + " · " + err)
            error = _join_lines(provider_errors + ([error] if error else []))
        item = {k: v for k, v in rule.items() if k not in ("born", "seen", "pending", "baiduVersion", "provider")}
        item["providers"] = list(rule["providers"])
        result.append({**item, "checked": checked, "error": error, "summary": summary})
    view = {"connected": state["connected"], "sessionSaved": "providerErrors" in state, "rules": result,
            "providerErrors": dict(state.get("providerErrors", {})), "loginError": state.get("loginError", ""),
            "checkInterval": _download_interval(state), "nextCheck": _DOWNLOAD_NEXT.get(uid)}
    with _DOWNLOAD_GUARD:
        previous = _DOWNLOAD_VIEWS.get(uid, {})
        if previous and _view_signature(previous) == _view_signature(view):
            view["revision"] = previous["revision"]
        else:
            view["revision"] = uuid.uuid4().hex
        _DOWNLOAD_VIEWS[uid] = view
    return {**view, "serverNow": time.time()}


def _baseline_provider(uid, state, provider, other_rules=()):
    monitor = _monitor_for(state, provider)
    done_keys = {key for key, entry in monitor["tasks"].items()
                 if isinstance(entry, list) and len(entry) >= 2 and entry[1] == _TASK_DONE}
    rows = sources.completed_tasks(uid, provider, None, known=done_keys)
    older = [rule for rule in other_rules
             if rule.get("enabled") and provider in rule.get("providers", [])]
    for key in rows:
        entry = _register_task(monitor, key)
        if entry[1] == _TASK_NEW:
            seq = entry[0]
            if not any(seq > (rule.get("born", {}).get(provider, 0) or 0) for rule in older):
                entry[1] = _TASK_DONE
                entry[2:] = []
    return monitor["seq"], len(rows)


def download_action(uid, data):
    action = data.get("action", "list")
    if action == "validate":
        field = data.get("field")
        if field == "source":
            value = data.get("source", "")
            if isinstance(value, str) and not value.strip():
                return {"verified": True}
            _download_directory(value, uid, "read", "监控目录")
        elif field == "dest":
            value = data.get("dest", "")
            if isinstance(value, str) and not value.strip():
                return {"verified": True}
            _download_directory(value, uid, "write")
        else:
            _validate_directories(data, uid)
        return {"verified": True}
    lock = _DOWNLOAD_LOCKS[int(uid) % len(_DOWNLOAD_LOCKS)]
    with lock:
        state = _load_downloads(uid)
        rules = state["rules"]
        if action == "list":
            return _download_view(uid, state)
        if action == "interval":
            if "providerErrors" not in state:
                raise ValueError("请先连接当前飞牛账号")
            raw = data.get("seconds")
            text = "" if isinstance(raw, bool) or raw is None else str(raw).strip()
            if not text.isdigit() or not _CHECK_INTERVAL_MIN <= int(text) <= _CHECK_INTERVAL_MAX:
                raise ValueError("检查间隔需在 %d–%d 秒之间" % (_CHECK_INTERVAL_MIN, _CHECK_INTERVAL_MAX))
            state["checkInterval"] = int(text)
            _save_downloads(uid, state)
            _DOWNLOAD_NEXT.pop(uid, None)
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
                report = []
                count = sources.probe(uid, provider, stats, report)
            except ValueError as exc:
                if provider in state["providerErrors"]:
                    state["providerErrors"][provider] = str(exc)
                    _save_downloads(uid, state)
                    _download_view(uid, state)
                raise
            changed = state["providerErrors"].pop(provider, None) is not None
            if not state["connected"]:
                state["connected"] = True
                changed = True
            if state.get("loginError"):
                state.pop("loginError", None)
                changed = True
            if changed:
                for rule in rules:
                    if provider in rule["providers"]:
                        _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
                _save_downloads(uid, state)
            _DOWNLOAD_NEXT.pop(uid, None)
            return {**_download_view(uid, state), "probeCount": stats.get("received", count),
                    "probeSummary": sources.task_summary(stats), "probeReport": "\n".join(report)}
        else:
            rid = data.get("id")
            old = next((r for r in rules if r["id"] == rid), None)
            if not old and (rid or action != "save"):
                raise ValueError("监控任务已不存在，请刷新")
            if action == "remove":
                rules.remove(old)
            elif action == "pause":
                old["enabled"] = False
            elif action == "move":
                direction = data.get("direction")
                if direction not in ("up", "down"):
                    raise ValueError("移动方向无效")
                index = rules.index(old)
                target = index - 1 if direction == "up" else index + 1
                if 0 <= target < len(rules):
                    rules[index], rules[target] = rules[target], rules[index]
                _DOWNLOAD_NEXT.pop(uid, None)
            elif not state["connected"]:
                raise ValueError("请先连接当前飞牛账号")
            elif action in ("check", "history", "history_add"):
                if not old["enabled"]:
                    raise ValueError("请先启用监控任务")
                if action == "history":
                    return {"history": _history_preview(uid, state, old)}
                if action == "history_add":
                    result = _history_add(uid, state, old, data.get("token"), data.get("ids"))
                    return {**_download_view(uid, state), **result}
                _download_check(uid, state, rules, providers=old["providers"], full=True)
                _DOWNLOAD_NEXT[uid] = time.time() + _download_interval(state)
                return _download_view(uid, state)
            elif action in ("save", "resume"):
                if not old and len(rules) >= 32:
                    raise ValueError("每个账号最多添加 32 项监控")
                rule = _download_rule(old if action == "resume" else data, uid, rules)
                duplicate = next((r for r in rules if r is not old
                                  and r.get("source", "") == rule["source"]
                                  and r.get("dest", "") == rule["dest"]
                                  and set(r.get("providers", [])) == set(rule["providers"])), None)
                if duplicate:
                    raise ValueError("已存在相同的监控任务（监控目录、输出目录和下载器选择完全相同），无法重复添加")
                if action == "resume" and "followGlobal" not in old:
                    # 保留旧监控的兼容策略，恢复监控不能改动其解压偏好。
                    for key in ("followGlobal", "options", "deleteOriginal"):
                        rule.pop(key, None)
                for provider in rule["providers"]:
                    _check_provider(state, provider)
                others = [r for r in rules if r is not old] if old else rules
                if old and action == "save":
                    rule["enabled"] = old["enabled"]
                    same_shape = old.get("source", "") == rule["source"] and old.get("recursive") == rule["recursive"]
                    old_providers = set(old.get("providers", []))
                    old_born = old.get("born", {})
                    preserved = {}
                    if same_shape:
                        for provider in rule["providers"]:
                            if provider in old_born:
                                preserved[provider] = old_born[provider]
                    if same_shape:
                        baselines = [p for p in rule["providers"] if p not in old_providers]
                    else:
                        baselines = list(rule["providers"])
                    total = 0
                    for provider in baselines:
                        seq, count = _baseline_provider(uid, state, provider, others)
                        preserved[provider] = seq
                        total += count
                    rule["born"] = preserved
                    if baselines:
                        # 重新登记范围时只说明登记数量，避免回显文件名或路径。
                        rule["last"] = "已登记 %d 条历史记录，仅处理后续新下载" % total
                    elif same_shape and "last" in old:
                        rule["last"] = old["last"]
                    _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
                else:
                    rule["born"] = {}
                    total = 0
                    for provider in rule["providers"]:
                        seq, count = _baseline_provider(uid, state, provider, others)
                        rule["born"][provider] = seq
                        total += count
                    rule["last"] = "已登记 %d 条历史记录，仅处理后续新下载" % total
                    _DOWNLOAD_STATUS.pop((uid, rule["id"]), None)
                if old:
                    rules[rules.index(old)] = rule
                else:
                    rules.append(rule)
            else:
                raise ValueError("未知监控操作")
            if action in ("remove", "pause"):
                _DOWNLOAD_STATUS.pop((uid, rid), None)
        _save_downloads(uid, state)
        if action in ("save", "resume", "remove", "pause", "move", "connect", "disconnect"):
            _DOWNLOAD_NEXT.pop(uid, None)
        return _download_view(uid, state)


def _download_check_uid(uid):
    from . import http_helpers
    try:
        with _DOWNLOAD_LOCKS[int(uid) % len(_DOWNLOAD_LOCKS)]:
            state = _load_downloads(uid)
            if not (("providerErrors" in state or state.get("connected"))
                    and any(r.get("enabled") for r in state.get("rules", []))):
                _DOWNLOAD_NEXT.pop(uid, None)
                return
            _download_check(uid, state, state["rules"])
            interval = _download_interval(state)
            _DOWNLOAD_NEXT[uid] = time.time() + interval
            # 让界面按下一轮检查时间精确刷新，而不是跟随任务轮询的退避间隔。
            _download_view(uid, state)
    except Exception as exc:
        interval = _download_interval({})
        _DOWNLOAD_NEXT[uid] = time.time() + interval
        http_helpers.log("download check failed (%s)" % type(exc).__name__)
    finally:
        with _DOWNLOAD_ACTIVE_LOCK:
            _DOWNLOAD_ACTIVE.discard(uid)


def _download_loop():
    pool = ThreadPoolExecutor(max_workers=max(1, _DOWNLOAD_POOL_SIZE), thread_name_prefix="download-check")
    try:
        while not _DOWNLOAD_STOP.is_set():
            with _DOWNLOAD_GUARD:
                users = list(_DOWNLOAD_USERS)
            wake = 1.0
            now = time.time()
            for uid in users:
                if _DOWNLOAD_STOP.is_set():
                    return
                with _DOWNLOAD_ACTIVE_LOCK:
                    if uid in _DOWNLOAD_ACTIVE:
                        continue
                    due = _DOWNLOAD_NEXT.get(uid)
                    if due is not None and now < due:
                        wake = min(wake, due - now)
                        continue
                    _DOWNLOAD_ACTIVE.add(uid)
                # 各账号的下载检查互相独立，放入线程池并发执行；同一账号仍由分片锁串行。
                pool.submit(_download_check_uid, uid)
            if _DOWNLOAD_STOP.wait(max(0.02, min(wake, 1.0))):
                return
    finally:
        pool.shutdown(wait=False)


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
                if (("providerErrors" in state or state.get("connected"))
                        and any(r.get("enabled") for r in state["rules"])):
                    _DOWNLOAD_USERS.add(uid)
                    for rule in state["rules"]:
                        if rule.get("enabled"):
                            for provider in rule.get("providers", []):
                                _DOWNLOAD_BASELINE_ONCE.add((uid, provider))
                    _DOWNLOAD_NEXT.pop(uid, None)
            except (OSError, ValueError, KeyError, TypeError):
                continue
    threading.Thread(target=_download_loop, name="download-monitor", daemon=True).start()


def stop_downloads():
    _DOWNLOAD_STOP.set()
