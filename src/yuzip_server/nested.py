# —— 职责：解压后的可选处理：嵌套递归解压、清理中间包、成功后删除原包 ——
import hashlib
import os
import re
import uuid

from . import config as _yz_config

# 默认只检查常规归档。额外按内容识别的隐写载体可单独选择保留。
NESTED_ARCHIVE_EXTS = frozenset((
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz",
    "zst", "tzst", "lzma", "lz", "lzh", "lha", "arj", "cab", "wim", "cpio", "001", "exe",
))
# 与 ZIP_LIKE_FORMATS 重叠的办公/容器文档直接引用 config 的清单
# （去掉裸 .zip），其余旧格式 Office、pdf、npz 等在此显式列出。
NESTED_SKIP_EXTS = frozenset(
    (set(_yz_config.ZIP_LIKE_FORMATS) - {"zip"}) | {
        "doc", "xls", "ppt", "xpi", "deb", "rpm", "iso", "dmg", "chm",
        "docm", "dotx", "dotm", "xlsm", "xlsb", "xltx", "xltm", "pptm", "ppsx", "ppsm",
        "odg", "ott", "ots", "otp", "pages", "numbers", "key", "pdf", "svgz", "npz",
        "aar", "aab", "war", "ear", "ipa", "msix", "appx", "crx", "vsix", "cbz", "cbr",
    }
)
_NESTED_MISSING = object()
_NESTED_TRANSIENT_KEYS = (
    "_partial_cleanup", "_smart_note", "_smart_merged_path", "_last_new_files",
    "_claim", "_split_direct_cache",
)


def _save_nested_transients(job):
    return {k: job.pop(k, _NESTED_MISSING) for k in _NESTED_TRANSIENT_KEYS}


def _restore_nested_transients(job, saved):
    for k in _NESTED_TRANSIENT_KEYS:
        job.pop(k, None)
    for k, value in saved.items():
        if value is not _NESTED_MISSING:
            job[k] = value


def _nested_short_error(exc, limit=120):
    raw = str(exc).strip()
    text = raw.splitlines()[0] if raw else type(exc).__name__
    return text[:limit]


def _nested_extension(path):
    name = os.path.basename(path)
    return name.rpartition(".")[2].lower() if "." in name else ""


def _nested_archive_candidates(new_files, settings, job, *, stats=None, depth=1, held=()):
    """只检查本次解出的文件。隐写探测复用内容识别，不按后缀猜测格式。"""
    scan_hidden = settings.get("detectHiddenArchives", False)
    out = []
    if new_files:
        _yz_extract._set_stage(job, "正在检查内层压缩包和隐写包" if scan_hidden
                               else "正在检查内层压缩包")
    for path in new_files or []:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        if path in held:
            continue
        try:
            # 即使文件被替换成无法识别的内容，也必须在探测前发现变更，阻止删除外层包。
            if isinstance(new_files, dict) and not _yz_commit._still_owned(path, new_files):
                raise OSError("文件已改变")
            if os.path.islink(path) or not os.path.isfile(path):
                raise OSError("文件已移走")
            low = os.path.basename(path).lower()
            # .part2.rar 等后续分卷由 .part1.rar/.rar 代表，不单独作为候选。
            if (re.search(r"\.part[0-9]+\.rar$", low)
                    and not re.search(r"\.part1\.rar$", low)):
                continue
            ext = _nested_extension(path)
            if ext in NESTED_SKIP_EXTS:
                continue
            hidden = ext not in NESTED_ARCHIVE_EXTS
            if hidden and (not scan_hidden or re.fullmatch(r"[rz][0-9]{2,}|[0-9]{3}", ext)):
                continue  # 后续分卷不单独探测
            if ext == "001" and not os.path.exists(path[:-4] + ".002"):
                continue
            # EXE 只接受按内容确认的自解压归档，不执行程序，也不按后缀兜底。
            fmt = _yz_format.detect_format(path)
            if not fmt or (ext == "exe" and fmt not in ("7z", "zip", "rar", "rar5")):
                continue
            if hidden and fmt == "iso":
                continue
            out.append(path)
        except Exception:
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            if stats is not None:
                reason = "文件已改变或无法检查，保留上层压缩包"
                _stats_push(stats, "skipped", (path, reason))
                _nested_detail(job, stats, path, depth, "skipped", reason)
    out.sort()
    return out


def _nested_split_parts(arc, allowed):
    """数字分卷嵌套包：整组都在本次产物中、身份未变且 ZIP/7z 边界完整才可清理。"""
    try:
        parts = _yz_splitstream.split_volume_parts(arc)
    except (OSError, ValueError):
        return None
    if not parts or len(parts) < 2 or os.path.realpath(parts[0]) != os.path.realpath(arc):
        return None
    if not all(_yz_commit._still_owned(p, allowed) for p in parts):
        return None
    try:
        with open(parts[0], "rb") as fh:
            head = fh.read(8)
    except OSError:
        return None
    # ZIP/7z 必须证明整组恰好构成一个归档；多余尾卷或拼接包保留整组。
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"7z\xbc\xaf\x27\x1c")):
        if not _yz_splitstream.verified_volume_span(parts):
            return None
    return parts


def _cleanup_nested_archive(arc, allowed_new_files):
    """只有整组清理完成才返回成功。任一分卷清理失败时保留其余文件与上层包。"""
    allowed = allowed_new_files or ()
    low = arc.lower()
    if low.endswith(".001"):
        targets = _nested_split_parts(arc, allowed)
        if not targets:
            return False
    elif low.endswith(".zip"):
        targets = [arc]
        base = arc[:-4]
        numbered = []
        for p in allowed:
            m = re.match(r"^" + re.escape(base) + r"\.z(\d\d)$", p, re.I)
            if m:
                numbered.append((int(m.group(1)), p))
        if numbered:
            numbered.sort()
            if [n for n, _ in numbered] != list(range(1, len(numbered) + 1)):
                return False
            targets.extend(p for _, p in numbered)
    elif re.search(r"\.part1\.rar$", low):
        base = arc[:-len(".part1.rar")]
        numbered = []
        for p in allowed:
            m = re.match(r"^" + re.escape(base) + r"\.part(\d+)\.rar$", p, re.I)
            if m:
                numbered.append((int(m.group(1)), p))
        numbered.sort()
        if not numbered or [n for n, _ in numbered] != list(range(1, len(numbered) + 1)):
            return False
        targets = [p for _, p in numbered]
    else:
        targets = [arc]
    if not all(_yz_commit._still_owned(p, allowed) for p in targets):
        return False
    # 入口卷最后删。删除不是原子操作，部分失败时如实报告。
    for p in reversed(targets):
        try:
            if not _yz_commit._still_owned(p, allowed) or not os.path.isfile(p):
                return False
            os.unlink(p)
        except OSError:
            return False
    return True


def _nested_params(path, parent_params):
    """内层包参数：继承外层覆盖/重命名/密码/编码/线程，按内层格式只保留有效参数。"""
    fmt = _yz_format.detect_with_fallback(path)[0] or ""
    # 覆盖与自动重命名由前端保证互斥，这里原样继承外层值。
    overwrite = bool(parent_params.get("overwrite"))
    auto_rename = bool(parent_params.get("autoRename"))
    return {
        "path": path,
        "uid": parent_params.get("uid"),
        "dest": "",
        # 代码页只影响 ZIP/TAR 旧式文件名修复；密码编码只用于 ZIP。
        "codepage": (parent_params.get("codepage") or "") if fmt in ("zip", "tar") else "",
        "threads": parent_params.get("threads") or 0,
        "overwrite": overwrite,
        "autoRename": auto_rename,
        "sizeConfirmed": False,
        "_nested": True,
        # 7z/RAR 也接受密码；密码编码仅 ZIP 有效。
        "password": (parent_params.get("password") or "") if fmt in ("zip", "7z", "rar", "rar5") else "",
        "passwordEncoding": ((parent_params.get("passwordEncoding") or "")
                             if fmt == "zip" else ""),
    }


def _nested_protected(files):
    """只识别本轮产物中的应用标记，保护同目录资源，不影响兄弟目录。"""
    markers = set()
    for path in files:
        low = path.lower()
        if low.endswith((".exe", ".dll", ".so", ".dylib")):
            if low.endswith(".exe") and _yz_format.detect_format(path) in ("7z", "zip", "rar", "rar5"):
                continue
            markers.add(os.path.dirname(path))
        if low.endswith(".app/contents/info.plist"):
            markers.add(os.path.dirname(os.path.dirname(path)))
    return markers


def _under_protection(path, protected):
    while protected:
        parent = os.path.dirname(path)
        if parent in protected:
            return True
        if parent == path:
            break
        path = parent
    return False


def _nested_cycle(job, path, ancestors):
    """仅与同体积的祖先比较，不会跳过两个相同的兄弟包；同任务内按 (路径, 大小, mtime) 缓存摘要。"""
    cache = job.setdefault("_nested_digests", {})

    def digest(name):
        st = os.stat(name)
        key = (name, st.st_size, st.st_mtime_ns)
        hit = cache.get(key)
        if hit is not None:
            return hit
        _yz_pathutil.recheck_path(name)
        value = hashlib.sha256()
        with open(name, "rb") as fh:
            for block in iter(lambda: fh.read(1024 * 1024), b""):
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                value.update(block)
        cache[key] = value.digest()
        return cache[key]

    fingerprint = None
    size = os.path.getsize(path)
    for ancestor in ancestors:
        if (os.path.isfile(ancestor) and not os.path.islink(ancestor)
                and os.path.getsize(ancestor) == size):
            fingerprint = fingerprint or digest(path)
            if fingerprint == digest(ancestor):
                return True
    return False


_NESTED_LIST_CAP = 100


def _stats_push(stats, key, value):
    """明细列表封顶，但计数保持精确；完整数量见 stats["counts"]。"""
    counts = stats.setdefault("counts", {})
    counts[key] = counts.get(key, 0) + 1
    items = stats.setdefault(key, [])
    if len(items) < _NESTED_LIST_CAP:
        items.append(value)


def _stats_count(stats, key):
    return stats.setdefault("counts", {}).get(key, 0)


def _nested_detail(job, stats, path, depth, state, reason="", retry=False):
    # 轮询只发送有限的相对路径，重试用服务端登记的文件身份。
    details = stats["details"]
    stats["total"] += 1
    if len(details) >= 100:
        if state == "done":
            return
        old = next((i for i, item in enumerate(details) if item["state"] == "done"), None)
        if old is None:
            return
        details.pop(old)
    label = os.path.relpath(path, stats["root"])
    item = {"path": label, "depth": depth, "state": state, "reason": reason}
    if retry and not _yz_batch._volume_key(path):
        try:
            if not os.path.islink(path) and os.path.isfile(path):
                identity = _original_identity(path)
                token = uuid.uuid4().hex
                job.setdefault("_nested_retry", {})[token] = identity
                item["token"] = token
        except (OSError, ValueError):
            pass
    details.append(item)
    return item


def retry_nested(jid, token, uid):
    """独立重试保留的内层包，不复用旧任务密码或删原包设置。"""
    if not isinstance(jid, str) or not isinstance(token, str):
        raise ValueError("无效重试请求")
    with _yz_core.JOBS_LOCK:
        parent = _yz_core.JOBS.get(jid)
        if not parent or parent["uid"] != str(uid) or not parent.get("done"):
            raise ValueError("找不到可重试的任务")
        identity = parent.get("_nested_retry", {}).get(token)
        if not identity:
            raise ValueError("重试项已过期或已提交")
    path = identity[0]
    _validate_retry_file(identity, uid)
    with _yz_core.JOBS_LOCK:
        if not parent["_nested_retry"].pop(token, None):
            raise ValueError("该项已经提交")
        # 替换结果快照，避免刷新任务页后显示已使用的按钮。
        result = parent["result"]
        parent["result"] = dict(result, nestedDetails=[
            dict(item, token=None) if item.get("token") == token else item
            for item in result["nestedDetails"]])
    params = {"path": path, "uid": int(uid), "autoRename": True}
    new_id = _yz_jobs.new_job("extract", "重试 " + os.path.basename(path), uid, params)
    with _yz_core.JOBS_LOCK:
        _yz_core.JOBS[new_id]["_retry_nested"] = True
        _yz_core.JOBS[new_id]["_retry_identity"] = identity
        _yz_core.JOBS[new_id]["_settings_snapshot"] = _yz_settings.get_settings(uid)
    _yz_jobs.submit_job(new_id, _yz_extract.do_extract, params)
    return new_id


def _validate_retry_file(identity, uid):
    path = identity[0]
    if (os.path.islink(path) or _original_identity(path) != identity or
            _yz_acl.acl_denied(path, uid, "read") or _yz_acl.acl_denied(os.path.dirname(path), uid, "write")):
        raise ValueError("文件已改变或权限不足，无法重试")


def _run_nested_level(job, parent_params, archives, depth, settings, stats, parent_new_files, protected=None):
    """逐层解压内层归档；返回该层子树是否全部成功（用于决定是否清理中间包）。"""
    max_depth = int(settings.get("recursiveDepth") or 3)
    limit = settings.get("recursiveLimit", _yz_settings.FEATURE_DEFAULTS["recursiveLimit"])
    all_ok = True
    if protected is None:
        protected = _nested_protected(parent_new_files) if settings.get("protectResources") else set()
    for arc in archives:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        rel = os.path.basename(arc)
        if depth > max_depth:
            _stats_push(stats, "depth_limited", arc)
            _nested_detail(job, stats, arc, depth, "limit", "达到层数上限")
            all_ok = False
            continue
        if _under_protection(arc, protected):
            _stats_push(stats, "skipped", (arc, "程序资源目录"))
            _nested_detail(job, stats, arc, depth, "protected", "程序资源目录，已保留")
            all_ok = False
            continue
        if stats["attempted"] >= limit:
            if not stats.get("capped"):
                _yz_core._job_log(job, "已达单任务内层压缩包数量上限 %d，保留剩余压缩包" % limit)
                stats["capped"] = True
            _stats_push(stats, "skipped", (arc, "超过单任务内层压缩包数量上限 %d" % limit))
            _nested_detail(job, stats, arc, depth, "limit", "达到内层包数量上限")
            all_ok = False
            continue
        # 各层共享额度。解压失败或跳过密码也计一次，同一包重试密码不重复计数。
        stats["attempted"] += 1
        _yz_core._job_update(job, stage="正在解压内层包（第 %d 层）：%s" % (depth, rel), progress=0)
        _yz_core._job_log(job, "发现内层压缩包（第 %d 层）：%s" % (depth, rel))
        saved = _save_nested_transients(job)
        sub_result = eff_params = sub_new = None
        ok = cycle = False
        failure = (False, "")
        prev_label = job.get("_nested_label")
        job["_nested_label"] = "内层第 %d 层：%s" % (depth, rel)
        try:
            try:
                if not _yz_commit._still_owned(arc, parent_new_files):
                    raise RuntimeError("文件已改变，保留并跳过")
                cycle = _nested_cycle(job, arc, stats["ancestors"])
                if cycle:
                    raise RuntimeError("检测到与祖先相同的压缩包，已停止递归")
                sub_params = _nested_params(arc, parent_params)
                sub_result, eff_params, sub_new = _yz_extract._extract_with_auto_password(job, sub_params, settings, nested=True)
                ok = True
            except _yz_settings.NestedPasswordSkipped:
                failure = (False, "未输入密码，已跳过")
                _stats_push(stats, "skipped", (arc, failure[1]))
                all_ok = False
                _yz_core._job_log(job, "跳过需要密码的内层包，保留原样：%s" % rel)
            except _yz_http_helpers.PasswordRequired:
                failure = (True, "需要密码（自动尝试未匹配）")
                _stats_push(stats, "failed", (arc, failure[1]))
                all_ok = False
            except _yz_extract.SizeConfirmRequired:
                failure = (False, "超过解压体积上限")
                _stats_push(stats, "skipped", (arc, failure[1]))
                all_ok = False
            except RuntimeError as exc:
                if job.get("cancelled"):
                    raise
                failure = (True, _nested_short_error(exc))
                _stats_push(stats, "failed", (arc, failure[1]))
                all_ok = False
            except Exception as exc:
                failure = (True, _nested_short_error(exc))
                _stats_push(stats, "failed", (arc, failure[1]))
                all_ok = False
        finally:
            _restore_nested_transients(job, saved)
            if prev_label is None:
                job.pop("_nested_label", None)
            else:
                job["_nested_label"] = prev_label
        if not ok:
            # 列表封顶后不能用 [-1] 判断本次结果：按捕获异常时记录的局部标志与原因。
            failed, reason = failure
            _nested_detail(job, stats, arc, depth, "failed" if failed else "skipped",
                           reason, retry=not cycle and _yz_commit._still_owned(arc, parent_new_files))
            _yz_core._job_log(job, "内层压缩包未解开，保持原样：%s" % rel)
            continue
        if sub_result.get("partial") or sub_result.get("skipped") or not sub_result.get("files"):
            _stats_push(stats, "skipped", (arc, "未完整解压，保留内层压缩包"))
            _nested_detail(job, stats, arc, depth, "skipped", "未完整解压，已保留", retry=True)
            all_ok = False
            continue
        _stats_push(stats, "extracted", arc)
        hidden = _nested_extension(arc) not in NESTED_ARCHIVE_EXTS
        if hidden:
            stats["hidden"] += 1
        try:
            stats["files"] += int(sub_result.get("files") or 0)
        except (TypeError, ValueError):
            pass
        _yz_core._job_log(job, "内层包已解压：%s（%s 个文件）" % (rel, sub_result.get("files")))
        skipped_before = _stats_count(stats, "skipped")
        next_candidates = _nested_archive_candidates(sub_new, settings, job, stats=stats, depth=depth+1)
        child_ok = _stats_count(stats, "skipped") == skipped_before
        if next_candidates:
            if depth >= max_depth:
                for child in next_candidates:
                    _stats_push(stats, "depth_limited", child)
                    _nested_detail(job, stats, child, depth + 1, "limit", "达到层数上限")
                _yz_core._job_log(job, "已达最大嵌套层数 %d，保留 %d 个更内层压缩包" % (
                    max_depth, len(next_candidates)))
                child_ok = False
            else:
                stats["ancestors"].append(arc)
                try:
                    child_ok = _run_nested_level(job, eff_params, next_candidates, depth + 1,
                                                 settings, stats, sub_new) and child_ok
                finally:
                    stats["ancestors"].pop()
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        keep_carrier = hidden and settings.get("keepHiddenCarriers")
        outcome = "已解压，保留载体" if keep_carrier else "已解压，保留中间包"
        if child_ok and settings.get("cleanupNested") and not keep_carrier:
            removed = (not _yz_acl.acl_denied(os.path.dirname(arc), parent_params.get("uid"), "write")
                       and _cleanup_nested_archive(arc, parent_new_files))
            if not removed:
                child_ok = False
                _stats_push(stats, "skipped", (arc, "文件已改变或清理未全部完成"))
            if removed:
                outcome = "已解压并清理"
                _stats_push(stats, "cleaned", arc)
                _yz_core._job_log(job, "已清理中间压缩包：%s" % rel)
        if not child_ok:
            outcome = "下层处理或清理未全部完成，请检查保留的文件"
            all_ok = False
        _nested_detail(job, stats, arc, depth, "done" if child_ok else "partial", outcome)
    return all_ok


def _original_identity(path):
    """长时间解压期间原路径可能被替换。只允许清理启动时的同一个文件。"""
    real = _yz_pathutil.safe_path(path, must_exist=True)
    st = os.stat(real)
    return (real, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _original_volume_identities(path):
    """数字分卷首卷返回整组 [(路径, 身份)]；非分卷返回 None。
    分卷但无法确认整组（缺号、非首卷、含链接或 ZIP/7z 边界不符）返回 []，调用方应保留全部原卷。"""
    try:
        parts = _yz_splitstream.split_volume_parts(path)
    except ValueError:
        return []
    if not parts or len(parts) < 2:
        return None
    if os.path.realpath(parts[0]) != os.path.realpath(path):
        return []
    try:
        with open(parts[0], "rb") as fh:
            head = fh.read(8)
    except OSError:
        return []
    # ZIP/7z 必须证明整个分卷组恰好构成一个归档，防止把同目录多余尾卷一起删掉；
    # 其他格式（如 tar.gz.001）按连续编号和身份校验清理。
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"7z\xbc\xaf\x27\x1c")):
        if not _yz_splitstream.verified_volume_span(parts):
            return []
    result = []
    for part in parts:
        if os.path.islink(part) or not os.path.isfile(part):
            return []
        try:
            result.append(_original_identity(part))
        except (OSError, ValueError):
            return []
    return result


def _apply_post_extract_options(job, params, result, new_files, settings, original, volumes=None):
    """顶层解压成功后的可选处理入口；异常不会误删原始压缩包。"""
    if not isinstance(settings, dict) or not isinstance(result, dict):
        return
    stats = {"registered": 0, "root": result.get("dest") or os.path.dirname(params["path"]),
             "ancestors": [params["path"]], "details": [], "total": 0, "extracted": [], "cleaned": [], "failed": [], "skipped": [],
             "depth_limited": [], "counts": {}, "files": 0, "attempted": 0, "hidden": 0}
    held = set()
    if settings.get("recursiveExtract"):
        protected = _nested_protected(new_files or ()) if settings.get("protectResources") else set()
        held = _yz_batch._collect_batch_volumes(job, new_files or (), settings, protected, stats)
        candidates = _nested_archive_candidates(new_files, settings, job, stats=stats, held=held)
        if candidates:
            max_depth = int(settings.get("recursiveDepth") or 3)
            _yz_core._job_log(job, "发现 %d 个内层压缩包，开始递归解压（最多 %d 层）" % (
                len(candidates), max_depth))
            try:
                _run_nested_level(job, params, candidates, 1, settings, stats,
                                  new_files, protected)
            except RuntimeError as exc:
                if job.get("cancelled") or "已取消" in str(exc):
                    raise
                # 递归阶段的非取消失败不应让已成功的外层解压变成失败。
                _stats_push(stats, "failed", ("", _nested_short_error(exc)))
    notes = []
    if stats["registered"]:
        notes.append("已登记 %d 个分卷，批次结束后独立配对%s" % (
            stats["registered"],
            "，配对成功后按设置清理原分卷" if settings.get("cleanupNested") else "，保留来源"))
    if stats["total"]:
        result["nestedDetails"] = stats["details"]
        result["nestedTotal"] = stats["total"]
        result["nestedKept"] = stats["total"] - _stats_count(stats, "cleaned")
    failed_count = _stats_count(stats, "failed")
    skipped_count = _stats_count(stats, "skipped")
    depth_count = _stats_count(stats, "depth_limited")
    if failed_count or skipped_count or depth_count:
        result["nestedPartial"] = True
    extracted_count = _stats_count(stats, "extracted")
    if extracted_count:
        notes.append("递归解压 %d 个内层压缩包" % extracted_count)
        result["nestedCount"] = extracted_count
        result["nestedFiles"] = stats["files"]
    if stats["hidden"]:
        notes.append("其中隐写包 %d 个" % stats["hidden"])
        result["nestedHidden"] = stats["hidden"]
    cleaned_count = _stats_count(stats, "cleaned")
    if cleaned_count:
        notes.append("已清理 %d 个中间压缩包" % cleaned_count)
        result["nestedCleaned"] = cleaned_count
    if failed_count:
        names = "、".join(
            ("%s（%s）" % (os.path.basename(p) if p else "递归阶段", why))
            for p, why in stats["failed"][:5])
        more = "" if failed_count <= 5 else " 等 %d 处" % failed_count
        notes.append("内层压缩包未解开：%s%s" % (names, more))
        result["nestedFailed"] = [os.path.basename(p) for p, _ in stats["failed"][:100] if p]
    if skipped_count:
        names = "、".join("%s（%s）" % (os.path.basename(p), why)
                          for p, why in stats["skipped"][:5])
        notes.append("跳过内层压缩包：%s" % names)
        result["nestedSkipped"] = [os.path.basename(p) for p, _ in stats["skipped"][:100]]
    if stats.get("capped"):
        result["nestedLimitReached"] = True
        notes.append("已达单任务内层压缩包数量上限 %d，剩余压缩包保持原样" % stats["attempted"])
    if depth_count:
        notes.append("有 %d 个内层压缩包超过最大嵌套层数，保持原样" % depth_count)
        result["nestedDepthLimited"] = [os.path.basename(p) for p in stats["depth_limited"][:100]]
    complete = (result.get("files") and not params.get("members") and not job.get("cancelled")
                and not result.get("partial") and not result.get("skipped")
                and not failed_count and not skipped_count
                and not depth_count and not stats.get("capped"))
    deferred = False
    targets = None
    if settings.get("deleteOriginal") and original:
        # volumes: None=单文件；>=2 项=已确认整组分卷；[]=疑似分卷但无法确认（保留全部）。
        if volumes is None:
            targets = [original]
        elif isinstance(volumes, (list, tuple)) and len(volumes) >= 2:
            targets = list(volumes)
        else:
            targets = []
    if complete and settings.get("deleteOriginal") and original and targets:
        deferred = _yz_batch._defer_original_cleanup(
            job, original, targets if len(targets) > 1 else None)
        if deferred:
            result["originalDeferred"] = True
    if settings.get("deleteOriginal"):
        orig = params.get("path") or ""
        try:
            ok = bool(complete and targets and not (held and not deferred))
            if ok:
                for ident in targets:
                    path = ident[0]
                    if os.path.islink(path) or not os.path.isfile(path) or _original_identity(path) != ident:
                        ok = False
                        break
                    if not deferred and not _yz_acl.may_remove_original(path, params.get("uid")):
                        ok = False
                        break
            if not ok:
                complete = False
        except Exception:
            complete = False
        if complete and not deferred and targets and _yz_batch._begin_cleanup(job):
            error = ""
            removed = 0
            try:
                # 分卷从尾卷删向入口卷，避免中途失败时看起来像完整包。
                for ident in reversed(targets):
                    path = ident[0]
                    if os.path.islink(path) or _original_identity(path) != ident:
                        error = "分卷已改变" if len(targets) > 1 else "原始压缩包已改变"
                        break
                    os.unlink(path)
                    removed += 1
            except OSError as exc:
                error = str(exc)
            if not error and removed == len(targets):
                result["originalDeleted"] = True
                if len(targets) > 1:
                    result["originalVolumesDeleted"] = removed
                    notes.append("已删除原始压缩包（含 %d 个分卷）" % removed)
                    _yz_core._job_log(job, "全部解压成功，已删除原始压缩包及分卷：%s（共 %d 个分卷）" % (
                        os.path.basename(orig), removed))
                else:
                    notes.append("已删除原始压缩包")
                    _yz_core._job_log(job, "全部解压成功，已删除原始压缩包：%s" % os.path.basename(orig))
            else:
                result["originalDeleted"] = False
                result["originalDeleteError"] = error or "删除原始压缩包失败"
                if removed:
                    result["originalVolumesDeleted"] = removed
                notes.append("删除原始压缩包失败：%s" % (error or "部分分卷未能删除"))
        else:
            result["originalDeleted"] = False
            if not deferred:
                notes.append("未满足完整解压和安全删除条件，已保留原始压缩包")
    if notes:
        extra = "；".join(notes)
        result["note"] = extra if not result.get("note") else result["note"] + "；" + extra
