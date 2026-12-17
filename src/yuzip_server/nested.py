# —— 职责：解压后的可选处理：嵌套递归解压、清理中间包、成功后删除原包 ——

import os
import re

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
    "_smart_note", "_smart_merged_path", "_last_new_files",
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


def _nested_archive_candidates(new_files, settings, job):
    """只检查本次解出的文件。隐写探测复用内容识别，不按后缀猜测格式。"""
    scan_hidden = settings.get("detectHiddenArchives", False)
    out = []
    if scan_hidden and new_files:
        _yz_core._job_update(job, stage="正在检查内层压缩包和隐写包")
    for path in new_files or []:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                continue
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
            continue
    out.sort()
    return out


def _cleanup_nested_archive(arc, allowed_new_files):
    """删除已成功解出的中间压缩包（含同组新解出的分卷）；返回删除数量。"""
    allowed = allowed_new_files or ()
    targets = [arc]
    low = arc.lower()
    if low.endswith(".001"):
        base = arc[:-4]
        for p in allowed:
            tail = p[len(base) + 1:] if p.startswith(base + ".") else ""
            if p != arc and tail.isdigit() and len(tail) == 3:
                targets.append(p)
    elif low.endswith(".zip"):
        base = arc[:-4]
        for p in allowed:
            if re.match(r"^" + re.escape(base) + r"\.z\d\d$", p, re.I):
                targets.append(p)
    elif re.search(r"\.part1\.rar$", low):
        base = arc[:-len(".part1.rar")]
        for p in allowed:
            if p != arc and re.match(
                    r"^" + re.escape(base) + r"\.part\d+\.rar$", p, re.I):
                targets.append(p)
    removed = 0
    for p in targets:
        try:
            if os.path.isfile(p) and not os.path.islink(p):
                os.unlink(p)
                removed += 1
        except OSError:
            pass
    return removed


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
        "codepage": (parent_params.get("codepage") or "") if fmt in (
            "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst") else "",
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


def _recursive_depth(settings):
    """递归层数：缺省为 3，显式 0 保留为 0（不再被 or 吞成默认值）。"""
    value = settings.get("recursiveDepth")
    return 3 if value is None else int(value)


def _run_nested_level(job, parent_params, archives, depth, settings, stats, parent_new_files):
    """逐层解压内层归档；返回该层子树是否全部成功（用于决定是否清理中间包）。"""
    max_depth = _recursive_depth(settings)
    limit = settings.get("recursiveLimit", _yz_settings.FEATURE_DEFAULTS["recursiveLimit"])
    all_ok = True
    for arc in archives:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        rel = os.path.basename(arc)
        if depth > max_depth:
            stats["depth_limited"].append(arc)
            all_ok = False
            continue
        if stats["attempted"] >= limit:
            if not stats.get("capped"):
                _yz_core._job_log(job, "已达单任务内层压缩包数量上限 %d，保留剩余压缩包" % limit)
                stats["capped"] = True
            stats["skipped"].append((arc, "超过单任务内层压缩包数量上限 %d" % limit))
            all_ok = False
            continue
        # 各层共享额度。解压失败或跳过密码也计一次，同一包重试密码不重复计数。
        stats["attempted"] += 1
        _yz_core._job_update(job, stage="正在解压内层包（第 %d 层）：%s" % (depth, rel), progress=0)
        _yz_core._job_log(job, "发现内层压缩包（第 %d 层）：%s" % (depth, rel))
        sub_params = _nested_params(arc, parent_params)
        saved = _save_nested_transients(job)
        sub_result = eff_params = sub_new = None
        ok = False
        try:
            try:
                sub_result, eff_params, sub_new = _yz_extract._extract_with_auto_password(job, sub_params, settings, nested=True)
                ok = True
            except _yz_settings.NestedPasswordSkipped:
                stats["skipped"].append((arc, "未输入密码，已跳过"))
                all_ok = False
                _yz_core._job_log(job, "跳过需要密码的内层包，保留原样：%s" % rel)
            except _yz_http_helpers.PasswordRequired:
                stats["failed"].append((arc, "需要密码（自动尝试未匹配）"))
                all_ok = False
            except _yz_extract.SizeConfirmRequired:
                stats["skipped"].append((arc, "超过解压体积上限"))
                all_ok = False
            except RuntimeError as exc:
                if job.get("cancelled"):
                    raise
                stats["failed"].append((arc, _nested_short_error(exc)))
                all_ok = False
            except Exception as exc:
                stats["failed"].append((arc, _nested_short_error(exc)))
                all_ok = False
        finally:
            _restore_nested_transients(job, saved)
        if not ok:
            _yz_core._job_log(job, "内层压缩包未解开，保持原样：%s" % rel)
            continue
        if sub_result.get("partial") or sub_result.get("skipped") or not sub_result.get("files"):
            stats["skipped"].append((arc, "未完整解压，保留内层压缩包"))
            all_ok = False
            continue
        stats["extracted"].append(arc)
        hidden = _nested_extension(arc) not in NESTED_ARCHIVE_EXTS
        if hidden:
            stats["hidden"] += 1
        try:
            stats["files"] += int(sub_result.get("files") or 0)
        except (TypeError, ValueError):
            pass
        _yz_core._job_log(job, "内层包已解压：%s（%s 个文件）" % (rel, sub_result.get("files")))
        child_ok = True
        next_candidates = _nested_archive_candidates(sub_new, settings, job)
        if next_candidates:
            if depth >= max_depth:
                stats["depth_limited"].extend(next_candidates)
                _yz_core._job_log(job, "已达最大嵌套层数 %d，保留 %d 个更内层压缩包" % (
                    max_depth, len(next_candidates)))
                child_ok = False
            else:
                child_ok = _run_nested_level(job, eff_params, next_candidates, depth + 1,
                                             settings, stats, set(sub_new or ()))
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        keep_carrier = hidden and settings.get("keepHiddenCarriers")
        if child_ok and settings.get("cleanupNested") and not keep_carrier:
            removed = _cleanup_nested_archive(arc, parent_new_files)
            if removed:
                stats["cleaned"].append(arc)
                _yz_core._job_log(job, "已清理中间压缩包：%s" % rel)
        if not child_ok:
            all_ok = False
        _yz_core._job_update(job, progress=100)
    return all_ok


def _original_identity(path):
    """长时间解压期间原路径可能被替换。只允许清理启动时的同一个文件。"""
    real = _yz_pathutil.safe_path(path, must_exist=True)
    st = os.stat(real)
    return (real, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _apply_post_extract_options(job, params, result, new_files, settings, original):
    """顶层解压成功后的可选处理入口；异常不会误删原始压缩包。"""
    if not isinstance(settings, dict) or not isinstance(result, dict):
        return
    stats = {"extracted": [], "cleaned": [], "failed": [], "skipped": [],
             "depth_limited": [], "files": 0, "attempted": 0, "hidden": 0}
    if settings.get("recursiveExtract"):
        candidates = _nested_archive_candidates(new_files, settings, job)
        if candidates:
            max_depth = _recursive_depth(settings)
            _yz_core._job_log(job, "发现 %d 个内层压缩包，开始递归解压（最多 %d 层）" % (
                len(candidates), max_depth))
            try:
                _run_nested_level(job, params, candidates, 1, settings, stats,
                                  set(new_files or ()))
            except RuntimeError as exc:
                if job.get("cancelled") or "已取消" in str(exc):
                    raise
                # 递归阶段的非取消失败不应让已成功的外层解压变成失败。
                stats["failed"].append(("", _nested_short_error(exc)))
    notes = []
    if stats["extracted"]:
        notes.append("递归解压 %d 个内层压缩包" % len(stats["extracted"]))
        result["nestedCount"] = len(stats["extracted"])
        result["nestedFiles"] = stats["files"]
    if stats["hidden"]:
        notes.append("其中隐写包 %d 个" % stats["hidden"])
        result["nestedHidden"] = stats["hidden"]
    if stats["cleaned"]:
        notes.append("已清理 %d 个中间压缩包" % len(stats["cleaned"]))
        result["nestedCleaned"] = len(stats["cleaned"])
    if stats["failed"]:
        names = "、".join(
            ("%s（%s）" % (os.path.basename(p) if p else "递归阶段", why))
            for p, why in stats["failed"][:5])
        more = "" if len(stats["failed"]) <= 5 else " 等 %d 处" % len(stats["failed"])
        notes.append("内层压缩包未解开：%s%s" % (names, more))
        result["nestedFailed"] = [os.path.basename(p) for p, _ in stats["failed"] if p]
    if stats["skipped"]:
        names = "、".join("%s（%s）" % (os.path.basename(p), why)
                          for p, why in stats["skipped"][:5])
        notes.append("跳过内层压缩包：%s" % names)
        result["nestedSkipped"] = [os.path.basename(p) for p, _ in stats["skipped"]]
    if stats.get("capped"):
        result["nestedLimitReached"] = True
        notes.append("已达单任务内层压缩包数量上限 %d，剩余压缩包保持原样" % stats["attempted"])
    if stats["depth_limited"]:
        notes.append("有 %d 个内层压缩包超过最大嵌套层数，保持原样" % len(stats["depth_limited"]))
        result["nestedDepthLimited"] = [os.path.basename(p) for p in stats["depth_limited"]]
    complete = (result.get("files") and not params.get("members") and not job.get("cancelled")
                and not result.get("partial") and not result.get("skipped")
                and not stats["failed"] and not stats["skipped"]
                and not stats["depth_limited"] and not stats.get("capped"))
    if settings.get("deleteOriginal"):
        orig = params.get("path") or ""
        try:
            identity = _original_identity(orig)
            orig_real = identity[0]
            if (identity != original or os.path.islink(orig)
                    or _yz_acl.acl_denied(os.path.dirname(orig_real), params.get("uid"), "write")):
                complete = False
        except Exception:
            orig_real = ""
            complete = False
        if complete and orig_real and os.path.isfile(orig_real):
            try:
                os.unlink(orig_real)
                result["originalDeleted"] = True
                notes.append("已删除原始压缩包")
                _yz_core._job_log(job, "全部解压成功，已删除原始压缩包：%s" % os.path.basename(orig_real))
            except OSError as exc:
                result["originalDeleted"] = False
                result["originalDeleteError"] = str(exc)
                notes.append("删除原始压缩包失败：%s" % exc)
        else:
            result["originalDeleted"] = False
            if not complete:
                notes.append("未满足完整解压和安全删除条件，已保留原始压缩包")
    if notes:
        extra = "；".join(notes)
        result["note"] = extra if not result.get("note") else result["note"] + "；" + extra
