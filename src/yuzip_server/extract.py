# —— 职责：解压：探测、列表、ZIP/AES/tar 解压、名称修复、智能布局 ——
import array
import collections
import ctypes
import ctypes.util
import hashlib
import hmac
import io as _io
import os
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from . import config as _yz_config

def probe_archive(path, uid=None):
    """按文件头探测能否作为压缩包打开，失败返回中文提示；与列目录一致做读权限校验。"""
    path = _yz_pathutil.safe_path(path, must_exist=True)
    if _yz_acl.acl_denied(path, uid):
        raise ValueError("当前用户没有读取该文件的权限")
    if os.path.isdir(path):
        raise ValueError("这是一个文件夹，不是压缩包")
    fmt, from_suffix = _yz_format.detect_with_fallback(path)
    if not fmt:
        raise ValueError("无法识别该文件为压缩包（按文件头和扩展名都没有匹配到已知压缩格式），已中止操作")
    result = {"path": path, "format": fmt, "zip": _yz_format.is_zip(path) or fmt == "zip"}
    if from_suffix:
        # 魔数没认出但后缀匹配：允许打开，并告知是按后缀尝试的。
        result["fromSuffix"] = True
        result["notice"] = "文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % fmt
    return result

def _archive_format_or_raise(path):
    """一次探测并校验：返回 (格式, 是否后缀兜底)，非压缩包抛统一错误。"""
    fmt, from_suffix = _yz_format.detect_with_fallback(path)
    if not fmt:
        raise ValueError("无法识别该文件为压缩包（按文件头和扩展名都没有匹配到已知压缩格式），已中止操作")
    return fmt, from_suffix

def do_list(job, params):
    # 逐阶段计时写服务端日志并随响应返回 timings：NAS 的 7-Zip 版本/网络盘与本地不同，只有现场数据能定位瓶颈。
    streamed = None
    _tm = {"validate": 0.0, "probe": 0.0, "run7z": 0.0, "merge": 0.0,
           "parse": 0.0, "names": 0.0}
    _lap_t = [time.perf_counter()]
    def _mark(key):
        _now = time.perf_counter()
        _tm[key] += _now - _lap_t[0]
        _lap_t[0] = _now
    path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
    uid = params.get("uid")
    if _yz_acl.acl_denied(path, uid):
        raise ValueError("当前用户没有读取该文件的权限")
    archive_fmt, from_suffix = _archive_format_or_raise(path)
    mismatch = _yz_splitstream.detect_mislabeled(path)
    if mismatch:
        raise ValueError(mismatch)
    _mark("validate")
    codec = params.get("codepage") or ""
    lpassword = params.get("password") or ""
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    # 保留原始编码的缓存键，密码通过标准输入传递。
    pwd_arg = _yz_settings.sevenz_password_arg(lpassword, pwd_encoding)
    # AES ZIP 按指定编码派生密钥，7z -p 固定 UTF-8 会误报密码错；WinZip AES 文件名头是明文，可用 zipfile 直接列目录（具体构建需实测）。
    aes_entries = None
    special = bool(lpassword and _yz_settings.sevenz_password_stdin(lpassword, pwd_encoding) is None)
    if (lpassword and (special or _yz_codec.is_legacy_encoding(pwd_encoding))
            and _yz_format.is_zip(path)):
        try:
            with _yz_splitstream.zip_open(path) as zf:
                aes_entries = _yz_listing._zip_listing_entries(zf)
        except (OSError, zipfile.BadZipFile, RuntimeError):
            aes_entries = None
    largs = ["l", "-slt"]
    pwd_stdin = _yz_settings.sevenz_password_stdin(lpassword, pwd_encoding) if lpassword else None
    if special and (aes_entries is None or not _zip_has_aes_entries(path)):
        raise _yz_http_helpers.PasswordRequired("此格式无法通过标准输入使用含换行的密码，请更换密码")
    wrapper = _yz_format.tar_wrapper(path)
    if wrapper:
        _mark("probe")
        # tar 流列目录整包解压一遍，重复打开同一归档（列表→解压前守卫）代价高，命中缓存直接复用成员列表；键须与文件末尾 _list_cache_put 一致。
        _cached = _yz_listing._list_cache_get(_yz_listing._list_cache_key(path))
        if _cached is not None:
            out, rc = "", 0
            aes_entries = _cached
        else:
            out = _yz_listing._tar_list_pipeline(job, path)
            rc = 0
        _mark("run7z")
    else:
        zpath, forced_type = _yz_splitstream.sfx_archive_path(path, job)
        if forced_type:
            largs.insert(1, "-t%s" % forced_type)  # 强制指定真实归档类型
        elif from_suffix:
            # 后缀兜底时强制 7-Zip 按该类型试，失败就明确报错。
            forced_type = _yz_format.sevenz_type_for(archive_fmt)
            if forced_type:
                largs.insert(1, "-t%s" % forced_type)
        largs += ["--", zpath]
        _mark("probe")
        _cached = _yz_listing._list_cache_get(_yz_listing._list_cache_key(zpath, pwd_arg, forced_type))
        if _cached is not None:
            rc, out = 0, ""
            aes_entries = _cached
        else:
            # 某些构建从首卷定位后续分卷会失败，拼成完整归档再试。
            rc, out, streamed = _yz_listing._stream_listing(largs, job, pwd_stdin)
        _mark("run7z")
        if rc != 0 and _yz_splitstream._looks_like_split_failure(path, out):
            # ZIP 分卷先试内存直读：SplitReader 顺序读各卷，中央目录在末卷也能定位，不落中转文件；列不出才回退合并。
            listed = None
            if _yz_format.is_zip(path):
                try:
                    with _yz_splitstream.zip_open(path) as zf:
                        listed = _yz_listing._zip_listing_entries(zf)
                except Exception:
                    listed = None
            if listed:
                aes_entries = listed
                rc = 0
            else:
                try:
                    # 列表阶段没有解压目标目录，临时归档落在分卷目录，避免再去挤系统盘。
                    merged = _yz_splitstream.materialize_split_archive(
                        path, job, preferred_dir=os.path.dirname(path) or ".")
                except ValueError as exc:
                    raise ValueError(str(exc)) from None
                _mark("merge")
                largs[-1] = merged
                rc, out, streamed = _yz_listing._stream_listing(largs, job, pwd_stdin)
                _mark("run7z")
    lowered = (out or "").lower()
    if rc and aes_entries is None and _inspect_7z_errors(out)["has_pw_hint"]:
        raise _yz_http_helpers.PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试" if lpassword else
                               "该压缩包已加密（含文件名），需要密码才能列出内容")
    # 非 UTF-8 密码的 AES ZIP：7z 按 UTF-8 解释 -p 会误报密码错，而 aes_entries 已由 zipfile 无密码列出，故用自研派生实测 verifier 定夺，别冤枉正确密码也别放过错的。
    if (aes_entries is not None and lpassword and pwd_encoding
            and _yz_codec.is_legacy_encoding(pwd_encoding)):
        verdict = verify_aes_zip_password(job, path, lpassword, pwd_encoding)
        if verdict is False:
            raise _yz_http_helpers.PasswordRequired("密码错误（按 %s 编码派生），请确认密码和编码" % pwd_encoding)
        # verdict is None（非 AES / 无法判定）维持原状，不误伤普通包。
    if aes_entries is not None:
        parsed = aes_entries
    else:
        parsed = streamed if streamed is not None else _yz_listing.parse_7z_listing(out)
        if rc != 0 and not parsed:
            # 魔数与后缀都走不通时给明确的「非压缩包」提示。
            if from_suffix and "is not archive" in lowered:
                raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
            raise RuntimeError("7-Zip 无法读取压缩包（可能需要密码或分卷不完整）")
    entries = parsed
    # 前端「先列表、后解压」会让同一归档在守卫/探测/列表里被列多次；此处回填缓存。
    if _cached is None:
        if wrapper:
            _yz_listing._list_cache_put(_yz_listing._list_cache_key(path), parsed)
        else:
            _yz_listing._list_cache_put(_yz_listing._list_cache_key(zpath, pwd_arg, forced_type), parsed)
    # 无法解码的名称按所选代码页以文本回传。
    guessed = ""
    _mark("parse")
    # 每条目的乱码判定只算一次并复用。
    garbled_flags = [_yz_codec.looks_garbled(e.get("Path", "")) for e in entries]
    if not codec and any(garbled_flags):
        guessed = _yz_codec.guess_codepage(entries)
    effective = codec or guessed
    for e, garbled in zip(entries, garbled_flags):
        original = e.get("Path", "")
        if effective and garbled:
            e["FixedPath"] = _yz_codec.fix_name(original, effective)
        else:
            e["FixedPath"] = original
        e["Garbled"] = garbled
    _mark("names")
    # 耗时明细写服务端日志（毫秒），并随响应返回给前端便于现场定位。
    _tm_ms = {k: round(v * 1000, 1) for k, v in _tm.items()}
    try:
        _yz_http_helpers.log("列目录耗时 job=%s entries=%d %s" % ((job or {}).get("id", "preview"), len(entries), _tm_ms))
    except Exception:
        pass
    return {
        "path": path, "entries": entries, "count": len(entries),
        "zip": archive_fmt == "zip", "format": archive_fmt, "codepage": effective,
        "guessedCodepage": guessed,
        "suggestCodepage": bool(guessed),
        "output": out[-4000:],
        "fromSuffix": from_suffix,
        "notice": ("文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % archive_fmt) if from_suffix else "",
        "timings": _tm_ms,
    }

def precheck_batch(paths, password="", password_encoding="", uid=None, codepage="", cancel=None):
    """批量解压提交前一次性预检：逐包复用 do_list 判断缺/错密码与分卷，返回 {needPassword, wrongPassword, splitVolumes, results}，让前端只弹一次窗。"""
    if not isinstance(paths, list) or not paths:
        raise ValueError("paths 必须是非空数组")
    sent_password = bool(password)

    def _precheck_one(path):
        # 单包预检：分卷判定 + 复用 do_list；结果按路径索引回填，并行化不改变返回顺序。
        is_split = False
        split_error = ""
        try:
            if isinstance(path, str) and re.search(r"\.\d{3}$", path):
                parts = _yz_splitstream.split_volume_parts(path)
                is_split = bool(parts) and len(parts) > 1
        except ValueError as exc:
            split_error = str(exc)
            is_split = True
        except Exception:
            is_split = False

        need_pwd = False
        wrong_pwd = False
        message = ""
        error_text = split_error
        job = _yz_jobs.ephemeral_job("list")
        try:
            params = {"path": path, "password": password, "uid": uid,
                      "codepage": codepage, "passwordEncoding": password_encoding}
            job["_cancel_event"] = cancel
            with _yz_jobs.sync_slot(cancel):
                if cancel and cancel.is_set():
                    raise RuntimeError("预检已取消")
                _yz_settings.auto_list_with_password(job, params)
        except _yz_http_helpers.PasswordRequired as exc:
            need_pwd = True
            message = str(exc)
            if sent_password:
                wrong_pwd = True
        except Exception as exc:
            # probe/do_list 的普通错误逐条回传、不阻断其他包预检；只回传异常类型，不泄漏内部细节。
            error_text = error_text or str(exc)
        finally:
            # 预检不经过 worker()，SFX 临时切片在这里清理。
            _yz_vault._unlink_many_quiet(job.pop("tempfiles", []))
        return {
            "path": path,
            "needPassword": need_pwd,
            "wrongPassword": wrong_pwd,
            "isSplit": is_split,
            "error": error_text,
            "message": message,
        }

    # 预检遵循并行额度，单请求至多同时检查四个包。
    if len(paths) > 1:
        with ThreadPoolExecutor(max_workers=min(_yz_core.HEAVY_CONCURRENCY, max(1, _yz_core.heavy_limit()), len(paths))) as pool:
            results = list(pool.map(_precheck_one, paths))
    else:
        results = [_precheck_one(paths[0])]

    wrong_password = [r["path"] for r in results if r["wrongPassword"]]
    split_volumes = [r["path"] for r in results if r["isSplit"]]
    any_password = any(r["needPassword"] for r in results)
    return {
        "ok": True,
        "needPassword": any_password,
        "wrongPassword": wrong_password,
        "splitVolumes": split_volumes,
        "results": results,
    }

class ExtractLimitExceeded(RuntimeError):
    """解压后体积或压缩比超过上限。"""

def _human_bytes(n):
    """把字节数转成易读的体积文本，单位与界面保持一致（KB/MB/GB/TB）。"""
    v = float(n)
    units = ("B", "KB", "MB", "GB", "TB")
    i = 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024
        i += 1
    if i == 0:
        return "%d B" % int(v)
    text = ("%.0f" % v) if v >= 10 else ("%.1f" % v)
    # 四舍五入可能进位到 1024，需再升一级。
    if float(text) >= 1024 and i < len(units) - 1:
        i += 1
        text = "%.1f" % (float(text) / 1024)
    return "%s %s" % (text, units[i])

class SizeConfirmRequired(RuntimeError):
    """解压体积超过上限，等待用户确认是否继续；携带估算体积供界面展示。"""
    def __init__(self, size_bytes):
        self.size_bytes = size_bytes
        super().__init__("解压后体积约 %s，超过 %s 上限，已暂停。是否继续解压？"
                         % (_human_bytes(size_bytes), _human_bytes(_yz_core.EXTRACT_MAX_BYTES)))

def _extract_guard(state, plain_bytes, packed_bytes):
    """累计解出字节与压缩比，超限即中止；size_confirmed 只跳过体积上限。"""
    if packed_bytes:
        state["packed"] += packed_bytes
    state["plain"] += plain_bytes
    if not state.get("size_confirmed") and state["plain"] > _yz_core.EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(state["plain"])
    if state["packed"] > 0 and state["plain"] > state["packed"] * _yz_core.EXTRACT_MAX_RATIO:
        raise ExtractLimitExceeded("压缩比异常（疑似压缩炸弹），已中止")

def _zip_plan_from_infos(zinfos, dest, members, name_codec, job, size_confirmed, verify_only=False):
    """两条 Python ZIP 解压路径共用前置：列中央目录、估算体积、体积/空间守卫；wanted 为 None 表示未指定成员（解压全部）。"""
    if not verify_only:
        os.makedirs(dest, exist_ok=True)
    need = sum(i.file_size for i in zinfos if not i.is_dir())
    wanted = None
    if members:
        # 原始 7-Zip 名称与修复后名称都接受。
        wanted = set()
        for m in members:
            wanted.add(m)
            wanted.add(_yz_codec.fix_name(m, name_codec))
        # 按选中成员估算体积：只算真正会被写出的文件，避免整包超限误报。
        wanted_norm = {_yz_listing._normalize_member_path(w) for w in wanted}
        items = [((i.filename, _yz_codec.fix_name(i.filename, name_codec)), i.file_size, i.is_dir())
                 for i in zinfos]
        selected = _yz_listing._selected_member_size(items, wanted_norm)
        if selected is not None:
            need = selected
    expected = _yz_listing.check_targets(({"Path": _yz_codec.fix_name(i.filename, name_codec)}
                                          for i in zinfos if not i.is_dir()), members,
                                         job if not verify_only and not job.get("_expected_files") else None)
    if not verify_only and not job.get("_expected_files"):
        job["_expected_files"] = expected
    if not size_confirmed and need > _yz_core.EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(need)
    _yz_commit._check_budget(job, need)
    if not verify_only:
        _yz_acl._check_free_space(dest, need, job=job)
    return need, wanted

def _write_plain_zip_member(zf, zi, target, overwrite, limit_state, name,
                            chunk=1024 * 1024, zlib_corrupt_msg=None,
                            guard_lock=None, stop=None):
    """ZIP 普通成员写出：覆盖走临时名、CRC 通过再原子替换，失败清残留。"""
    tmp_target, wrote_ok = None, False
    try:
        if overwrite and os.path.exists(target):
            fd, tmp_target = tempfile.mkstemp(
                prefix=".YuZip-over-", dir=os.path.dirname(target) or ".")
            os.close(fd)
            out = open(tmp_target, "wb")
        else:
            out = open(target, "wb")
        with zf.open(zi) as src, out as dst:
            first = True
            while True:
                if stop is not None and stop.is_set():
                    raise RuntimeError("任务已取消")
                block = src.read(chunk)
                if not block:
                    break
                packed = zi.compress_size if first else 0
                first = False
                if guard_lock is not None:
                    with guard_lock:
                        _extract_guard(limit_state, len(block), packed)
                else:
                    _extract_guard(limit_state, len(block), packed)
                dst.write(block)
        # 走到这里 CRC 已由 zipfile 在流末校验通过。
        if tmp_target:
            os.replace(tmp_target, target)
            tmp_target = None
        wrote_ok = True
    except zlib.error as exc:
        if zlib_corrupt_msg:
            raise RuntimeError(zlib_corrupt_msg % name) from None
        raise RuntimeError("解压失败：%s（%s）" % (name, exc)) from None
    except zipfile.BadZipFile as exc:
        raise RuntimeError("解压失败：%s（%s）" % (name, exc)) from None
    finally:
        if not wrote_ok:
            # 直写路径尚未替换成功时删半成品，避免留下截断文件。
            _yz_vault._unlink_quiet(tmp_target or target)

def _raise_no_zip_member_match():
    raise RuntimeError(
        "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")

ZIP_WORKER_MAX = 16
ZIP_WORKER_CHUNK = 256 * 1024
ZIP_SMALL_CHUNK = 256 * 1024
ZIP_SEQ_CHUNK = 1024 * 1024
ZIP_LARGE_CHUNK = 2 * 1024 * 1024

def _zip_chunk_size(file_size, workers):
    """按成员大小调整块大小：小文件小块，大文件 2 MiB，多 worker 统一 256 KiB。"""
    if workers > 1:
        return ZIP_WORKER_CHUNK
    if file_size and file_size <= 1024 * 1024:
        return ZIP_SMALL_CHUNK
    if file_size and file_size >= 64 * 1024 * 1024:
        return ZIP_LARGE_CHUNK
    return ZIP_SEQ_CHUNK

def _auto_threads():
    """自动线程数：给系统和主线程留一个核，最多 4 线程；至少 1。"""
    return max(1, min(_yz_core.cpu_count() - 1, 4))


def _zip_worker_count(threads, entries):
    """ZIP 成员并发数：显式线程数受上限约束，自动按 _auto_threads 计算。"""
    if entries <= 1:
        return 1
    if threads and threads > 0:
        return max(1, min(threads, ZIP_WORKER_MAX, entries))
    return max(1, min(_auto_threads(), entries))

def _zip_target_plan(zi, name, dest, overwrite, job):
    """主线程顺序确定成员目标路径，避免并发覆盖判定竞争。"""
    target = _yz_pathutil.safe_join(dest, name)
    if zi.is_dir():
        os.makedirs(target, exist_ok=True)
        return None
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if not overwrite and os.path.exists(target):
        _yz_core._job_log(job, "跳过已存在 %s" % name)
        return "skip"
    return target

def _run_zip_concurrent(job, entries, workers, stop, prepare, run_member):
    """多成员 ZIP 共用调度：线程池、拒绝重复目标、进度记账与异常收尾。"""
    pool = ThreadPoolExecutor(max_workers=workers) if workers > 1 else None
    pending = collections.deque()
    seen_targets = set()
    count = 0
    total = len(entries) or 1

    def finish(fut, name, progress_idx):
        nonlocal count
        try:
            fut.result()
        except Exception:
            stop.set()
            raise
        count += 1
        _yz_core._job_progress(job, min(99, int(progress_idx * 100 / total)))
        _yz_core._job_log(job, "解出 %s" % name)

    def drain_all():
        while pending:
            finish(*pending.popleft())

    try:
        for idx, entry in enumerate(entries):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            prepared = prepare(idx, entry)
            if prepared is None:
                continue
            target, name, args = prepared
            if target in seen_targets:
                raise ValueError("包内成员写入路径冲突，已保留原包：" + name)
            seen_targets.add(target)
            if pool:
                fut = pool.submit(run_member, *args)
                pending.append((fut, name, idx + 1))
                if len(pending) >= workers * 2:
                    finish(*pending.popleft())
            else:
                run_member(*args)
                count += 1
                _yz_core._job_progress(job, min(99, int((idx + 1) * 100 / total)))
                _yz_core._job_log(job, "解出 %s" % name)
        drain_all()
    except Exception:
        stop.set()
        for fut, _name, _idx in pending:
            fut.cancel()
        raise
    finally:
        if pool is not None:
            pool.shutdown(wait=True)
    return count

def extract_zip_with_codec(job, path, dest, codec, members=None, overwrite=True,
                            size_confirmed=False, threads=0):
    """用 Python 解压旧式编码 ZIP 并修复成员名；多成员按线程数并发。"""
    skipped = 0
    limit_state = {"plain": 0, "packed": 0, "size_confirmed": size_confirmed}
    # 中央目录只读一次：体积/空间守卫与成员写出复用同一个已打开的 ZipFile。
    with _yz_splitstream.zip_open(path) as zf:
        infos = zf.infolist()
        _need, wanted = _zip_plan_from_infos(infos, dest, members, codec, job, size_confirmed)
        total = len(infos) or 1
        workers = _zip_worker_count(threads, sum(1 for zi in infos if not zi.is_dir()))
        stop = threading.Event()
        guard_lock = threading.Lock()
        local = threading.local()
        local.zf = zf
        opened, opened_lock = [], threading.Lock()

        def run_member(zi, target, name):
            chunk = _zip_chunk_size(zi.file_size, workers)
            if _extract_plain_zip_member(
                    job, path, zi, target, overwrite, limit_state, name, chunk,
                    guard_lock, stop):
                return
            current = getattr(local, "zf", None)
            if current is None:
                cm = _yz_splitstream.zip_open(path)
                current = cm.__enter__()
                local.zf = current
                with opened_lock:
                    opened.append(cm)
            _write_plain_zip_member(
                current, zi, target, overwrite, limit_state, name,
                chunk=chunk,
                zlib_corrupt_msg="解压失败：ZIP 数据已损坏或与目录记录不一致（%s）",
                guard_lock=guard_lock, stop=stop)

        def prepare(idx, zi):
            nonlocal skipped
            name = _yz_codec.fix_name(zi.filename, codec)
            if wanted is not None:
                if zi.filename not in wanted and name not in wanted:
                    return None
            target = _zip_target_plan(zi, name, dest, overwrite, job)
            if target == "skip":
                skipped += 1
                _yz_core._job_progress(job, min(99, int((idx + 1) * 100 / total)))
                return None
            if target is None:
                _yz_core._job_progress(job, min(99, int((idx + 1) * 100 / total)))
                return None
            return target, name, (zi, target, name)

        try:
            count = _run_zip_concurrent(job, infos, workers, stop, prepare, run_member)
        finally:
            with opened_lock:
                cms = list(opened)
            for cm in cms:
                try:
                    cm.__exit__(None, None, None)
                except Exception:
                    pass
    if members and not count and not skipped:
        _raise_no_zip_member_match()
    return count, skipped

# WinZip AES 解压（按指定编码派生密码，7-Zip 无法处理）

# AES S-box（仅加密方向；ZIP 写入加密与测试夹具使用，解压已全部走 Rust）
_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)

def _xtime(x):
    """GF(2^8) 上乘 2。"""
    return ((x << 1) ^ 0x1b) & 0xff if x & 0x80 else (x << 1) & 0xff

def _aes_expand_key(key):
    """AES 密钥扩展：支持 128/192/256 位，返回 (扩展字, 轮数)。"""
    nk = len(key) // 4
    if nk not in (4, 6, 8):
        raise ValueError("不支持的 AES 密钥长度 %d 字节" % len(key))
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [_AES_SBOX[b] for b in (t[1:] + t[:1])]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:   # 仅 AES-256 需要这一步
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr

def _aes_encrypt_block(w, block, nr):
    """用扩展后的密钥加密单个 16 字节分组。"""
    s = list(block)

    def ark(rnd):
        for c in range(4):
            for r in range(4):
                s[r + 4 * c] ^= w[rnd * 4 + c][r]

    ark(0)
    for rnd in range(1, nr):
        for i in range(16):
            s[i] = _AES_SBOX[s[i]]
        for r, sh in ((1, 1), (2, 2), (3, 3)):
            t = [s[r + 4 * c] for c in range(4)]
            for c in range(4):
                s[r + 4 * c] = t[(c + sh) % 4]
        for c in range(4):
            i = 4 * c
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            s[i]     = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
            s[i + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
            s[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
            s[i + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
        ark(rnd)
    for i in range(16):
        s[i] = _AES_SBOX[s[i]]
    for r, sh in ((1, 1), (2, 2), (3, 3)):
        t = [s[r + 4 * c] for c in range(4)]
        for c in range(4):
            s[r + 4 * c] = t[(c + sh) % 4]
    ark(nr)
    return bytes(s)

_AES_LOCK = threading.RLock()

class _EvpAes:
    """用 ctypes 调 libcrypto EVP 做 AES-ECB（128/192/256），优先用进程内符号。"""

    _LIB_NAMES = (
        None,                    # 当前进程（内置 runtime 的静态 OpenSSL）
        "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so",
        "libcrypto.dylib", "libcrypto.3.dylib", "libcrypto.1.1.dylib",
    )

    def __init__(self, lib):
        self.lib = lib
        self._ctx_new = lib.EVP_CIPHER_CTX_new
        self._ctx_free = lib.EVP_CIPHER_CTX_free
        self._ciphers = {
            16: lib.EVP_aes_128_ecb,
            24: lib.EVP_aes_192_ecb,
            32: lib.EVP_aes_256_ecb,
        }
        for fn in self._ciphers.values():
            fn.restype = ctypes.c_void_p
        self._init = lib.EVP_EncryptInit_ex
        self._pad = lib.EVP_CIPHER_CTX_set_padding
        self._update = lib.EVP_EncryptUpdate
        self._final = lib.EVP_EncryptFinal_ex
        self._ctx_new.restype = ctypes.c_void_p
        self._ctx_free.argtypes = [ctypes.c_void_p]
        self._init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_char_p, ctypes.c_void_p]
        self._pad.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._update.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                 ctypes.POINTER(ctypes.c_int), ctypes.c_void_p,
                                 ctypes.c_int]
        self._final.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                ctypes.POINTER(ctypes.c_int)]

    def encrypt(self, key, data):
        cipher_fn = self._ciphers.get(len(key))
        if cipher_fn is None:
            raise ValueError("不支持的 AES 密钥长度 %d" % len(key))
        ctx = self._ctx_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            # 缓冲区留整块余量；无填充时输出长度等于输入。
            out = ctypes.create_string_buffer(len(data) + 16)
            n1 = ctypes.c_int(0)
            n2 = ctypes.c_int(0)
            if self._init(ctx, cipher_fn(), None, key, None) != 1:
                raise RuntimeError("EVP_EncryptInit_ex failed")
            self._pad(ctx, 0)
            self._update(ctx, out, ctypes.byref(n1), data, len(data))
            self._final(ctx, ctypes.byref(out, n1.value), ctypes.byref(n2))
# 个别 OpenSSL 忽略 set_padding(0) 补一整块；ECB 分组独立，丢掉即可。
            return out.raw[:len(data)]
        finally:
            self._ctx_free(ctx)

def _load_evp_aes():
    """尝试加载一个可用的 EVP 实现；失败时返回 None 并记住失败。"""
    if _yz_config._EVP_AES is not None or _yz_config._EVP_AES_FAILED:
        return _yz_config._EVP_AES
    with _AES_LOCK:
        if _yz_config._EVP_AES is not None or _yz_config._EVP_AES_FAILED:
            return _yz_config._EVP_AES
        for name in _EvpAes._LIB_NAMES:
            try:
                lib = ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL) if name else ctypes.CDLL(None)
                _yz_config._EVP_AES = _EvpAes(lib)
                return _yz_config._EVP_AES
            except Exception:
                continue
        _yz_config._EVP_AES_FAILED = True
        # 纯 Python AES 慢一个数量级，仅提示一次。
        try:
            _yz_http_helpers.log("警告：未找到可用的 OpenSSL EVP，AES 解密回退到纯 Python 实现，大文件会明显变慢")
        except Exception:
            pass
        return None

def _aes_ecb_encrypt(key, data):
    """AES-ECB 加密（长度须为 16 的倍数）；EVP 优先，退回纯 Python。"""
    bits = len(key) * 8
    if bits not in (128, 192, 256):
        raise ValueError("不支持的 AES 密钥长度 %d 字节" % len(key))
    evp = _load_evp_aes()
    if evp is not None:
        try:
            return evp.encrypt(key, data)
        except Exception:
            # 单次 EVP 失败只回退本次，不永久禁用 EVP。
            pass
    w, nr = _aes_expand_key(key)
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        out[off:off + 16] = _aes_encrypt_block(w, data[off:off + 16], nr)
    return bytes(out)

def _aes_ctr_counters(start, blocks):
    """生成连续的 16 字节小端计数器。"""
    if sys.byteorder == "little" and start + blocks <= (1 << 64):
        low = array.array("Q", range(start, start + blocks))
        raw = bytearray(blocks * 16)
        memoryview(raw).cast("Q")[0::2] = low
        return bytes(raw)
    return b"".join((start + i).to_bytes(16, "little") for i in range(blocks))

def derive_aes_key_mac_verifier(pwbytes, salt, keylen):
    """WinZip AES 密钥派生：PBKDF2-HMAC-SHA1(1000) → (key, mac, verifier)；读写两端共用。"""
    derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000, 2 * keylen + 2)
    return derived[:keylen], derived[keylen:2 * keylen], derived[2 * keylen:]


class _AES_CTR:
    """WinZip AES 的 CTR：16 字节小端计数器，从 1 开始逐块递增。"""

    CHUNK_BLOCKS = 32768  # 每次生成 512 KiB 密钥流：有 AES-NI 时够快，软回退时保留上一块即可续解

    def __init__(self, key):
        self.key = key
        self.block = 0
        self.buf = b""
        self.mv = memoryview(b"")
        self.off = 0

    def decrypt(self, data, out=None):
        """CTR 变换；传 out（同长度 bytearray）时复用以避免再分配。"""
        src = memoryview(data)
        n = len(src)
        own = out is None
        if own:
            out = bytearray(n)
        pos = 0
        while pos < n:
            if self.off >= len(self.buf):
                blocks = min(self.CHUNK_BLOCKS, (n - pos + 15) // 16)
                counters = _aes_ctr_counters(self.block + 1, blocks)
                self.buf = _aes_ecb_encrypt(self.key, counters)
                self.mv = memoryview(self.buf)
                self.off = 0
                self.block += blocks
            take = min(len(self.buf) - self.off, n - pos)
            chunk = src[pos:pos + take]
            ks = self.mv[self.off:self.off + take]
            # 大整数整块异或，比逐字节快一个数量级，结果一致。
            xored = int.from_bytes(chunk, "big") ^ int.from_bytes(ks, "big")
            out[pos:pos + take] = xored.to_bytes(take, "big")
            self.off += take
            pos += take
        return bytes(out) if own else out

def _parse_aes_extra(extra):
    """解析 AES 扩展字段 0x9901，返回 (vendor_version, strength, actual_method)。"""
    i = 0
    while i + 4 <= len(extra):
        hid, sz = struct.unpack_from("<HH", extra, i)
        if hid == 0x9901 and sz >= 7:
            d = extra[i + 4:i + 4 + sz]
            if d[2:4] != b"AE":
                return None
            return struct.unpack_from("<H", d, 0)[0], d[4], struct.unpack_from("<H", d, 5)[0]
        i += 4 + sz
    return None

def verify_aes_zip_password(job, path, password, encoding):
    """用 PBKDF2+verifier 校验 AES ZIP 密码：True/False/None；7z 固定按 UTF-8 解释 -p，不能用退出码判错。"""
    try:
        pwbytes = _yz_settings.password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    try:
        with _yz_splitstream.zip_open_stream(path) as (zf, f):
            for zi in zf.infolist():
                if zi.is_dir() or not (zi.flag_bits & 1) or zi.compress_type != 99:
                    continue
                f.seek(zi.header_offset)
                hdr = f.read(30)
                if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
                    continue
                nl, el = struct.unpack_from("<HH", hdr, 26)
                f.seek(zi.header_offset + 30 + nl)
                extra = f.read(el)
                aes = _parse_aes_extra(extra)
                if aes is None:
                    continue
                _vendor, strength, _actual = aes
                if strength not in (1, 2, 3):
                    continue
                keylen = 8 * (strength + 1)
                salt_len = 4 * (strength + 1)
                salt = f.read(salt_len)
                verifier = f.read(2)
                if len(salt) < salt_len or len(verifier) < 2:
                    continue
                _key, _mac, verifier_calc = derive_aes_key_mac_verifier(pwbytes, salt, keylen)
                return hmac.compare_digest(verifier_calc, verifier)
    except Exception:
        return None
    return None

AES_STORED_MIN_PARALLEL = 4 * 1024 * 1024


def _aes_worker_count(threads, data_len):
    """AES 存储成员按数据块并发解密的工作线程数；小文件保持单线程。"""
    if data_len < AES_STORED_MIN_PARALLEL:
        return 1
    n = threads if threads and threads > 0 else _auto_threads()
    return max(1, min(int(n), ZIP_WORKER_MAX, max(1, data_len // (1024 * 1024))))

_AES_NATIVE = None
_AES_NATIVE_TRIED = False
_AES_NATIVE_LOCK = threading.Lock()
_AES_CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p)


class _NativePartList(ctypes.Structure):
    _fields_ = [
        ("paths", ctypes.c_void_p),
        ("paths_len", ctypes.c_size_t),
        ("path_offsets", ctypes.c_void_p),
        ("path_lengths", ctypes.c_void_p),
        ("count", ctypes.c_size_t),
    ]


class _NativeOutputSpec(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int),
        ("path", ctypes.c_void_p),
        ("path_len", ctypes.c_size_t),
        ("memory", ctypes.c_void_p),
        ("memory_cap", ctypes.c_size_t),
        ("memory_written", ctypes.c_void_p),
    ]


class _NativeUnsupported(Exception):
    """原生内核不支持该 ZIP 压缩方式，由调用方决定回退路径。"""


def _native_aes_lib():
    """加载 Rust ZIP 数据解压内核；缺失时返回 None（调用方报错或对罕见压缩方式回退）。"""
    global _AES_NATIVE, _AES_NATIVE_TRIED
    if _AES_NATIVE_TRIED:
        return _AES_NATIVE
    with _AES_NATIVE_LOCK:
        if _AES_NATIVE_TRIED:
            return _AES_NATIVE
        _AES_NATIVE_TRIED = True
        path = getattr(_yz_config, "AES_LIB", "")
        try:
            if not path or not os.path.exists(path):
                return None
            lib = ctypes.CDLL(path)
            void_p = ctypes.c_void_p
            parts_p = ctypes.POINTER(_NativePartList)
            output_p = ctypes.POINTER(_NativeOutputSpec)
            lib.yuzip_aes_extract.argtypes = [
                parts_p, ctypes.c_uint64, ctypes.c_uint64,
                void_p, ctypes.c_size_t, void_p, ctypes.c_size_t,
                ctypes.c_int, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_int,
                output_p, ctypes.c_size_t, ctypes.c_size_t,
                _AES_CALLBACK, void_p, void_p, ctypes.c_size_t,
            ]
            lib.yuzip_aes_extract.restype = ctypes.c_int
            lib.yuzip_zip_extract.argtypes = [
                parts_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
                ctypes.c_int, ctypes.c_uint32,
                output_p, ctypes.c_size_t,
                _AES_CALLBACK, void_p, void_p, ctypes.c_size_t,
            ]
            lib.yuzip_zip_extract.restype = ctypes.c_int
            _AES_NATIVE = lib
        except (OSError, AttributeError):
            _AES_NATIVE = None
        return _AES_NATIVE


def _native_zip_parts(path):
    try:
        parts = _yz_splitstream.split_volume_parts(path)
    except Exception:
        parts = None
    return list(parts) if parts else [path]


def _native_part_list(parts):
    blob = bytearray()
    offsets, lengths = [], []
    for part in parts:
        raw = os.fsencode(part)
        offsets.append(len(blob))
        lengths.append(len(raw))
        blob.extend(raw)
    blob_buf = ctypes.create_string_buffer(bytes(blob))
    offsets_arr = (ctypes.c_size_t * len(offsets))(*offsets)
    lengths_arr = (ctypes.c_size_t * len(lengths))(*lengths)
    part_list = _NativePartList(
        ctypes.cast(blob_buf, ctypes.c_void_p), len(blob),
        ctypes.cast(offsets_arr, ctypes.c_void_p),
        ctypes.cast(lengths_arr, ctypes.c_void_p), len(parts))
    return (blob_buf, offsets_arr, lengths_arr, part_list)


def _native_output_spec(kind, path=None, memory=None, written=None):
    refs = []
    if kind == 1:
        raw = os.fsencode(path)
        buf = ctypes.create_string_buffer(raw)
        refs.append(buf)
        spec = _NativeOutputSpec(1, ctypes.cast(buf, ctypes.c_void_p), len(raw), None, 0, None)
    elif kind == 2:
        spec = _NativeOutputSpec(
            2, None, 0, ctypes.cast(memory, ctypes.c_void_p), len(memory),
            ctypes.cast(ctypes.byref(written), ctypes.c_void_p))
    else:
        spec = _NativeOutputSpec(0, None, 0, None, 0, None)
    refs.append(spec)
    return tuple(refs)


def _native_callback(stop, job, guard_lock, limit_state):
    callback_error = []

    def on_chunk(plain, packed, _ctx):
        try:
            if stop is not None and stop.is_set():
                return 1
            if job is not None and job.get("cancelled"):
                return 1
            if plain or packed:
                with guard_lock:
                    _extract_guard(limit_state, int(plain), int(packed))
            return 0
        except BaseException as exc:
            callback_error.append(exc)
            return 2

    return _AES_CALLBACK(on_chunk), callback_error


def _raise_native_error(code, error_buf, callback_error, name, plain=False):
    detail = error_buf.value.decode("utf-8", "replace")
    if code == 2:
        raise _yz_http_helpers.PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
    if code == 4:
        raise RuntimeError("任务已取消")
    if code == 5:
        if callback_error:
            raise callback_error[0]
        raise RuntimeError(detail or "解压已中止")
    if code == 7:
        raise _NativeUnsupported(detail or "不支持的 ZIP 压缩方式")
    if code == 3:
        if plain:
            raise RuntimeError("解压失败：%s（%s）" % (name, detail or "数据校验失败"))
        raise RuntimeError(detail or ("成员 %s 的大小或 CRC 校验失败" % name))
    if code == 1:
        raise RuntimeError(detail or ("读取或写入失败：%s" % name))
    raise RuntimeError(detail or ("解压失败：%s" % name))


def _native_aes_extract(path, cipher_offset, data_len, key, mac, method, expected_crc,
                        expected_size, vendor, output_kind, output_path, output_memory,
                        output_written, workers, chunk, stop, job, guard_lock,
                        limit_state, name):
    lib = _native_aes_lib()
    if lib is None:
        raise RuntimeError("缺少 WinZip AES 原生内核库 bin/libyuzip_aes.so")
    parts = _native_part_list(_native_zip_parts(path))
    output_refs = _native_output_spec(output_kind, output_path, output_memory, output_written)
    callback, callback_error = _native_callback(stop, job, guard_lock, limit_state)
    key_buf = ctypes.create_string_buffer(bytes(key))
    mac_buf = ctypes.create_string_buffer(bytes(mac))
    error_buf = ctypes.create_string_buffer(512)
    code = lib.yuzip_aes_extract(
        ctypes.byref(parts[3]),
        ctypes.c_uint64(cipher_offset), ctypes.c_uint64(data_len),
        ctypes.cast(key_buf, ctypes.c_void_p), len(key),
        ctypes.cast(mac_buf, ctypes.c_void_p), len(mac),
        int(method), int(expected_crc) & 0xffffffff,
        ctypes.c_uint64(expected_size), int(vendor),
        ctypes.byref(output_refs[-1]),
        int(workers), int(chunk), callback, None,
        ctypes.cast(error_buf, ctypes.c_void_p), len(error_buf),
    )
    if code != 0:
        _raise_native_error(code, error_buf, callback_error, name)


def _native_zip_extract_member(path, zi, output_kind, output_path, chunk, stop, job,
                               guard_lock, limit_state, name, verify_only=False):
    lib = _native_aes_lib()
    if lib is None:
        return False
    parts = _native_part_list(_native_zip_parts(path))
    output_refs = _native_output_spec(output_kind if not verify_only else 0, output_path)
    callback, callback_error = _native_callback(stop, job, guard_lock, limit_state)
    error_buf = ctypes.create_string_buffer(512)
    code = lib.yuzip_zip_extract(
        ctypes.byref(parts[3]),
        ctypes.c_uint64(zi.header_offset),
        ctypes.c_uint64(zi.compress_size),
        ctypes.c_uint64(zi.file_size),
        int(zi.compress_type),
        int(zi.CRC) & 0xffffffff,
        ctypes.byref(output_refs[-1]),
        int(chunk), callback, None,
        ctypes.cast(error_buf, ctypes.c_void_p), len(error_buf),
    )
    if code != 0:
        _raise_native_error(code, error_buf, callback_error, name, plain=True)
    return True


def _extract_plain_zip_member(job, path, zi, target, overwrite, limit_state, name, chunk,
                              guard_lock, stop, verify_only=False):
    """无加密 stored/deflate ZIP 成员优先走 Rust；加密或罕见压缩方式返回 False 交回旧路径。"""
    if zi.flag_bits & 1 or zi.compress_type not in (0, 8) or _native_aes_lib() is None:
        return False
    if verify_only:
        try:
            return _native_zip_extract_member(
                path, zi, 0, None, chunk, stop, job, guard_lock, limit_state, name, verify_only=True)
        except _NativeUnsupported:
            return False
    tmp_target = None
    if overwrite and os.path.exists(target):
        fd, tmp_target = tempfile.mkstemp(prefix=".YuZip-over-", dir=os.path.dirname(target) or ".")
        os.close(fd)
    out_path = tmp_target or target
    try:
        _native_zip_extract_member(
            path, zi, 1, out_path, chunk, stop, job, guard_lock, limit_state, name)
    except _NativeUnsupported:
        if tmp_target is not None:
            _yz_vault._unlink_quiet(tmp_target)
        return False
    except Exception:
        _yz_vault._unlink_quiet(out_path)
        raise
    if tmp_target is not None:
        os.replace(tmp_target, target)
    return True


def _aes_decrypt_member(path, src_w, zi, name, target, aes, data_offset, pwbytes, encoding, chunk,
                        stop, guard_lock, limit_state, job, verify_only=False, threads=0):
    """解一个 WinZip AES 成员：Python 校验密码派生，读盘/解密/校验/写盘全部交给 Rust 内核。"""
    vendor, strength, actual_method = aes
    if strength not in (1, 2, 3):
        raise RuntimeError(
            "成员 %s 的 AES 强度不受支持（strength=%d）" % (name, strength))
    if actual_method not in (0, 8):
        raise RuntimeError(
            "成员 %s 的压缩方式不受支持（method=%d）" % (name, actual_method))
    keylen = 8 * (strength + 1)
    salt_len = 4 * (strength + 1)
    # 长度以中央目录为准，兼容 data descriptor（本地头 csize 为 0）。
    data_len = zi.compress_size - (12 + salt_len)
    if zi.compress_size < 12 + salt_len or data_len < 0:
        raise RuntimeError("成员 %s 的加密数据过短" % name)
    src_w.seek(data_offset)
    salt = src_w.read(salt_len)
    verifier = src_w.read(2)
    key, mac, verifier_calc = derive_aes_key_mac_verifier(pwbytes, salt, keylen)
    if not hmac.compare_digest(verifier_calc, verifier):
        raise _yz_http_helpers.PasswordRequired(
            "密码错误（按 %s 编码派生），请确认密码和编码" % encoding)
    cipher_offset = data_offset + salt_len + 2
    aes_workers = _aes_worker_count(threads, data_len) if actual_method == 0 else 1
    in_memory = zi.file_size <= _yz_core.AES_MEMORY_LIMIT
    if in_memory:
        if verify_only:
            _native_aes_extract(
                path, cipher_offset, data_len, key, mac, actual_method, zi.CRC,
                zi.file_size, vendor, 0, None, None, None, aes_workers, chunk,
                stop, job, guard_lock, limit_state, name)
            return
        memory = ctypes.create_string_buffer(max(1, zi.file_size))
        written = ctypes.c_uint64(0)
        _native_aes_extract(
            path, cipher_offset, data_len, key, mac, actual_method, zi.CRC,
            zi.file_size, vendor, 2, None, memory, written, aes_workers, chunk,
            stop, job, guard_lock, limit_state, name)
        with open(target, "wb") as out_fh:
            out_fh.write(memory.raw[:written.value])
        return
    tmp_target = None
    fd = None
    if not verify_only:
        fd, tmp_target = tempfile.mkstemp(prefix=".YuZip-aes-", dir=os.path.dirname(target) or ".")
        os.close(fd)
        _yz_core._job_append(job, "tempfiles", tmp_target)
        _yz_vault._temp_journal_add(tmp_target)
    try:
        _native_aes_extract(
            path, cipher_offset, data_len, key, mac, actual_method, zi.CRC,
            zi.file_size, vendor, 0 if verify_only else 1, tmp_target, None, None,
            aes_workers, chunk, stop, job, guard_lock, limit_state, name)
    except Exception:
        if tmp_target is not None:
            _yz_vault._unlink_quiet(tmp_target)
        raise
    if not verify_only:
        os.replace(tmp_target, target)
        _yz_vault._temp_journal_remove_many((tmp_target,))

def extract_zip_aes(job, path, dest, password, encoding, members=None, overwrite=True,
                    codec="", size_confirmed=False, threads=0, verify_only=False):
    """WinZip AES ZIP 解压：Rust 内核负责读盘/解密/校验/写盘，Python 负责中央目录、密码派生与成员调度。"""
    try:
        pwbytes = _yz_settings.password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)
    name_codec = codec or encoding
    skipped = 0
    limit_state = {"plain": 0, "packed": 0, "size_confirmed": size_confirmed}
    stop = threading.Event()
    guard_lock = threading.Lock()
    opened, opened_lock = [], threading.Lock()
    with _yz_splitstream.zip_open_stream(path) as (zf, f):
        infos = zf.infolist()
        _need, wanted = _zip_plan_from_infos(infos, dest, members, name_codec, job, size_confirmed, verify_only)
        workers = _zip_worker_count(threads, sum(1 for zi in infos if not zi.is_dir()))
        total = len(infos) or 1
        local = threading.local()
        local.ctx = (zf, f)

        def get_ctx():
            ctx = getattr(local, "ctx", None)
            if ctx is None:
                cm = _yz_splitstream.zip_open_stream(path)
                ctx = cm.__enter__()
                local.ctx = ctx
                local.cm = cm
                with opened_lock:
                    opened.append(cm)
            return ctx

        def run_member(zi, name, target, aes, data_offset):
            chunk = _zip_chunk_size(zi.file_size, workers)
            if aes is None:
                if _extract_plain_zip_member(
                        job, path, zi, target, overwrite, limit_state, name, chunk,
                        guard_lock, stop, verify_only=verify_only):
                    return
                zf_w, _src_w = get_ctx()
                if verify_only:
                    with zf_w.open(zi) as member:
                        while member.read(chunk):
                            if stop.is_set() or job.get("cancelled"):
                                raise RuntimeError("任务已取消")
                    return
                _write_plain_zip_member(
                    zf_w, zi, target, overwrite, limit_state, name, chunk=chunk,
                    guard_lock=guard_lock, stop=stop)
                return
            _zf_w, src_w = get_ctx()
            _aes_decrypt_member(path, src_w, zi, name, target, aes, data_offset, pwbytes, encoding, chunk,
                                stop, guard_lock, limit_state, job, verify_only, threads=threads)

        def prepare(idx, zi):
            nonlocal skipped
            f.seek(zi.header_offset)
            hdr = f.read(30)
            if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
                raise RuntimeError("成员 %s 的局部头损坏" % zi.filename)
            _, _, flag, method, _, _, _crc, _csize, _usize, nl, el = struct.unpack(
                "<4s5H3L2H", hdr)
            nb = f.read(nl)
            extra = f.read(el)
            try:
                name = nb.decode("utf-8")
            except UnicodeDecodeError:
                name = _yz_codec.fix_name(nb.decode("cp437"), name_codec)
            if wanted and not (zi.filename in wanted or name in wanted
                               or name.replace("\\", "/") in wanted):
                return None
            target = str(idx) if verify_only else _yz_pathutil.safe_join(dest, name)
            if zi.is_dir():
                # 目录条目不属于解出来的文件，不计数。
                if not verify_only:
                    os.makedirs(target, exist_ok=True)
                _yz_core._job_progress(job, min(99, int((idx + 1) * 100 / total)))
                return None
            if not verify_only:
                os.makedirs(os.path.dirname(target), exist_ok=True)
            if not overwrite and os.path.exists(target):
                skipped += 1
                _yz_core._job_log(job, "跳过已存在 %s" % name)
                _yz_core._job_progress(job, min(99, int((idx + 1) * 100 / total)))
                return None
            aes = _parse_aes_extra(extra) if (flag & 1) and method == 99 else None
            if aes is None and flag & 1:
                raise RuntimeError(
                    "成员 %s 使用非 AES 加密，请改用默认编码解密" % name)
            data_offset = zi.header_offset + 30 + nl + el
            return target, name, (zi, name, target, aes, data_offset)

        try:
            count = _run_zip_concurrent(job, infos, workers, stop, prepare, run_member)
        finally:
            with opened_lock:
                cms = list(opened)
            for cm in cms:
                try:
                    cm.__exit__(None, None, None)
                except Exception:
                    pass
    if members and not count and not skipped:
        _raise_no_zip_member_match()
    return count, skipped

def zip_needs_codepage(path, password=""):
    """ZIP 内有未置 UTF-8 标志、按 UTF-8 解不开的名称时为 True；结果短时缓存。"""
    if password or not _yz_format.is_zip(path):
        return False
    try:
        st = os.stat(path)
        key = (os.path.realpath(path), st.st_size, st.st_mtime_ns)
    except OSError:
        key = None
    if key:
        with _yz_config._CACHE_LOCK:
            found, hit = _yz_core._lru_get(_yz_core._CODEPAGE_CACHE, key)
            if found:
                return hit
    verdict = _zip_needs_codepage_uncached(path)
    if key:
        with _yz_config._CACHE_LOCK:
            _yz_core._lru_put(_yz_core._CODEPAGE_CACHE, key, verdict, _yz_core._CODEPAGE_CACHE_MAX)
    return verdict

def _zip_needs_codepage_uncached(path):
    try:
        with _yz_splitstream.zip_open(path) as zf:
            for zi in zf.infolist():
                if zi.flag_bits & 0x800:
                    continue
                try:
                    zi.filename.encode("cp437").decode("utf-8")
                except (UnicodeEncodeError, UnicodeDecodeError):
                    return True
    except Exception:
        return False
    return False

def extract_tar_stream(job, path, dest, members, overwrite, threads, password, codec="",
                       existing=None, auto_rename=False, size_confirmed=False, split=False,
                       prefix="", staged=False):
    """解压 tar.gz 等单流归档；选中成员用 7-Zip include filter 一次管道直解、不落中间包；7-Zip 的 Files:N 对 tar 流报全包数，不可作产出依据。"""
    # 按成员解压时不复制/落地中间文件，也不该因会话里残留密码就误拒绝。
    if password and members:
        raise ValueError("%s 不支持带密码按成员解压，请先解压整个流或改用 7z/zip" % os.path.basename(path))
    # 解压前按 tar 成员估算总体积并检查链接/危险路径（与 7z 主路径守卫一致），同时拿成员列表判断选中名是否命中。
    _tar_total, tar_entries = _yz_listing._tar_stream_size_guard(path, job=job, size_confirmed=size_confirmed,
                                                     members=members, split=split)
    _set_cleanup_allowed(job, None if tar_entries is None else
                         [e.get("Path") or e.get("Name") for e in tar_entries],
                         prefix, codec)
    if tar_entries:
        expected = _yz_listing.check_targets(tar_entries, members, None if job.get("_expected_files") else job)
        if not job.get("_expected_files"):
            job["_expected_files"] = expected
    _yz_commit._check_budget(job, _tar_total)
    _yz_acl._check_free_space(dest, _tar_total, job=job)
    tar_files = sum(1 for e in tar_entries if not e.get("Folder")) if tar_entries else None
    if members:
        tar_files = len(members)
    # 磁盘快照：覆盖/跳过/自动重命名都靠它核对真实产出（7z 的 Files:N 对 tar 流不可信）。
    tar_before = _snapshot_entries(dest)
    already = _already_present(dest, members, codec) if members else 0
    # 外层进程：7z x -so 把 gzip/bz2/xz 流解成 tar 字节流，管道喂给第二段。
    p1 = p2 = None
    try:
        p1 = subprocess.Popen([_yz_config.SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        # 第二段从 stdin 读 tar 流直解到 dest：-snl -snh 让链接成员原样记录而不解成真实文件以防逃逸；
        # -bsp1 输出百分比；缓冲区必须二进制——text 逐行读会把 \x08 刷新积压到退出。
        args = ["x", "-si", "-ttar", "-y", "-snl", "-snh", "-bsp1", "-o%s" % dest,
                "-mmt=%d" % (threads or _auto_threads())]
        if auto_rename:
            args.append("-aou")   # 同名文件另存成「名字_1」，原文件不动
        elif not overwrite:
            args.append("-aos")   # 同名文件跳过，磁盘状态不变
        if members:
            # 前端 selected 存的是 7z 的 Path（可能含 PUA/代理转义的原始字节名），此处与 do_extract 同款口径还原成归档内原始字节。
            switches, names = _yz_listing._filter_args(job, members, codec)
            args += ["-spd"] + switches + ["--"] + names
        p2 = subprocess.Popen([_yz_config.SEVENZ] + args, stdin=p1.stdout, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, bufsize=0)
        p1.stdout.close()
        _yz_core._job_update(job, procs=[p1, p2], proc=p2)
        _yz_core._job_update(job, stage="正在解压", progress=0)
        out = _yz_runner._pump_pipeline(job, [p1, p2], stream=p2.stdout, log=job["log"],
                             collect=True, parse_percent=True)
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        if p2.returncode != 0:
            tar_err = _inspect_7z_errors(out)
            # 与 7z 主路径同口径：数据损坏优先于密码错，避免组合话术误弹密码框。
            if tar_err["data_error"]:
                raise RuntimeError("解压失败：数据校验未通过，压缩包可能已损坏或被截断")
            if tar_err["wrong_password"]:
                raise _yz_http_helpers.PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
            raise RuntimeError("解压失败（退出码 %d）" % p2.returncode)
        # 外层 7z 的退出码必须单独检查：gzip/bz2/xz 尾部 CRC/长度损坏时第二段往往正常退出，只看 p2 会把截断当成功。
        if p1.returncode not in (0, 1, None):
            raise RuntimeError(
                "解压失败：外层数据流校验未通过（退出码 %d），压缩包可能已损坏或被截断" % p1.returncode)

        if members:
            # 选中名是否匹配归档成员用与前端同源的 Path/FixedPath 列表判断，避免依赖磁盘快照（重复解压时 mtime 不变会误判为 0）。
            matched = 0
            if tar_entries:
                have = set()
                for e in tar_entries:
                    for key in ("Path", "FixedPath"):
                        v = e.get(key)
                        if v:
                            have.add(_yz_listing._normalize_member_path(v))
                            have.add(_yz_listing._normalize_member_path(_yz_codec.pua_escape(v)))
                for m in members:
                    if (_yz_listing._normalize_member_path(m) in have
                            or _yz_listing._normalize_member_path(_yz_codec.pua_escape(m)) in have):
                        matched += 1
            after = _scan_entries(dest, include_raw=True, exclude=existing)
            files_after = after[0]
            written = sum(1 for p, s in files_after.items() if tar_before[0].get(p) != s)
            if not matched:
                raise RuntimeError(
                    "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
            result = {"dest": dest, "method": "7zzs-tar-stream", "files": written}
            notes = []
            if staged:
                pass
            elif not written:
                if already >= len(members):
                    notes.append("目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」")
                    result["skipped"] = already
                else:
                    notes.append("选中的文件内容与目标目录现有文件相同，未发生写入")
            else:
                skipped = max(0, matched - written)
                if skipped:
                    result["skipped"] = skipped
                    notes.append("有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped)
            renamed, used = repair_extracted_names(dest, codec, existing, raw_entries=after[2])
            if after[2]:
                after = _scan_entries(dest)
            job["_after_snapshot"] = (dest, after[0])
            if renamed:
                result["renamed"] = renamed
                result["filenameEncoding"] = used
                if not staged:
                    notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % (used.upper(), renamed))
            if notes:
                result["note"] = "；".join(notes)
            return result

        # 整包解压：管道 -aos 对 tar 流无效，只按实际写出来核对；管道已在上面执行完毕，out/p2/tar_before 可复用。
        after = _scan_entries(dest, include_raw=True, exclude=existing)
        renamed, used = repair_extracted_names(dest, codec, existing, raw_entries=after[2])
        if after[2]:
            after = _scan_entries(dest)
        if staged:
            # 统一暂存模式：dest 是空暂存目录，同名冲突与跳过统计由调用方在提交阶段处理。
            result = {"dest": dest, "method": "7zzs-tar-stream", "files": len(after[0])}
            if renamed:
                result["renamed"] = renamed
                result["filenameEncoding"] = used
            return result
        files_written, note = _written_stats(out, dest, tar_before, overwrite,
                                             archive_files=tar_files,
                                             after_state=(after[0], after[1]))
        result = {"dest": dest, "files": files_written, "method": "7zzs-tar-stream", "output": out[-4000:]}
        if tar_files and files_written is not None and not overwrite:
            result["skipped"] = max(0, tar_files - files_written)
        notes = []
        if note:
            notes.append(note)
        if auto_rename:
            auto_note = _auto_rename_note(tar_before, dest, after[0])
            if auto_note:
                notes.append(auto_note)
        if renamed:
            result["renamed"] = renamed
            result["filenameEncoding"] = used
            notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % (used.upper(), renamed))
        if notes:
            result["note"] = "；".join(notes)
        job["_after_snapshot"] = (dest, after[0])
        return result
    finally:
        _yz_core.stop_procs((p2, p1), timeout=2, kill_wait=True)
        _yz_core._job_update(job, proc=None, procs=[])

def _extract_result_notes(result, *, note=None, before=None, dest=None,
                          auto_rename=False, skipped=0, count=0,
                          auto_cp=False, renamed=0, used=None):
    """统一装配解压结果的 note 字段，消除三处结果分支的重复拼装；顺序固定：前置 note → 编码提示 → 自动改名 → 跳过提示 → 名称修复。"""
    notes = []
    if note:
        notes.append(note)
    if auto_cp:
        notes.append("文件名非 UTF-8，已自动按 GBK 还原；若不是中文乱码，请手动选择正确编码后重试")
    if auto_rename and before is not None and dest is not None:
        auto_note = _auto_rename_note(before, dest)
        if auto_note:
            notes.append(auto_note)
    if skipped:
        notes.append(("有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped
                      if count else
                      "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」"))
    if renamed:
        result["renamed"] = renamed
        result["filenameEncoding"] = used
        notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % ((used or "").upper(), renamed))
    if notes:
        result["note"] = "；".join(notes)
    return result

def _auto_rename_note(before, dest, after_files=None):
    """统计因同名冲突被自动改名的文件数。"""
    files_before = set(before[0])
    files_after = after_files if after_files is not None else _snapshot_entries(dest)[0]
    renamed = 0
    for path in files_after:
        if path in files_before:
            continue
        folder, name = os.path.split(path)
        stem, ext = os.path.splitext(name)
        matched = re.match(rb"^(.*)_[0-9]+$", stem)
        if not matched:
            continue
        if os.path.join(folder, matched.group(1) + ext) in files_before:
            renamed += 1
    if not renamed:
        return ""
    return "已自动重命名 %d 个同名文件，原有文件保持不变" % renamed

def _raw_name_candidate(name):
    """磁盘名为非 UTF-8 字节或旧版 PUA 转义时返回原始字节名，否则 None。"""
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError:
        return name
    if any(0xEF00 <= ord(ch) <= 0xEFFF for ch in text):
        return _yz_codec.name_to_bytes(text)
    return None

def _scan_entries(root, include_raw=False, exclude=None):
    """一次遍历目录树，产出文件/目录快照与（可选）待修复的原始字节名。"""
    files, dirs, raws = {}, set(), []
    if not os.path.isdir(root):
        return files, dirs, raws
    rootb = root if isinstance(root, bytes) else os.fsencode(root)

    def _walk(dirpath):
        # os.scandir + DirEntry.stat() 免逐文件 lstat，
        # 自底向上顺序与原 os.walk(topdown=False) 一致。
        try:
            with os.scandir(dirpath) as it:
                entries = list(it)
        except OSError:
            return
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    _walk(entry.path)
            except OSError:
                continue
        for entry in entries:
            name, full = entry.name, entry.path
            try:
                is_dir = entry.is_dir()
            except OSError:
                continue
            if is_dir:
                # 符号链接目录计入 dirs（与原 os.walk 一致），但不向下递归。
                dirs.add(full)
                if include_raw and (exclude is None or full not in exclude):
                    raw = _raw_name_candidate(name)
                    if raw is not None:
                        raws.append((dirpath, name, raw))
                continue
            try:
                info = entry.stat()
            except OSError:
                continue
            files[full] = (info.st_size, info.st_mtime_ns)
            if include_raw and (exclude is None or full not in exclude):
                raw = _raw_name_candidate(name)
                if raw is not None:
                    raws.append((dirpath, name, raw))

    _walk(rootb)
    return files, dirs, raws

def _snapshot_entries(root):
    """记录目录树条目状态：文件记 (大小, mtime)，目录单独成集；键为字节路径。"""
    files, dirs, _raws = _scan_entries(root)
    return files, dirs

def _member_relpaths(names, prefix="", codec=""):
    """把归档成员名转成相对最终目录的字节路径集合 (文件, 目录祖先)，兼容原始字节名与修复后的名称。"""
    pref = prefix.encode("utf-8", "surrogateescape").strip(b"/") if prefix else b""
    pref = pref + b"/" if pref else b""
    files = set()
    for name in names or ():
        if not name:
            continue
        variants = [name, _yz_codec.pua_escape(name)]
        if codec:
            variants.append(_yz_codec.fix_name(name, codec))
        for v in variants:
            raw = _yz_codec.name_to_bytes(_yz_codec.pua_escape(v))
            raw = raw.replace(b"\\", b"/")
            while raw.startswith(b"./"):
                raw = raw[2:]
            parts = [p for p in raw.split(b"/") if p not in (b"", b".")]
            if not parts or any(p == b".." for p in parts):
                continue
            raw = b"/".join(parts)
            if pref:
                if raw == pref[:-1]:
                    continue
                if not raw.startswith(pref):
                    continue
                raw = raw[len(pref):]
            if raw:
                files.add(raw)
    dirs = set()
    for raw in files:
        parts = raw.split(b"/")
        for i in range(1, len(parts)):
            dirs.add(b"/".join(parts[:i]))
    return files, dirs

def _set_cleanup_allowed(job, names, prefix="", codec=""):
    """收紧失败清理范围：最终目录只允许删本次归档成员对应的新增路径；暂存目录仍整棵清理。"""
    item = job.get("_partial_cleanup")
    if not item or item[4] is None:
        return
    if names is None:
        # 列不出成员时无法判断归属，退回旧的差集清理，避免留下半成品。
        _yz_core._job_update(job, _partial_cleanup=item[:4] + (None,))
        return
    allowed = _member_relpaths(names, prefix, codec)
    _yz_core._job_update(job, _partial_cleanup=item[:4] + (allowed,))

def _cleanup_file_allowed(rel, allowed_files):
    """允许本体成员名，或 7-Zip 自动重命名产生的「名字_N」变体。"""
    if rel in allowed_files:
        return True
    folder, sep, name = rel.rpartition(b"/")
    stem, ext = os.path.splitext(name)
    m = re.match(rb"^(.*)_[0-9]+$", stem)
    if not m:
        return False
    return (folder + sep if sep else b"") + m.group(1) + ext in allowed_files

def _drop_new_outputs(dest, before_files, before_dirs, dest_existed, allowed=None, job=None):
    """失败/取消时只删本次新增的文件与空目录，解压前已有的一切保留；覆盖模式下被写坏的原文件无法还原，仅失败路径调用。"""
    if not os.path.isdir(dest):
        return 0
    root = os.fsencode(dest)
    root_key = root.rstrip(b"/")
    removed = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for name in filenames:
            p = os.path.join(dirpath, name)
            if p in before_files:
                continue
            if allowed is not None:
                rel = p[len(root_key) + 1:] if p.startswith(root_key + b"/") else name
                if not _cleanup_file_allowed(rel, allowed[0]):
                    continue
            try:
                os.unlink(p)
                removed += 1
            except OSError:
                pass
        for name in dirnames:
            p = os.path.join(dirpath, name)
            if p in before_dirs:
                continue
            if allowed is not None:
                rel = p[len(root_key) + 1:] if p.startswith(root_key + b"/") else name
                if rel not in allowed[1]:
                    continue
            try:
                os.rmdir(p)
            except OSError:
                pass
    if not dest_existed:
        try:
            os.rmdir(root)
        except OSError:
            pass
    if removed and job is not None:
        try:
            _yz_core._job_log(job, "解压失败，已清理本次新增的 %d 个未完成文件" % removed)
        except Exception:
            pass
    return removed


def _run_partial_cleanup(job):
    """任务失败时丢弃暂存目录（整棵删除，目标目录从未被触碰）；兼容旧登记快照清理。"""
    _discard_job_stage(job)
    item = job.pop("_partial_cleanup", None)
    if not item:
        return
    try:
        _drop_new_outputs(*item, job=job)
    except Exception:
        pass


def _reported_files(out):
    """取 7-Zip 自己统计的「Files: N」，没有该行时返回 None。"""
    found = re.findall(r"^\s*Files:\s*(\d+)\s*$", out or "", re.M)
    return int(found[-1]) if found else None

def _inspect_7z_errors(out):
    """解析 7-Zip 错误输出，区分数据损坏与密码错误；加密文件解密后 CRC 不过会同时出现 data error 与 wrong password，此时是数据坏不能弹密码框；返回各标志、失败成员名与坏文件数。"""
    text = out or ""
    lowered = text.lower()
    # 只有明确的数据错误文案才算损坏；"sub items errors"/"archives with errors" 是汇总行，密码错与损坏都会出现，据此判定会把真密码错误当损坏。
    data_error = ("data error" in lowered or "crc failed" in lowered)
    has_pw_hint = any(hint in lowered for hint in (
        "wrong password", "enter password", "cannot open encrypted archive",
        "password is incorrect", "password required"))
    # "Data Error in encrypted file. Wrong password?" 是「密码已解开但解密后 CRC 失败」即数据坏；只有无数据错误文案时的密码提示才是真密码错。
    wrong_password = has_pw_hint and not data_error
    no_space = ("no space left" in lowered or "not enough space" in lowered
                or "there is not enough space" in lowered)
    not_archive = "is not archive" in lowered
    # "ERROR: ... Wrong password? : 943.mp4" → 取冒号后的成员名。
    failed = []
    for line in text.splitlines():
        if ("data error" in line.lower() or "crc failed" in line.lower()) and " : " in line:
            name = line.rsplit(" : ", 1)[-1].strip()
            if name:
                failed.append(name)
    count = len(failed)
    if not count:
        m = re.search(r"sub items errors:\s*(\d+)", lowered)
        count = int(m.group(1)) if m else 0
    return {"data_error": data_error, "wrong_password": wrong_password,
            "has_pw_hint": has_pw_hint, "no_space": no_space, "not_archive": not_archive,
            "failed": failed, "count": count}


def _successful_files(dest, failed_names):
    failed = {os.path.normpath(name) for name in failed_names}
    return sum(os.path.relpath(os.fsdecode(p), os.fsdecode(dest)) not in failed
               for p in _snapshot_entries(dest)[0])


def _count_new_files(dest, before):
    """统计相对快照 before 本次实际写出/变化的文件数。"""
    files_before = before[0]
    files_after = _snapshot_entries(dest)[0]
    return sum(1 for path, state in files_after.items()
               if files_before.get(path) != state)


def _already_present(dest, members, codec=""):
    """统计选中成员中解压前已存在的数量：「-aos 跳过」与「成员名对不上」都只输出 No files to process，靠它区分；成员名可能是修复名或原始字节，几种写法都试。"""
    hit = 0
    base_real = os.path.realpath(dest)  # 所有成员共用，避免逐候选重复 realpath(dest)
    for name in members or []:
        candidates = [name, _yz_codec.pua_escape(name), _yz_codec.fix_name(name, codec)]
        found = False
        seen = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            try:
                target = _yz_pathutil.safe_join(dest, cand, base_real)
            except (ValueError, OSError):
                continue
            if os.path.exists(target):
                found = True
                break
        if found:
            hit += 1
    return hit

def _written_stats(out, dest, before, overwrite, members=None, already=0, archive_files=None,
                   after_state=None):
    """核对是否真写出内容，返回 (文件数, 提示语)：没写出时 7-Zip 也返回 0，故按目录变化核对；archive_files 传入后可精确算被跳过的同名冲突数。"""
    files_before, dirs_before = before
    files_after, dirs_after = after_state if after_state is not None else _snapshot_entries(dest)
    # 新增或 (大小, mtime) 变化的才算本次写出。
    written = sum(1 for path, state in files_after.items()
                  if files_before.get(path) != state)
    new_dirs = len(dirs_after - dirs_before)
    if written:
        # 归档文件数 - 实际写入数 = 被 -aos 跳过的冲突数（部分冲突时也要提示）。
        skipped = (archive_files - written) if archive_files is not None else 0
        if skipped > 0:
            return written, "有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped
        return written, ""
    reported = _reported_files(out)
    # 跳过时只有 Files: 0，无匹配项则是 No files to process，据此区分「跳过」与「根本没解出东西」。
    no_match = "no files to process" in (out or "").lower()
    if overwrite and reported:
        # 覆盖会还原 mtime，磁盘比对无效，以 7-Zip 统计为准。
        return reported, ""
    if overwrite and reported is None and "everything is ok" in (out or "").lower():
        # 少数条目不打 Files 行，数量未知时不谎报 0。
        return None, "7-Zip 未报告文件数量"
    if members:
        # 成员本就在目录里则全跳过属正常，否则是名字没对上。
        if not overwrite and already >= len(members):
            return 0, "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」"
        raise RuntimeError(
            "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
    if new_dirs:
        return 0, "解压完成，但压缩包内只有空文件夹，没有文件"
    if not overwrite and reported is not None and not no_match and files_before:
        return 0, "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」"
    raise RuntimeError(
        "解压失败：没有解出任何文件。若目标目录里已有同名文件，请勾选「覆盖已存在文件」"
        "或「自动重命名」后重试；若压缩包为空或已损坏，请检查文件是否完整。")

def _raw_name_entries(root, exclude=None):
    """生成 (目录, 磁盘名, 原始字节名)；兼容 7-Zip 26.x 直接透传与旧版 PUA 两种写法。"""
    for dirpath, dirnames, filenames in os.walk(root.encode(), topdown=False):
        for name in list(dirnames) + list(filenames):
            if exclude and os.path.join(dirpath, name) in exclude:
                continue
            try:
                text = name.decode("utf-8")
            except UnicodeDecodeError:
                yield dirpath, name, name          # 原始字节（26.x）
                continue
            if any(0xEF00 <= ord(ch) <= 0xEFFF for ch in text):
                yield dirpath, name, _yz_codec.name_to_bytes(text)  # PUA 转义（旧版本）

def repair_extracted_names(dest, codec="", existing=None, raw_entries=None):
    """把 7-Zip 写出的原始字节名解码后重命名；只处理本次解压新增的文件。"""
    found = list(raw_entries) if raw_entries is not None else list(_raw_name_entries(dest, existing))
    if not found:
        return 0, ""

    if not codec or codec.lower() in ("utf-8", "utf8", "auto"):
        best, _ = _yz_codec.score_codepages([name for _d, _disk, name in found])
        if not best:
            return 0, ""
        codec = best

    renamed = 0
    for dirpath, disk_name, name in found:
        try:
            text = name.decode(codec)
        except UnicodeDecodeError:
            continue
        src = os.path.join(dirpath, disk_name)
        # 即使归档中存储了斜杠或 ".."，也不要越出 dest。
        if "/" in text or text in (".", ".."):
            continue
        target = os.path.join(dirpath, text.encode("utf-8"))
        if os.path.exists(target):
            continue
        try:
            os.rename(src, target)
            renamed += 1
        except OSError:
            continue
    return renamed, codec

def member_filters(members, codec=""):
    """把界面上的成员名还原成归档里存储的原始字节，供 7-Zip 按字节匹配。"""
    out = []
    for m in members:
        if not isinstance(m, str):
            m = str(m)
        raw = None
        if _yz_codec.has_raw_bytes(m):
            raw = _yz_codec.name_to_bytes(m)
        elif codec and _yz_codec.is_legacy_encoding(codec):
            try:
                raw = m.encode(codec)
            except (UnicodeEncodeError, LookupError):
                raw = None
        if raw is None:
            out.append(m)
        else:
            out.append(raw)
    return out

def _retry_aou_if_skipped(args, job, dest, archive_files,
                          overwrite, auto_rename, members, out, stdin_data=None, stage=None):
    """-aos 无产出时改用 -aou 重试一次（仅未开覆盖/自动重命名、整包解压时）。"""
    if (overwrite or auto_rename or members or not archive_files
            or "-aos" not in args):
        return out, auto_rename
    files_after, dirs_after = (stage[0], stage[1]) if stage is not None else _snapshot_entries(dest)
    if files_after or dirs_after:
        return out, auto_rename
    retry_args = ["-aou" if a == "-aos" else a for a in args]
    _yz_core._job_log(job, "归档内有文件但常规解压未解出，已自动改用重命名方式重试")
    try:
        rc2, out2 = _yz_runner.run7z(retry_args, job=job, stdin_data=stdin_data)
    except RuntimeError:
        return out, auto_rename
    if rc2 != 0:
        return out, auto_rename
    return out2, True


def _archive_stem(path):
    """压缩包去掉复合后缀后的名字，用作「包名文件夹」的默认名。"""
    base = os.path.basename(path)
    # 分卷首卷（x.7z.001）按逻辑包名取，不把 .001 当扩展名。
    if re.match(r"^.+\.\d{1,3}$", base):
        base = base.rsplit(".", 1)[0]
    lowered = base.lower()
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst",
                   ".tgz", ".tbz2", ".txz"):
        if lowered.endswith(suffix):
            return base[: -len(suffix)] or "extracted"
    stem = os.path.splitext(base)[0]
    return stem or "extracted"


def _unique_folder_from(number, path, job):
    """从指定序号起认领 X_N（并发安全），用于原目录已存在时的整套换名。"""
    parent, name = os.path.split(path)
    while True:
        candidate = os.path.join(parent, "%s_%d" % (name, number))
        if _claim_extract_name(candidate, job):
            return candidate
        number += 1


def _claim_extract_name(path, job, reuse=False):
    """在锁内认领输出目录名；被占用或已存在则失败，结束时统一释放。"""
    key = os.path.realpath(path)
    with _yz_core.OUTPUT_NAME_LOCK:
        if key in _yz_archive._CLAIMED_OUTPUTS:
            return False
        if os.path.lexists(path) and not (reuse and os.path.isdir(path)):
            return False
        _yz_archive._CLAIMED_OUTPUTS.add(key)
        if job is not None and not job.get("_claim"):
            job["_claim"] = key
        return True


def _entry_is_folder(entry):
    value = entry.get("Folder")
    if isinstance(value, str):
        return value.strip().lower() in ("+", "true", "yes", "1")
    return bool(value)


def _top_folders(entries):
    """判断归档顶层布局。返回 (root, True) 表示只有一个顶层文件夹。"""
    roots = {}
    for entry in entries or []:
        norm = _yz_listing._normalize_member_path(entry.get("Path") or "")
        norm = norm.replace(os.sep, "/").strip("/")
        if not norm:
            continue
        segment = norm.split("/")[0]
        if segment in (".", ".."):
            return "", False
        slot = roots.setdefault(segment, {"dir_entry": False, "loose_file": False})
        if norm == segment:
            if _entry_is_folder(entry):
                slot["dir_entry"] = True
            else:
                slot["loose_file"] = True
        else:
            slot["dir_entry"] = True
    if len(roots) != 1:
        return "", False
    name, slot = next(iter(roots.items()))
    # 顶层出现松散文件即视为松散布局，改用包名文件夹包起来。
    if slot["loose_file"] or not slot["dir_entry"]:
        return "", False
    return name, True


def _occupied_target_plan(target, job):
    """目标名被占时：找已存在的 X_N 复用，否则用 X_1 暂存落位并原子认领。"""
    parent, name = os.path.split(target)
    number = 1
    while True:
        candidate = os.path.join(parent, "%s_%d" % (name, number))
        if os.path.isdir(candidate) and not os.path.islink(candidate):
            return candidate, False
        if not os.path.lexists(candidate):
            if _claim_extract_name(candidate, job):
                return candidate, True
        number += 1


def _smart_layout(path, params, container, entries, job):
    """算解压布局：写入目录、最终目录、是否需暂存后整文件夹改名。"""
    stem = _archive_stem(path)
    auto_rename = bool(params.get("autoRename"))
    root, single = _top_folders(entries)
    # 原始字节名无法可靠地在磁盘上比对存在性，退回包名文件夹更稳妥。
    single = single and not _yz_codec.has_raw_bytes(root)
    note = ""
    staging = False
    if single:
        target = os.path.join(container, root)
        if os.path.isdir(target) and not os.path.islink(target):
            if auto_rename:
                # 目标已存在且要整套换名：从 X_1 起认领一个没人用的名字。
                final = _unique_folder_from(1, target, job)
                note = "目标文件夹已存在，整套内容已另存为「%s」" % os.path.basename(final)
                staging = True
            else:
                final = target
        elif os.path.lexists(target):
            final, staging = _occupied_target_plan(target, job)
            note = "目标位置被同名文件或符号链接占用，整套内容已另存为「%s」" % os.path.basename(final)
        else:
            final = target
    else:
        final = os.path.join(container, stem)
        if os.path.isdir(final) and not os.path.islink(final) and auto_rename:
            final = _unique_folder_from(1, final, job)
            note = "目标文件夹已存在，整套内容已另存为「%s」" % os.path.basename(final)
        elif os.path.lexists(final) and (os.path.islink(final) or not os.path.isdir(final)):
            final, _ = _occupied_target_plan(final, job)
            note = "目标位置被同名文件或符号链接占用，整套内容已另存为「%s」" % os.path.basename(final)
    # 未走任何认领分支（原目录可直接写）时也要占住最终名，防止并发任务同时写入。
    if job is not None and not job.get("_claim"):
        if not _claim_extract_name(final, job, reuse=not auto_rename):
            if not auto_rename:
                raise ValueError("目标文件夹正在被其他任务使用，请稍后重试或开启自动重命名")
            final = _unique_folder_from(1, final, job)
            staging = single
            note = "目标文件夹已被占用，整套内容已另存为「%s」" % os.path.basename(final)
    return {
        "container": container,
        "root": root if single else stem,
        "single": single,
        "final": final,
        "staging": staging,
        "note": note,
    }


def _smart_entries(path, params, job):
    """取顶层布局所需成员表；分卷必要时提前合并并复用。"""
    zpath = path
    pwd_arg = _yz_settings.sevenz_password_arg(params.get("password") or "",
                                  params.get("passwordEncoding") or "")
    if _yz_splitstream.split_volume_parts(path) and not _yz_format.is_zip(path):
        merged = job.get("_smart_merged_path")
        if merged and os.path.exists(merged):
            zpath = merged
        elif _yz_listing._split_direct_ok(path, job, pwd_arg):
            zpath = path
        else:
            _yz_core._job_update(job, stage="正在合并分卷")
            zpath = _yz_splitstream.materialize_split_archive(path, job, preferred_dir=None)
            _yz_core._job_update(job, _smart_merged_path=zpath)
    try:
        listing = do_list(job, {
            "path": zpath,
            "password": params.get("password") or "",
            "passwordEncoding": params.get("passwordEncoding") or "",
            "codepage": params.get("codepage") or "",
            "uid": params.get("uid"),
        })
    except _yz_http_helpers.PasswordRequired:
        # 密码不对/缺密码时布局未知：交给解压阶段报准确错误，避免把「列目录失败」的文案泄漏给用户。
        return None, zpath
    except SizeConfirmRequired:
        raise
    except Exception:
        # 列不出（损坏/暂时不支持等）时不阻断：按旧布局走，真正解压时再报错。
        return None, zpath
    # 文件名可见的加密 7z 也要在创建输出目录之前进入密码流程。
    if not pwd_arg and not params.get("members") and _yz_settings._encrypted_7z_member(listing):
        raise _yz_http_helpers.PasswordRequired("该压缩包的文件内容已加密，请输入密码")
    return listing.get("entries") or [], zpath


def _reset_failed_attempt(job):
    """放弃一次失败的解压尝试：清理新增残留、释放目录认领与任务瞬态字段。"""
    _run_partial_cleanup(job)
    job.pop("_smart_note", None)
    job.pop("_last_new_files", None)


def _prompt_nested_password(job, path, reason=""):
    """阻塞等待前端提交内层包密码，返回 {action:"ok"|"skip", ...}。

    任务取消时抛 RuntimeError("任务已取消")；前端点取消/跳过时返回 action=skip。
    """
    name = os.path.basename(path)
    if reason:
        msg = "「%s」%s，取消将保留该包。" % (name, reason)
    else:
        msg = "内层压缩包「%s」需要密码；点「取消」将跳过该包并保留原文件。" % name
    wait = {"event": threading.Event(), "promptId": uuid.uuid4().hex[:8],
            "path": path, "name": name, "message": msg, "result": None}
    with _yz_core.JOBS_LOCK:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        job["_pwd_wait"] = wait
    _yz_core._job_update(job, stage="等待输入压缩包密码：%s" % name)
    _yz_core._job_log(job, "压缩包需要密码，等待输入：%s" % name)
    try:
        while True:
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            if wait["event"].wait(0.5):
                break
        return wait.get("result") or {"action": "skip"}
    finally:
        with _yz_core.JOBS_LOCK:
            if job.get("_pwd_wait") is wait:
                job.pop("_pwd_wait", None)


def _extract_once(job, params):
    """每次尝试独立管理输出目录认领和失败清理，嵌套任务也走相同路径。"""
    try:
        result = _do_extract_impl(job, params)
        expected = job.get("_expected_files", 0)
        if result and expected and (job.get("_short_stage") or
                                    result.get("files", 0) + result.get("skipped", 0) < expected):
            result["partial"] = True
            result["note"] = (result.get("note", "") + " 成员路径或数量不符，已保留压缩包").strip()
    except _yz_http_helpers.PasswordRequired:
        # 密码错时 7-Zip 会先按成员建出 0 字节空文件再报错，必须按快照清掉；其余失败统一走 _reset_failed_attempt。
        _run_partial_cleanup(job)
        job.pop("_partial_cleanup", None)
        job.pop("_smart_note", None)
        raise
    except SizeConfirmRequired:
        # 体积确认发生在写盘前，目录无需扫描。
        _run_partial_cleanup(job)
        raise
    except BaseException:
        _reset_failed_attempt(job)
        raise
    finally:
        # 目录认领名在布局阶段占用、结束即释放（此时目录已落盘，靠 os.path.exists 保护）；worker 的 finally 也会释放，二者幂等。
        job.pop("_short_stage", None)
        job.pop("_expected_files", None)
        job.pop("_expected_paths", None)
        _yz_archive._release_claim(job.pop("_claim", None))
        _yz_acl._release_space(job)
    job.pop("_partial_cleanup", None)
    note = job.pop("_smart_note", "")
    if note:
        result["note"] = note if not result.get("note") else note + "；" + result["note"]
    return result, params, job.pop("_last_new_files", [])


def _extract_attempt_trial(job, params, path, uid, cand, settings=None):
    """只跳过明确错误的密码，磁盘、权限、体积等异常原样上报。"""
    if not _yz_settings.supported_candidate(path, cand):
        job["_unsupported_pwd"] = True
        return None
    if _yz_settings.candidate_password_ok(job, path, cand, uid, settings=settings) is False:
        return None
    try:
        return _extract_once(job, _yz_settings._candidate_params(params, cand))
    except _yz_http_helpers.PasswordRequired:
        return None


def _set_task_password(job, password, encoding, source):
    """记录任务级「当前输入」密码（仅内存瞬态，任务结束由 do_extract 清理）。"""
    job["_task_password"] = password or ""
    job["_task_passwordEncoding"] = _yz_settings._normalize_password_encoding(encoding)
    job["_task_passwordSource"] = source


def _task_password_candidate(job):
    """任务级当前输入候选：初始来自顶层请求密码，内层弹窗成功后更新供同级/更深层复用。"""
    pwd = job.get("_task_password") or ""
    if not pwd:
        return None
    return {"password": pwd,
            "encoding": job.get("_task_passwordEncoding") or "utf-8",
            "source": job.get("_task_passwordSource") or "input"}


def _extract_with_auto_password(job, params, settings, nested=False):
    """执行一次解压；密码缺失/错误时按设置自动尝试候选密码。

    顶层：先初始密码 -> 自动尝试密码库/当前输入 -> 仍失败抛 PasswordRequired 由前端弹窗。
    内层包（nested=True）：先初始外层密码 -> 任务当前输入（关闭开关也试一次）-> 自动候选（含密码库）-> 全部失败后阻塞等待前端输入密码（可跳过该包）。
    返回 (result, effective_params, new_files)。
    """
    if not nested:
        _set_task_password(job, params.get("password"),
                           params.get("passwordEncoding"), "input")
    try:
        got = _extract_once(job, params)
        if not nested:
            _yz_settings.remember_verified_password(params.get("uid"), params.get("path"),
                                       params.get("password"), params.get("passwordEncoding"),
                                       settings=settings, job=job)
        if (params.get("password") and job.get("_encrypted_input") and not got[0].get("partial")
                and got[0].get("files") and not got[0].get("skipped")):
            _yz_batch._verified_hit(job, params.get("uid"), {"password": params["password"],
                          "encoding": params.get("passwordEncoding") or "utf-8"}, settings)
        return got
    except _yz_http_helpers.PasswordRequired as first_exc:
        auto_on = _yz_settings.auto_password_enabled(settings)
        if not auto_on and not nested and not job.get("_retry_nested"):
            raise
        try:
            path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
        except Exception:
            raise first_exc from None
        uid = params.get("uid")
        batch = _yz_batch._batch_session(job, uid, settings)
        return _retry_extract_password(job, params, settings, nested, path, uid, first_exc, batch)


def _retry_extract_password(job, params, settings, nested, path, uid, first_exc, batch):
    auto_on = _yz_settings.auto_password_enabled(settings)
    candidates = _yz_settings._retry_passwords(uid, path, params, settings,
                                  extra=_task_password_candidate(job), job=job)
    if candidates:
        if auto_on:
            _yz_core._job_log(job, ("内层包" if nested else "") +
                     "密码不可用，开始自动尝试密码候选（共 %d 个）" % len(candidates))
        else:
            _yz_core._job_log(job, "内层包密码与已试密码不同，尝试一次任务当前输入密码")
    tried = set()
    while True:
        for idx, cand in enumerate(candidates):
            tried.add(_yz_settings.candidate_raw(cand))
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            _yz_core._job_update(job, stage="正在尝试候选密码（%d/%d）" % (idx + 1, len(candidates)))
            got = _extract_attempt_trial(job, params, path, uid, cand, settings=settings)
            if got is None:
                continue
            result, trial, new_files = got
            if result.get("partial") or result.get("skipped") or not result.get("files"):
                return got
            _yz_settings.auto_password_cache_put(uid, path, cand, settings=settings, job=job)
            _yz_batch._verified_hit(job, uid, cand, settings)
            label = _yz_settings.auto_password_source_label(cand["source"], uid=uid,
                                               password=cand.get("password"),
                                               encoding=cand.get("encoding"))
            enc_label = "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand.get("encoding")
            _yz_core._job_update(job, stage="已自动匹配密码")
            _yz_core._job_log(job, ("内层包" if nested else "") + "已自动匹配密码（来源：%s%s）" % (
                label, ("，编码：" + enc_label) if enc_label else ""))
            result["autoPassword"] = {"used": True, "source": label,
                                      "encoding": enc_label}
            return result, trial, new_files
        if batch is None:
            return _ask_extract_password(job, params, settings, nested, path, uid, first_exc, batch, tried)
        # 普通候选可并行验证，只对用户询问及首次验证加锁。
        with _yz_batch._password_turn(job, batch) as release:
            candidates = [c for c in _yz_batch._batch_candidates(job, uid, settings) if _yz_settings.candidate_raw(c) not in tried]
            if not candidates or len(tried) >= _yz_settings.MAX_PASSWORD_CANDIDATES:
                return _ask_extract_password(job, params, settings, nested, path, uid, first_exc, batch, tried, release)


def _ask_extract_password(job, params, settings, nested, path, uid, first_exc, batch, candidates, release=None):
    auto_on = _yz_settings.auto_password_enabled(settings)
    if not nested and batch is None and not job.get("_retry_nested"):
        if job.pop("_unsupported_pwd", False):
            raise _yz_http_helpers.PasswordRequired("没有匹配的密码，已跳过含换行的候选密码")
        raise first_exc

    # 内层包：所有自动尝试失败后，才弹窗等待用户输入（可取消跳过该包）。
    if candidates:
        reason = "密码自动尝试未成功" if auto_on else "密码不正确，请重新输入"
    else:
        reason = "该内层包已加密"
    while True:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        if not nested and reason == "该内层包已加密":
            reason = "请输入正确的密码"
        with _yz_jobs._yield_slot(job):
            answer = _prompt_nested_password(job, path, reason)
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        if (answer.get("action") or "skip") != "ok":
            if not nested:
                raise RuntimeError("已跳过密码输入，保留压缩包")
            raise _yz_settings.NestedPasswordSkipped("用户跳过内层包密码输入")
        pwd = answer.get("password") or ""
        enc = (answer.get("passwordEncoding") or "").strip() or "utf-8"
        cand = {"password": pwd, "encoding": enc, "source": "manual"}
        if not _yz_settings.supported_candidate(path, cand):
            reason = "此格式无法使用含换行的密码，请更换密码"
            continue
        if release:
            verdict = _yz_settings.candidate_password_ok(job, path, cand, uid, settings=settings)
            if verdict is False:
                reason = "密码或编码不正确，请重新输入"
                continue
            if verdict is True:
                # 仅共享验证通过的候选。正式解压不再阻塞同批的后续询问。
                _yz_batch._share_password(batch, cand)
                release()
                try:
                    got = _extract_once(job, _yz_settings._candidate_params(params, cand))
                except _yz_http_helpers.PasswordRequired as exc:
                    return _retry_extract_password(job, params, settings, nested, path, uid, exc, batch)
            else:
                got = _extract_attempt_trial(job, params, path, uid, cand, settings=settings)
        else:
            got = _extract_attempt_trial(job, params, path, uid, cand, settings=settings)
        if got is not None:
            result, trial, new_files = got
            if result.get("partial") or result.get("skipped") or not result.get("files"):
                return got
            _yz_settings.auto_password_cache_put(uid, path, cand, settings=settings, job=job)
            _yz_batch._verified_hit(job, uid, cand, settings)
            _set_task_password(job, pwd, enc, "manual")
            enc_label = "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand.get("encoding")
            _yz_core._job_update(job, stage="已匹配内层包密码" if nested else "已匹配压缩包密码")
            _yz_core._job_log(job, "压缩包已用手动密码解开（手动输入%s）" % (
                ("，编码：" + enc_label) if enc_label else ""))
            result["autoPassword"] = {"used": True, "source": "手动输入",
                                      "encoding": enc_label}
            return result, trial, new_files
        reason = "密码或编码不正确，请重新输入"


def do_extract(job, params):
    """解压入口：自动密码、失败清理与可选嵌套/清理/删原包后处理。"""
    job.setdefault("uid", params.get("uid"))
    # 任务提交时固定设置快照，之后修改设置页或不影响已提交任务及其内层处理。
    snapshot = job.get("_settings_snapshot")
    settings = dict(snapshot) if isinstance(snapshot, dict) else _yz_settings.get_settings(params.get("uid"))
    if params.get("_selection_identity") and params["_selection_identity"] != _yz_listing.selection_identity(params["path"]):
        raise ValueError("归档已变化，请重新打开")
    options = params.get("options")
    if isinstance(options, dict):
        for key in ("recursiveExtract", "cleanupNested", "detectHiddenArchives", "keepHiddenCarriers",
                    "recursiveDepth", "recursiveLimit", "nestedBudgetMiB", "protectResources", "pairVolumes"):
            if key in options:
                settings[key] = _yz_settings._coerce_setting(key, options[key])
        # 本次保留原包可双向覆盖全局删除设置：未传时沿用设置，明确传布尔值时以本次为准。
        if isinstance(options.get("keepOriginal"), bool):
            settings["deleteOriginal"] = not options["keepOriginal"]
    if job.get("_retry_nested"):
        settings["deleteOriginal"] = False
        if job.get("_retry_identity"):
            _yz_nested._validate_retry_file(job["_retry_identity"], params["uid"])
    if params.get("_download"):
        from .downloads import verify_download
        identity = verify_download(params["path"], params["dest"], params["uid"],
                                   params.get("_downloadSize"), settings.get("deleteOriginal"))
        if identity != params.get("_selection_identity"):
            raise ValueError("下载文件已变化，请手动检查")
    if settings.get("recursiveExtract") and settings.get("nestedBudgetMiB"):
        job["_budget"] = settings["nestedBudgetMiB"] * 1024 ** 2
        job["_expanded"] = 0
    original = _yz_nested._original_identity(params.get("path")) if settings.get("deleteOriginal") else None
    if original and not params.get("members") and not params.get("_nested"):
        if os.path.islink(params["path"]) or not _yz_acl.may_remove_original(original[0], params.get("uid")):
            raise ValueError("没有原包写入、删除或所在目录写入权限，请选择「本次保留原包」并重试")
    try:
        result, eff_params, new_files = _extract_with_auto_password(job, params, settings)
        if result and not params.get("_nested"):
            _yz_nested._apply_post_extract_options(job, eff_params, result, new_files, settings, original)
            if "_budget" in job:
                result["expandedBytes"] = job["_expanded"]
        return result
    finally:
        for _key in ("_task_password", "_task_passwordEncoding", "_task_passwordSource",
                     "_pwd_cache", "_volume_ids", "_encrypted_input", "_split_direct_cache", "_after_snapshot"):
            job.pop(_key, None)


def _zip_has_aes_entries(path):
    """ZIP 是否含 WinZip AES 加密成员（compress_type=99 且加密标志置位）。"""
    try:
        with _yz_splitstream.zip_open(path) as zf:
            return any(zi.compress_type == 99 and (zi.flag_bits & 1) for zi in zf.infolist())
    except Exception:
        return False


def _extract_context(job, params):
    path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
    uid = params.get("uid")
    if _yz_acl.acl_denied(path, uid):
        raise ValueError("当前用户没有读取该压缩包的权限")
    archive_fmt, from_suffix = _archive_format_or_raise(path)
    mismatch = _yz_splitstream.detect_mislabeled(path)
    if mismatch:
        raise ValueError(mismatch)
    # 自解压包按内层格式直读，避免把 EXE 外壳当成归档。
    zpath, forced_type = _yz_splitstream.sfx_archive_path(path, job)
    # 后缀兜底时强制按该类型解压，失败明确报错。
    if not forced_type and from_suffix:
        forced_type = _yz_format.sevenz_type_for(archive_fmt)

    dest_arg = (params.get("dest") or "").strip()
    if dest_arg:
        container = _yz_pathutil.safe_path(dest_arg)
    else:
        container = _yz_pathutil.safe_path(os.path.dirname(path) or ".")
    # 容器被同名文件占用时明确报错；智能解压只重命名文件夹，不改输出位置。
    if os.path.exists(container) and not os.path.isdir(container):
        raise ValueError("输出位置被同名文件占用：%s" % container)
    # acl_denied 的 write 模式内部会上溯到最近存在的目录，容器可能尚未创建。
    if _yz_acl.acl_denied(container, uid, "write"):
        raise ValueError("当前用户没有写入目标目录的权限")

    password = params.get("password") or ""
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    # 缓存键和体积检查使用同一份密码字节。
    pwd_arg = _yz_settings.sevenz_password_arg(password, pwd_encoding)
    # 智能解压：容器只代表「解压到哪一层」，最终文件夹由归档顶层布局决定。
    # 分卷大包：合并前先用首卷列目录做一次体积检查，超限立刻弹确认，
    # 避免把十几 GB 分卷拼完（耗时很久）才提示超限。
    # 已确认的任务跳过（用户点继续后的重跑），避免重复弹框。
    if not bool(params.get("sizeConfirmed")):
        _yz_core._job_update(job, stage="正在检查压缩包")
        _yz_listing._premerge_size_check(path, job, password=pwd_arg)
    layout_entries, zpath = _smart_entries(path, params, job)
    job["_encrypted_input"] = not params.get("members") and any(
        e.get("Encrypted") == "+" and not e.get("Folder") and str(e.get("Size")) != "0"
        for e in layout_entries or ())
    # 先于任何成员写入执行，递归解压与批量解压同样适用。
    job["_expected_files"] = _yz_listing.check_targets(layout_entries, params.get("members"), job)
    layout = _smart_layout(path, params, container, layout_entries, job)
    final_dest = layout["final"]
    # 最终目录必须仍落在容器（解压到哪一层）内，绝不能沿软链写到容器外。
    real_container = os.path.realpath(container)
    try:
        inside = os.path.commonpath([real_container, os.path.realpath(final_dest)]) == real_container
    except ValueError:
        inside = False
    if not inside:
        raise ValueError("目标路径超出解压目录：%s" % final_dest)
    if layout.get("note"):
        # 说明先记在任务上：暂存/整文件夹改名只在部分分支发生，但「另存为 X_1」属结果的一部分，任何分支都要带出去。
        job["_smart_note"] = layout["note"]
    # 真正写入的文件夹若已存在必须它本身可写：只校验容器会放过「容器有权限、子文件夹无单独授权」的解压（文件会绕过网关 ACL 被进程权限写进去）；新建文件夹只需容器可写。
    if os.path.isdir(final_dest) and _yz_acl.acl_denied(final_dest, uid, "write"):
        raise ValueError("当前用户没有写入目标文件夹的权限：%s" % final_dest)
    codec = params.get("codepage") or ""
    size_confirmed = bool(params.get("sizeConfirmed"))
    overwrite = bool(params.get("overwrite"))
    # 自动重命名 = 整套文件夹换名，由 _smart_layout 决定；暂存目录是空的，解压器不做逐文件改名。
    threads = _yz_core.parse_threads(params.get("threads"))
    members = params.get("members") or None
    if params.get("members") == []:
        raise ValueError("未选择解压成员")
    if members and not isinstance(members, list):
        raise ValueError("members 必须是数组")
    # 统一暂存：所有格式都先解到容器内同文件系统的隐藏目录，成功后提交合并进最终目录；
    # 失败时整棵删除，最终目录从未被半成品污染，覆盖/跳过只在提交时按 overwrite 决定。
    target_before = None  # 同名策略在暂存提交阶段执行，不扫描历史文件
    os.makedirs(container, exist_ok=True)
    dest = tempfile.mkdtemp(prefix=".yuzip-stage-", dir=container)
    _yz_vault._temp_journal_add(dest)
    job["_stage_dir"] = dest
    _yz_pathutil.recheck_path(dest)
    if layout["single"] and os.path.islink(final_dest):
        raise ValueError("目标文件夹是符号链接，已拒绝写入：%s" % final_dest)

    # 分卷直读：7-Zip 从首卷定位后续卷、Python 侧经 SplitReader 顺序读，均不拼 GB 级临时包；
    # 仅当首卷直读探测失败才回退合并（唯一兜底），临时归档放在容器里、暂存目录之外，不会被合并进结果。
    merged_for_progress = False
    if _yz_splitstream.split_volume_parts(path):
        early_merged = job.get("_smart_merged_path")
        if early_merged:
            # _smart_entries 为判断布局已经提前合并，直接复用，避免二次拷贝。
            zpath = early_merged
            merged_for_progress = True
        elif not _yz_listing._split_direct_ok(path, job, pwd_arg):
            _yz_core._job_update(job, stage="正在合并分卷")
            merged_for_progress = True
            zpath = _yz_splitstream.materialize_split_archive(path, job, preferred_dir=container)
        else:
            zpath = path
    pwd_stdin = _yz_settings.sevenz_password_stdin(password, pwd_encoding) if password else None
    return {
        "path": path, "uid": uid, "archive_fmt": archive_fmt, "from_suffix": from_suffix,
        "zpath": zpath, "forced_type": forced_type, "container": container,
        "password": password, "pwd_encoding": pwd_encoding, "pwd_arg": pwd_arg, "pwd_stdin": pwd_stdin,
        "layout": layout, "final_dest": final_dest, "target_before": target_before,
        "dest": dest, "codec": codec, "size_confirmed": size_confirmed, "overwrite": overwrite,
        "threads": threads, "members": members, "merged_for_progress": merged_for_progress,
    }


def _extract_aes_branch(job, ctx):
    dest = ctx["dest"]
    final_dest = ctx["final_dest"]
    layout = ctx["layout"]
    target_before = ctx["target_before"]
    zpath = ctx["zpath"]
    members = ctx["members"]
    overwrite = ctx["overwrite"]
    size_confirmed = ctx["size_confirmed"]
    threads = ctx["threads"]
    password = ctx["password"]
    pwd_encoding = ctx["pwd_encoding"]
    codec = ctx["codec"]
    auto_rename = False
    pwd_encoding = pwd_encoding or "utf-8"
    extract_zip_aes(
        job, zpath, dest, password, pwd_encoding, members, overwrite, codec,
        size_confirmed, threads=threads)
    written, skipped = _yz_commit._commit_stage(layout, dest, job, overwrite)
    result = {"dest": final_dest, "files": written, "skipped": skipped,
              "method": "zipfile-aes", "passwordEncoding": pwd_encoding}
    if codec and _yz_codec.is_legacy_encoding(codec):
        result["filenameEncoding"] = codec
    result = _extract_result_notes(result, before=target_before, dest=final_dest,
                                   auto_rename=auto_rename, skipped=skipped, count=written)
    return result


def _extract_codec_branch(job, ctx, codec, auto_cp):
    dest = ctx["dest"]
    final_dest = ctx["final_dest"]
    layout = ctx["layout"]
    target_before = ctx["target_before"]
    zpath = ctx["zpath"]
    members = ctx["members"]
    overwrite = ctx["overwrite"]
    size_confirmed = ctx["size_confirmed"]
    threads = ctx["threads"]
    auto_rename = False
    extract_zip_with_codec(job, zpath, dest, codec, members, overwrite,
                           size_confirmed,
                           threads=threads)
    written, skipped = _yz_commit._commit_stage(layout, dest, job, overwrite)
    result = {"dest": final_dest, "files": written, "skipped": skipped,
              "method": "zipfile-codepage",
              "filenameEncoding": codec}
    result = _extract_result_notes(result, before=target_before, dest=final_dest,
                                   auto_rename=auto_rename, skipped=skipped,
                                   count=written, auto_cp=auto_cp)
    return result


def _extract_tar_branch(job, ctx):
    dest = ctx["dest"]
    final_dest = ctx["final_dest"]
    layout = ctx["layout"]
    target_before = ctx["target_before"]
    zpath = ctx["zpath"]
    members = ctx["members"]
    overwrite = ctx["overwrite"]
    size_confirmed = ctx["size_confirmed"]
    threads = ctx["threads"]
    password = ctx["password"]
    codec = ctx["codec"]
    auto_rename = False
    # 直读分卷首卷时 zpath 是 .001、尾部为分片字节、ISIZE 无意义，传 split=True 让体积守卫跳过 gzip 尾快速否决、改用管道精确估值。
    tar_result = extract_tar_stream(job, zpath, dest, members, overwrite, threads,
                                    password, codec, None, auto_rename,
                                    size_confirmed,
                                    split=bool(_yz_splitstream.split_volume_parts(zpath)),
                                    prefix="", staged=True)
    stage_dirs = set(_scan_entries(dest)[1])
    written, skipped = _yz_commit._commit_stage(layout, dest, job, overwrite)
    result = {"dest": final_dest, "files": written,
              "method": tar_result.get("method", "7zzs-tar-stream")}
    note = ""
    if skipped:
        result["skipped"] = skipped
        note = ("有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped
                if written else
                "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」")
    elif written == 0:
        if stage_dirs:
            note = "解压完成，但压缩包内只有空文件夹，没有文件"
        elif members:
            raise RuntimeError(
                "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
        else:
            raise RuntimeError(
                "解压失败：没有解出任何文件。若目标目录里已有同名文件，请勾选「覆盖已存在文件」"
                "或「自动重命名」后重试；若压缩包为空或已损坏，请检查文件是否完整。")
    result = _extract_result_notes(result, note=note, before=target_before,
                                   dest=final_dest, auto_rename=auto_rename,
                                   renamed=tar_result.get("renamed", 0),
                                   used=tar_result.get("filenameEncoding"))
    return result


def _extract_7z_branch(job, ctx):
    dest = ctx["dest"]
    final_dest = ctx["final_dest"]
    layout = ctx["layout"]
    target_before = ctx["target_before"]
    zpath = ctx["zpath"]
    members = ctx["members"]
    overwrite = ctx["overwrite"]
    size_confirmed = ctx["size_confirmed"]
    threads = ctx["threads"]
    path = ctx["path"]
    password = ctx["password"]
    pwd_encoding = ctx["pwd_encoding"]
    codec = ctx["codec"]
    forced_type = ctx["forced_type"]
    from_suffix = ctx["from_suffix"]
    pwd_arg = ctx["pwd_arg"]
    merged_for_progress = ctx["merged_for_progress"]
    auto_rename = False
    args = ["x", "-snl", "-snh", "-bsp1", "-mmt=%d" % (threads or _auto_threads()), "-o%s" % dest]
    pwd_stdin = _yz_settings.sevenz_password_stdin(password, pwd_encoding) if password else None
    if password and pwd_stdin is None:
        raise _yz_http_helpers.PasswordRequired("此格式无法通过标准输入使用含换行的密码，请更换密码")
    if auto_rename:
        args.append("-aou")  # 同名文件另存成「名字_1」，原文件不动
    elif not overwrite:
        args.append("-aos")  # 跳过磁盘上已存在的文件
    if forced_type:
        args.insert(1, "-t%s" % forced_type)  # 强制指定真实归档类型
    # 只用一个 --：其后第一个文件名是归档本身，成员过滤器跟在后面。
    # 解压前先按 -slt 列表估算总体积并检查成员安全性，同时拿到成员列表以统计冲突。
    _yz_core._job_update(job, stage="正在检查压缩包")
    _total, entries = _yz_listing._archive_size_guard(zpath, job=job, password=pwd_arg, forced_type=forced_type,
                                          size_confirmed=size_confirmed, members=members)
    if entries:
        expected = _yz_listing.check_targets(entries, members, None if job.get("_expected_files") else job)
        if not job.get("_expected_files"):
            job["_expected_files"] = expected
    _yz_commit._check_budget(job, _total)
    _yz_acl._check_free_space(dest, _total, job=job)
    # 归档内文件总数（不含目录），用于精确计算被跳过的同名文件数。
    archive_files = sum(1 for e in entries if not e.get("Folder")) if entries else None
    if members:
        # 按成员解压时只有选中的成员会被写入，总数应以选中数为准。
        archive_files = len(members)
        args.append("-spd")  # 按字面匹配勾选项，避免 ? 和 * 误选其它内层包。
    switches, names = _yz_listing._filter_args(job, members, codec) if members else ([], [])
    args += switches + ["--", zpath] + names
    # 进入解压阶段：进度改由 -bsp1 百分比驱动，阶段文字提示用户；合并过的分卷把解压映射到 20→100，直接解压用 0→100。
    _yz_core._job_update(job, stage="正在解压", progress=20 if merged_for_progress else 0)
    rc, out = _yz_runner.run7z(args, job=job, stdin_data=pwd_stdin,
                    progress_base=20 if merged_for_progress else 0,
                    progress_span=80 if merged_for_progress else 100)
    err = _inspect_7z_errors(out)
    # 加密文件数据损坏时 7-Zip 会同时打印 "Data Error" 与 "Wrong password?"：
    # 头文件已用密码解开、好文件也已解出，属数据坏。但真密码错（头不加密）也会
    # 打出完全相同的话术，只是**一个文件都解不出**。故用「本次是否写出好文件」
    # 区分：写出>0 = 部分损坏，保留好文件；写出==0 = 仍按密码错弹框。
    # 单顶层目录直接写入容器时，容器里往往有原包和其他文件，不能算作本次产出。
    written_now = 0
    if rc and err["data_error"]:
        # ZipCrypto 的头部校验可能误中。7z 报错留下的空文件或坏文件不能算成功。
        written_now = _successful_files(dest, err["failed"])
    # 必须同时满足「7-Zip 明确点名了损坏成员」+「本次确实写出了好文件」才算部分损坏。
    # 若只报告总错误数而未列出失败成员，不能据此确认有成功的产出，
    # 避免单文件损坏包把 7-Zip 仍创建的空/坏文件误当「好文件」而静默放过。
    partial_corrupt = bool(rc and err["data_error"] and err["failed"]
                           and written_now > 0 and not err["no_space"])
    # 部分损坏已解出好文件：跳过报错分支按部分成功收尾，绝不能落到兜底 raise（否则清理会删掉已解出的好文件）。
    if rc != 0 and not partial_corrupt:
        if from_suffix and err["not_archive"] and not err["has_pw_hint"]:
            raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
        # 真密码错：含密码提示且无好文件解出（头加密在打开阶段失败无写盘；头不加密则数据错误但 0 写出）——都要弹密码框，别误报成数据损坏。
        elif err["has_pw_hint"]:
            raise _yz_http_helpers.PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
        # 纯数据损坏（无密码提示）且没解出东西。
        elif err["data_error"]:
            raise RuntimeError("解压失败：数据校验未通过，压缩包可能已损坏或被截断（%s）"
                               % os.path.basename(path))
        # 7-Zip 写盘失败：目标盘/临时盘写满时给出明确的空间提示，而不是笼统的退出码错误。
        if err["no_space"]:
            raise ExtractLimitExceeded(
                "解压失败：目标磁盘剩余空间不足（7-Zip 报告磁盘已满）。已中止，"
                "请先清理磁盘或更换输出目录后重试。")
        raise RuntimeError("解压失败（退出码 %d）。若因文件名乱码，请在列表中切换编码后重试；若因加密请填写密码。" % rc)
    # 带前缀的伪装 ZIP 在 -aos 下会被全判为已存在而零解出，改勾自动重命名(-aou) 则正常；归档列表有文件、磁盘零产出时自动用 -aou 重试一次。
    raw_stage = _scan_entries(dest, include_raw=True)
    out, auto_rename = _retry_aou_if_skipped(
        args, job, dest, archive_files, overwrite, auto_rename, members, out,
        stdin_data=pwd_stdin, stage=raw_stage)
    if auto_rename:
        raw_stage = _scan_entries(dest, include_raw=True)
    stage_dirs = set(raw_stage[1])
    renamed, used = repair_extracted_names(dest, codec, None, raw_entries=raw_stage[2])
    written, skipped = _yz_commit._commit_stage(layout, dest, job, overwrite)
    result = {"dest": final_dest, "files": written, "method": "7zzs", "output": out[-4000:]}
    note = ""
    if written == 0 and skipped == 0:
        if stage_dirs:
            note = "解压完成，但压缩包内只有空文件夹，没有文件"
        elif members:
            raise RuntimeError(
                "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
        else:
            raise RuntimeError(
                "解压失败：没有解出任何文件。若目标目录里已有同名文件，请勾选「覆盖已存在文件」"
                "或「自动重命名」后重试；若压缩包为空或已损坏，请检查文件是否完整。")
    elif skipped:
        if not partial_corrupt and not overwrite:
            result["skipped"] = skipped
        if not partial_corrupt:
            note = ("有 %d 个同名文件被跳过、原有文件保持不变；如需替换请勾选「覆盖已存在文件」" % skipped
                    if written else
                    "目标目录里已存在同名文件，已全部跳过；如需替换请勾选「覆盖已存在文件」")
    if partial_corrupt:
        failed_names = err["failed"]
        result["partial"] = True
        result["corrupted"] = failed_names
        count_text = ("%d 个文件" % err["count"]) if err["count"] else "部分文件"
        warn = "压缩包有 %s 数据损坏，已解压其余正常文件" % count_text
        if failed_names:
            warn += "；损坏文件：%s" % "、".join(failed_names[:20])
        # 走 note 参数汇入 _extract_result_notes，避免被它后面的统一装配覆盖。
        note = warn if not note else warn + "；" + note
    result = _extract_result_notes(result, note=note, before=target_before, dest=final_dest,
                                   auto_rename=auto_rename, renamed=renamed, used=used)
    return result


def _do_extract_impl(job, params):
    ctx = _extract_context(job, params)
    zpath, codec, password = ctx["zpath"], ctx["codec"], ctx["password"]
    # WinZip AES ZIP 统一走自实现（自行派生密钥，支持存储成员分块并行解密与多成员并行；
    # 7z 的 -p 固定按 UTF-8 解释密码且 AES 单成员解密不并行）。传统 ZipCrypto 仍走 7z 主路径。
    if _yz_format.is_zip(zpath) and _zip_has_aes_entries(zpath):
        return _extract_aes_branch(job, ctx)
    # 旧式代码页修复路径：仅限 ZIP，且无密码（zipfile 无法解密）。
    auto_cp = False
    if not codec and not password and zip_needs_codepage(zpath, password):
        # 未选代码页但输出乱码时猜 GBK，并告知用户。
        codec, auto_cp = "gbk", True
    if codec and _yz_format.is_zip(zpath) and not password and _yz_codec.is_legacy_encoding(codec):
        return _extract_codec_branch(job, ctx, codec, auto_cp)
    # 分卷合并后须对完整归档判断/解压 tar 流，不能用首卷 .001（只是原始字节分片）。
    if _yz_format.tar_wrapper(zpath):
        return _extract_tar_branch(job, ctx)
    return _extract_7z_branch(job, ctx)

def _drop_partial(out, created=None):
    """删掉本任务写了一半的归档与分卷；created 中的用户既有文件绝不删除。"""
    directory = os.path.dirname(out) or "."
    created = created or set()
    for name in _yz_archive._output_names(out)[1]:
        if name in created:
            continue
        _yz_vault._unlink_quiet(os.path.join(directory, name))


def do_test_archive(job, params):
    """7-Zip t 不写入解压目标。复用列表验密，完整测试仍须通过。"""
    path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
    uid = params["uid"]
    if _yz_acl.acl_denied(path, uid, "read"):
        raise ValueError("没有读取权限")
    _yz_core._job_update(job, stage="正在检查归档完整性")
    try:
        _yz_settings.auto_list_with_password(job, params)
        cand = _yz_settings.auto_password_cache_get(uid, path, _yz_settings.get_settings(uid), job) or params
        pwd_stdin = _yz_settings.sevenz_password_stdin(
            cand.get("password") or "", cand.get("encoding") or cand.get("passwordEncoding") or "")
        if pwd_stdin is None:
            if _yz_format.is_zip(path) and _zip_has_aes_entries(path):
                extract_zip_aes(job, path, None, cand["password"],
                                cand.get("encoding") or cand.get("passwordEncoding") or "utf-8",
                                size_confirmed=bool(params.get("sizeConfirmed")), verify_only=True)
                return {"note": "ZIP 完整性检测通过，未写入目标目录"}
            raise _yz_http_helpers.PasswordRequired("此格式无法通过标准输入使用含换行的密码，请更换密码")
        target, fmt = _yz_splitstream.sfx_archive_path(path, job)
        args = ["t", "-bsp1"]
        if fmt:
            args.append("-t" + fmt)
        rc, output = _yz_runner.run7z(args + ["--", target], job=job, stdin_data=pwd_stdin or None)
        if rc:
            if "password" in output.lower():
                raise _yz_http_helpers.PasswordRequired("检测需要正确密码")
            raise RuntimeError("完整性检查未通过，请检查压缩包和分卷")
        return {"note": "7-Zip 完整性检测通过，未解压到目标目录"}
    finally:
        job.pop("_pwd_cache", None)
        job.pop("_split_direct_cache", None)


def _discard_job_stage(job):
    """任务失败时丢弃本次暂存目录；最终目录从未被触碰。"""
    stage = job.pop("_stage_dir", None)
    if stage:
        try:
            _yz_commit._discard_stage(stage)
        except Exception:
            pass


def preview_overwrite(data, entries, uid):
    path = data["path"]
    container = _yz_pathutil.safe_path((data.get("dest") or "").strip() or os.path.dirname(path))
    # 预览只读查看同名目标，不要求/申请目标目录写入权限；写入权限留到点击解压时再处理。
    layout = _smart_layout(path, {"autoRename": False}, container, entries, None)
    target = layout["final"]
    _yz_pathutil.recheck_path(target)
    wanted = {_yz_listing._normalize_member_path(p) for p in data.get("members") or ()}
    _yz_listing.check_targets(entries, wanted)
    found = []
    count = checked = 0
    for row in entries:
        if _entry_is_folder(row):
            continue
        name = _yz_listing._normalize_member_path(row.get("FixedPath") or row.get("Path", ""))
        if not name or (wanted and name not in wanted):
            continue
        if checked >= 5000:
            return {"target": target, "paths": found, "count": count, "limited": True}
        dest = os.path.join(target, name.split("/", 1)[-1] if layout["single"] else name)
        if ".." in name.split("/") or os.path.commonpath([target, os.path.realpath(dest)]) != target:
            raise ValueError("目标路径异常，无法预览")
        checked += 1
        if os.path.lexists(dest):
            if _yz_acl.acl_denied(dest, uid):
                raise ValueError("没有目标文件读取权限")
            count += 1
            if len(found) < 100:
                found.append(dest)
    return {"target": target, "paths": found, "count": count, "limited": False}
