# —— 职责：解压：探测、列表、ZIP/AES/tar 解压、名称修复、智能布局 ——

import collections
import array
import ctypes
import hashlib
import hmac
import io as _io
import os
import re
import shutil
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

def _list_zip_aes_entries(path, lpassword, pwd_encoding):
    """非 UTF-8 密码的 AES ZIP：文件名头明文，可用 zipfile 直接列目录。"""
    if not (lpassword and _yz_codec.is_legacy_encoding(pwd_encoding)
            and _yz_format.is_zip(path)):
        return None
    try:
        with _yz_splitstream.zip_open(path) as zf:
            return _yz_listing._zip_listing_entries(zf)
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return None


def _list_probe_entries(job, path, archive_fmt, from_suffix, largs, pwd_arg, pwd_stdin,
                        mark, aes_entries):
    """探测成员列表：tar 走管道，其余走 7z -slt；返回 (out, rc, aes_entries, cache_key, cache_hit)。"""
    wrapper = _yz_format.tar_wrapper(path)
    if wrapper:
        mark("probe")
        # tar 列目录需整包解压，命中缓存直接复用成员列表。
        cache_key = _yz_listing._list_cache_key(path)
        cached = _yz_listing._list_cache_get(cache_key)
        if cached is not None:
            out, rc = "", 0
            aes_entries = cached
        else:
            out = _yz_listing._tar_list_pipeline(job, path)
            rc = 0
        mark("run7z")
        return out, rc, aes_entries, cache_key, cached is not None
    zpath, forced_type = _yz_splitstream.sfx_archive_path(path, job)
    if forced_type:
        largs.insert(1, "-t%s" % forced_type)  # 强制指定真实归档类型
    elif from_suffix:
        # 后缀兜底时强制 7-Zip 按该类型试，失败就明确报错。
        forced_type = _yz_format.sevenz_type_for(archive_fmt)
        if forced_type:
            largs.insert(1, "-t%s" % forced_type)
    largs += ["--", zpath]
    mark("probe")
    cache_key = _yz_listing._list_cache_key(zpath, pwd_arg, forced_type)
    cached = _yz_listing._list_cache_get(cache_key)
    if cached is not None:
        rc, out = 0, ""
        aes_entries = cached
        mark("run7z")
        return out, rc, aes_entries, cache_key, True
    # 某些构建从首卷定位后续分卷会失败，拼成完整归档再试。
    rc, out = _yz_runner.run7z(largs, job=job, capture_log=False, stdin_data=pwd_stdin)
    mark("run7z")
    if rc != 0 and _yz_splitstream._looks_like_split_failure(path, out):
        # ZIP 分卷优先内存直读，列不出才回退合并。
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
            mark("merge")
            largs[-1] = merged
            rc, out = _yz_runner.run7z(largs, job=job, capture_log=False, stdin_data=pwd_stdin)
            mark("run7z")
    return out, rc, aes_entries, cache_key, False


def _list_parse_or_raise(out, rc, from_suffix, lowered):
    """7z 输出解析失败时给出可区分的错误：后缀兜底误判 vs 需要密码/分卷不完整。"""
    parsed = _yz_listing.parse_7z_listing(out)
    if rc != 0 and not parsed:
        # 魔数与后缀都走不通时给明确的「非压缩包」提示。
        if from_suffix and "is not archive" in lowered:
            raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
        raise RuntimeError("7-Zip 无法读取压缩包（可能需要密码或分卷不完整）")
    return parsed


def _list_apply_codepage(entries, codec):
    """按所选代码页修复乱码名称（无法解码的名称以文本回传）。"""
    guessed = ""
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
    return guessed, effective


def do_list(job, params):
    # 逐阶段计时写入日志并随响应返回 timings，便于现场定位。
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
    # 7-Zip 的 -p 按原始字节传递；非 UTF-8 密码转成字节载体。
    pwd_arg = _yz_settings.sevenz_password_arg(lpassword, pwd_encoding)
    pwd_stdin = _yz_settings.sevenz_password_stdin(lpassword, pwd_encoding) if lpassword else None
    # AES ZIP 密码按指定编码派生，WinZip AES 文件名明文可列。
    aes_entries = _list_zip_aes_entries(path, lpassword, pwd_encoding)
    largs = ["l", "-slt"]
    if lpassword and pwd_stdin is None:
        raise ValueError("密码不支持包含换行符或回车，请修改密码后重试")
    out, rc, aes_entries, cache_key, cache_hit = _list_probe_entries(
        job, path, archive_fmt, from_suffix, largs, pwd_arg, pwd_stdin, _mark, aes_entries)
    lowered = (out or "").lower()
    if rc and aes_entries is None and _inspect_7z_errors(out)["has_pw_hint"]:
        raise _yz_http_helpers.PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试" if lpassword else
                               "该压缩包已加密（含文件名），需要密码才能列出内容")
    # 非 UTF-8 密码的 AES ZIP 用自研派生实测 verifier 判定。
    if (aes_entries is not None and lpassword and pwd_encoding
            and _yz_codec.is_legacy_encoding(pwd_encoding)):
        verdict = verify_aes_zip_password(job, path, lpassword, pwd_encoding)
        if verdict is False:
            raise _yz_http_helpers.PasswordRequired("密码错误（按 %s 编码派生），请确认密码和编码" % pwd_encoding)
        # verdict is None（非 AES / 无法判定）维持原状，不误伤普通包。
    if aes_entries is not None:
        entries = aes_entries
    else:
        entries = _list_parse_or_raise(out, rc, from_suffix, lowered)
    # 前端「先列表、后解压」会让同一归档在守卫/探测/列表里被列多次；此处回填缓存。
    if not cache_hit:
        _yz_listing._list_cache_put(cache_key, entries)
    _mark("parse")
    guessed, effective = _list_apply_codepage(entries, codec)
    _mark("names")
    # 耗时明细写服务端日志（毫秒），并随响应返回给前端便于现场定位。
    _tm_ms = {k: round(v * 1000, 1) for k, v in _tm.items()}
    try:
        _yz_http_helpers.log("列目录耗时 path=%s entries=%d %s" % (path, len(entries), _tm_ms))
    except Exception:
        pass
    return {
        "path": path, "entries": entries, "count": len(entries),
        # 复用本次探测的 archive_fmt，不再二次嗅探。
        "zip": archive_fmt == "zip", "format": archive_fmt, "codepage": effective,
        "guessedCodepage": guessed,
        "suggestCodepage": bool(guessed),
        "output": out[-4000:],
        "fromSuffix": from_suffix,
        "notice": ("文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % archive_fmt) if from_suffix else "",
        "timings": _tm_ms,
    }

def precheck_batch(paths, password="", password_encoding="", uid=None, codepage=""):
    """批量解压前一次性预检：逐包复用 do_list 判断缺/错密码与分卷，结果供前端只弹一次窗。"""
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
            # 与 /api/list、/api/probe 共用同一 7z 并发预算，避免批量预检绕过限制。
            with _yz_core.HEAVY_SYNC:
                _yz_settings.auto_list_with_password(job, params)
        except _yz_http_helpers.PasswordRequired as exc:
            need_pwd = True
            message = str(exc)
            if sent_password:
                wrong_pwd = True
        except Exception as exc:
            # 普通错误逐条回传不阻断预检，只回传异常类型。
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

    # 多包并行预检，线程数取 HEAVY_SYNC 槽位数。
    # 与 HEAVY_CONCURRENCY 保持一致，避免开出一批只会空等信号量的线程。
    if len(paths) > 1:
        with ThreadPoolExecutor(max_workers=min(_yz_core.HEAVY_CONCURRENCY, len(paths))) as pool:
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

def _zip_plan_from_infos(zinfos, dest, members, name_codec, job, size_confirmed):
    """已读出中央目录后的公共前置：估算体积、体积/空间守卫，返回 (need, wanted)。"""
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
    if not size_confirmed and need > _yz_core.EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(need)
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

ZIP_WORKER_MAX = 8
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

def _zip_worker_count(threads, entries):
    """ZIP 成员并发数：显式线程数受上限约束，自动取 CPU 与 4 的较小值。"""
    if entries <= 1:
        return 1
    if threads and threads > 0:
        return max(1, min(threads, ZIP_WORKER_MAX, entries))
    return max(1, min(_yz_core.cpu_count(), 4, entries))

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
    """多成员 ZIP 共用调度：线程池、同名成员串行、进度记账与异常收尾。"""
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
            if pool:
                # 同名成员必须等前一个写完，保持覆盖/跳过的先后语义。
                if target in seen_targets:
                    drain_all()
                seen_targets.add(target)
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
        workers = _zip_worker_count(threads, len(infos))
        stop = threading.Event()
        guard_lock = threading.Lock()
        local = threading.local()
        local.zf = zf
        opened, opened_lock = [], threading.Lock()

        def run_member(zi, target, name):
            current = getattr(local, "zf", None)
            if current is None:
                cm = _yz_splitstream.zip_open(path)
                current = cm.__enter__()
                local.zf = current
                with opened_lock:
                    opened.append(cm)
            _write_plain_zip_member(
                current, zi, target, overwrite, limit_state, name,
                chunk=_zip_chunk_size(zi.file_size, workers),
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

# AES S-box（仅加密方向；纯 Python 回退实现使用）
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

def _aes_decrypt_member(src_w, zi, name, target, aes, data_offset, pwbytes, encoding, chunk,
                        stop, guard_lock, limit_state, job):
    """解一个 WinZip AES 成员：派生密钥 → CTR 解密 + HMAC/CRC 校验 → 写目标；小成员走内存，大成员走临时文件。"""
    vendor, strength, actual_method = aes
    # WinZip AES：strength 1/2/3 = AES-128/192/256。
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
    ctr = _AES_CTR(key)
    hm = hmac.new(mac, digestmod=hashlib.sha1)
    dec = zlib.decompressobj(-15) if actual_method == 8 else None
    crc_calc, written = 0, 0
    remaining = data_len
    # ≤4 MiB 成员内存解完校验后一次写入；大成员走临时文件再原子替换。
    in_memory = zi.file_size <= _yz_core.AES_MEMORY_LIMIT
    buf = bytearray() if in_memory else None
    read_buf = bytearray(chunk)
    plain_buf = bytearray(chunk)
    read_view = memoryview(read_buf)
    plain_view = memoryview(plain_buf)
    readinto = getattr(src_w, "readinto", None)
    target_dir = os.path.dirname(target) or "."
    fd = tmp_target = None
    if not in_memory:
        fd, tmp_target = tempfile.mkstemp(prefix=".YuZip-aes-", dir=target_dir)
        _yz_core._job_append(job, "tempfiles", tmp_target)
        _yz_vault._temp_journal_add(tmp_target)
    try:
        dst = _io.BytesIO() if in_memory else os.fdopen(fd, "wb")
        with dst:
            while remaining > 0:
                if stop.is_set():
                    raise RuntimeError("任务已取消")
                n = min(chunk, remaining)
                if readinto is not None:
                    got = src_w.readinto(read_view[:n])
                else:
                    data = src_w.read(n)
                    got = len(data)
                    read_buf[:got] = data
                if got != n:
                    raise RuntimeError("成员 %s 数据不完整" % name)
                block = read_view[:n]
                # WinZip AES 规定 HMAC 覆盖密文。
                hm.update(block)
                ctr.decrypt(block, plain_buf)
                plain_ct = plain_view[:n]
                out = dec.decompress(plain_ct) if dec is not None else plain_ct
                if out:
                    with guard_lock:
                        _extract_guard(limit_state, len(out), n)
                    if in_memory and written + len(out) > _yz_core.AES_MEMORY_LIMIT:
                        raise ExtractLimitExceeded(
                            "成员 %s 解压后超过内存阈值，已中止" % name)
                    dst.write(out)
                    crc_calc = zlib.crc32(out, crc_calc)
                    written += len(out)
                remaining -= n
            tail = dec.flush() if dec is not None else b""
            if tail:
                with guard_lock:
                    _extract_guard(limit_state, len(tail), 0)
                dst.write(tail)
                crc_calc = zlib.crc32(tail, crc_calc)
                written += len(tail)
            auth = src_w.read(10)
            if len(auth) != 10 or not hmac.compare_digest(hm.digest()[:10], auth):
                raise RuntimeError("成员 %s 的 HMAC 校验失败（数据可能损坏）" % name)
            # AE-2 规范说头部 CRC 为 0，但 WinZip/部分国产工具会写真实 CRC，
            # 头部 CRC 非 0 才比对，完整性仍以 HMAC 为准。
            if vendor >= 2:
                crc_ok = (zi.CRC == 0) or ((crc_calc & 0xffffffff) == zi.CRC)
            else:
                crc_ok = (crc_calc & 0xffffffff) == zi.CRC
            if written != zi.file_size or not crc_ok:
                raise RuntimeError("成员 %s 的大小或 CRC 校验失败" % name)
            if in_memory:
                buf = dst.getvalue()
        if in_memory:
            with open(target, "wb") as out_fh:
                out_fh.write(buf)
        else:
            os.replace(tmp_target, target)
            _yz_vault._temp_journal_remove_many((tmp_target,))
    except Exception:
        # 校验失败或中断：丢临时文件，目标文件不动。
        if tmp_target is not None:
            _yz_vault._unlink_quiet(tmp_target)
        raise



def extract_zip_aes(job, path, dest, password, encoding, members=None, overwrite=True,
                    codec="", size_confirmed=False, threads=0):
    """自行实现 WinZip AES 解密（7-Zip 的 -p 只按 UTF-8）；多成员并发。"""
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
    # 中央目录只读一次：体积/空间守卫与成员写出复用同一个已打开的 (zf, f)。
    with _yz_splitstream.zip_open_stream(path) as (zf, f):
        infos = zf.infolist()
        _need, wanted = _zip_plan_from_infos(infos, dest, members, name_codec, job, size_confirmed)
        workers = _zip_worker_count(threads, len(infos))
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
            zf_w, src_w = get_ctx()
            chunk = _zip_chunk_size(zi.file_size, workers)
            if aes is None:
                _write_plain_zip_member(
                    zf_w, zi, target, overwrite, limit_state, name, chunk=chunk,
                    guard_lock=guard_lock, stop=stop)
                return
            _aes_decrypt_member(src_w, zi, name, target, aes, data_offset, pwbytes, encoding, chunk,
                                stop, guard_lock, limit_state, job)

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
            target = _yz_pathutil.safe_join(dest, name)
            if zi.is_dir():
                # 目录条目不属于解出来的文件，不计数。
                os.makedirs(target, exist_ok=True)
                _yz_core._job_progress(job, min(99, int((idx + 1) * 100 / total)))
                return None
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
                       size_confirmed=False, split=False, snapshot_out=None):
    """解压 tar.gz 等单流归档到暂存目录；选中成员用 7-Zip include filter 管道直解。"""
    # 按成员解压时不复制/落地中间文件，也不该因会话里残留密码就误拒绝。
    if password and members:
        raise ValueError("%s 不支持带密码按成员解压，请先解压整个流或改用 7z/zip" % os.path.basename(path))
    # 解压前按 tar 成员估算体积并检查链接/危险路径。
    _tar_total, tar_entries = _yz_listing._tar_stream_size_guard(path, job=job, size_confirmed=size_confirmed,
                                                     members=members, split=split)
    _yz_acl._check_free_space(dest, _tar_total, job=job)
    # 按成员解压时只记录解压前的文件状态以统计真实写入；整包路径直接用解压后扫描结果。
    before_files = _snapshot_entries(dest)[0] if members else None
    # 外层进程：7z x -so 把 gzip/bz2/xz 流解成 tar 字节流，管道喂给第二段。
    p1 = p2 = None
    try:
        p1 = subprocess.Popen([_yz_config.SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        # 从 stdin 读 tar 流直解到 dest；-snl -snh 保留链接成员。
        # -bsp1 输出百分比；缓冲区必须二进制——text 逐行读会把 \x08 刷新积压到退出。
        args = ["x", "-si", "-ttar", "-y", "-snl", "-snh", "-bsp1", "-o%s" % dest,
                "-mmt=%d" % threads if threads else "-mmt=on"]
        if not overwrite:
            args.append("-aos")   # 同名文件跳过，磁盘状态不变
        if members:
            # 前端 selected 为 7z 的 Path，此处还原成归档内原始字节名。
            args += ["-spd", "--"] + member_filters(members, codec)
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
        # 外层 7z 退出码须单独检查，只看第二段会把截断当成功。
        if p1.returncode not in (0, 1, None):
            raise RuntimeError(
                "解压失败：外层数据流校验未通过（退出码 %d），压缩包可能已损坏或被截断" % p1.returncode)

        after = _scan_entries(dest, include_raw=True)
        if snapshot_out is not None:
            snapshot_out["files"] = after[0]
            snapshot_out["dirs"] = after[1]
        if members:
            # 选中名匹配用 Path/FixedPath 列表，不依赖磁盘快照。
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
            files_after = after[0]
            written = sum(1 for p, s in files_after.items() if before_files.get(p) != s)
            if not matched:
                raise RuntimeError(
                    "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
            result = {"dest": dest, "method": "7zzs-tar-stream", "files": written}
            renamed, used = repair_extracted_names(dest, codec, after[2], files_state=after[0])
            if renamed:
                result["renamed"] = renamed
                result["filenameEncoding"] = used
                if snapshot_out is not None:
                    after = _scan_entries(dest, include_raw=True)
                    snapshot_out["files"] = after[0]
                    snapshot_out["dirs"] = after[1]
            return result

        # 整包解压：dest 是空暂存目录，同名冲突与跳过统计由调用方在提交阶段处理。
        renamed, used = repair_extracted_names(dest, codec, after[2], files_state=after[0])
        result = {"dest": dest, "method": "7zzs-tar-stream", "files": len(after[0])}
        if renamed:
            result["renamed"] = renamed
            result["filenameEncoding"] = used
            if snapshot_out is not None:
                after = _scan_entries(dest, include_raw=True)
                snapshot_out["files"] = after[0]
                snapshot_out["dirs"] = after[1]
        return result
    finally:
        _yz_core.stop_procs((p2, p1), timeout=2, kill_wait=True)
        for _p in (p2, p1):
            if _p is not None:
                for _pipe in (_p.stdin, _p.stdout, _p.stderr):
                    if _pipe is not None:
                        try:
                            _pipe.close()
                        except OSError:
                            pass

def _extract_result_notes(result, *, note=None, before=None, dest=None,
                          auto_rename=False, skipped=0, count=0,
                          auto_cp=False, renamed=0, used=None, after_files=None):
    """统一装配解压结果的 note 字段（顺序固定）。"""
    notes = []
    if note:
        notes.append(note)
    if auto_cp:
        notes.append("文件名非 UTF-8，已自动按 GBK 还原；若不是中文乱码，请手动选择正确编码后重试")
    if auto_rename and before is not None and dest is not None:
        auto_note = _auto_rename_note(before, dest, after_files=after_files)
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

def _collect_committed_files(stage, layout, final, before, overwrite, stage_files):
    """提交前按暂存目录快照推算最终目录中本次写入的文件状态。"""
    changed = {}
    after_files = set(before[0]) if before else set()
    if stage_files is None:
        return None, None
    root = layout.get("root") if layout.get("single") else None
    use_root = False
    root_b = b""
    if root:
        root_b = os.fsencode(root)
        use_root = os.path.lexists(os.path.join(os.fsencode(stage), root_b))
    stage_b = os.fsencode(stage)
    final_b = os.fsencode(final)
    before_files = before[0] if before else {}
    before_dirs = before[1] if before else set()
    for path, state in stage_files.items():
        if not isinstance(path, bytes):
            path = os.fsencode(path)
        rel = os.path.relpath(path, stage_b)
        if use_root:
            if rel == root_b or not rel.startswith(root_b + b"/"):
                continue
            rel = rel[len(root_b) + 1:]
        mapped = os.path.join(final_b, rel)
        if (mapped in before_files or mapped in before_dirs) and not overwrite:
            continue
        after_files.add(mapped)
        if before_files.get(mapped) != state:
            changed[mapped] = state
    return changed, after_files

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

def _record_last_new_files(job, final_dest, before_state, changed=None):
    """记录本次解压相对 before_state 新增/变化的文件路径。"""
    try:
        before = before_state[0] if before_state else {}
        if changed is None:
            after = _snapshot_entries(final_dest)[0]
            job["_last_new_files"] = [os.fsdecode(p) for p, st in after.items()
                                      if before.get(p) != st]
        else:
            # changed 来自暂存目录快照映射（不含被跳过/未改动的既有文件），省掉提交后再扫最终目录。
            job["_last_new_files"] = [os.fsdecode(p) for p, st in changed.items()
                                      if before.get(p) != st]
    except Exception:
        job["_last_new_files"] = []


def _discard_job_stage(job):
    """任务失败时丢弃本次暂存目录；最终目录从未被触碰。"""
    stage = job.pop("_stage_dir", None)
    if stage:
        try:
            _discard_stage(stage)
        except Exception:
            pass


def _reported_files(out):
    """取 7-Zip 自己统计的「Files: N」，没有该行时返回 None。"""
    found = re.findall(r"^\s*Files:\s*(\d+)\s*$", out or "", re.M)
    return int(found[-1]) if found else None

def _inspect_7z_errors(out):
    """解析 7-Zip 错误输出，区分数据损坏与密码错误（CRC 不过不能弹密码框）。"""
    text = out or ""
    lowered = text.lower()
    # 只有明确的数据错误文案才算损坏，汇总行不算。
    data_error = ("data error" in lowered or "crc failed" in lowered)
    has_pw_hint = any(hint in lowered for hint in (
        "wrong password", "enter password", "cannot open encrypted archive",
        "password is incorrect", "password required"))
    # 有 Data Error 文案时密码提示不算真密码错。
    wrong_password = has_pw_hint and not data_error
    no_space = ("no space left" in lowered or "not enough space" in lowered
                or "there is not enough space" in lowered)
    not_archive = "is not archive" in lowered
    # "ERROR: ... Wrong password? : 943.mp4" → 取冒号后的成员名。
    failed = []
    for line in text.splitlines():
        if "data error" in line.lower() and " : " in line:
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


def _remap_state_paths(files_state, src, target):
    """名称修复后同步快照键：文件改名单键，目录改名整体换前缀。"""
    if not files_state:
        return
    state = files_state.pop(src, None)
    if state is not None:
        files_state[target] = state
    prefix = src + b"/"
    target_prefix = target + b"/"
    for key in [k for k in files_state if k.startswith(prefix)]:
        files_state[target_prefix + key[len(prefix):]] = files_state.pop(key)

def repair_extracted_names(dest, codec="", raw_entries=None, files_state=None):
    """把 7-Zip 写出的原始字节名解码后重命名；只处理本次解压新增的文件。"""
    found = list(raw_entries or ())
    if not found:
        return 0, ""

    if not codec or not _yz_codec.is_legacy_encoding(codec):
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
            _remap_state_paths(files_state, src, target)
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


def _discard_stage(stage):
    """删除暂存目录并移除崩溃清理日志登记。"""
    if not stage:
        return
    shutil.rmtree(stage, ignore_errors=True)
    _yz_vault._temp_journal_remove_many((stage,))


def _count_tree_files(root):
    count = 0
    for _dirpath, _dirnames, filenames in os.walk(root):
        count += len(filenames)
    return count


def _count_prefix_files(stage_files, root):
    """从暂存目录快照统计某目录下的文件数，避免提交时再 os.walk 一遍。"""
    prefix = os.fsencode(root) + b"/"
    return sum(1 for path in stage_files if path.startswith(prefix))


def _merge_stage_into(source, target, overwrite, stage_files=None):
    """把暂存目录内容合并进已存在的目标目录；返回 (写入数, 跳过数)。"""
    written = skipped = 0
    for name in os.listdir(source):
        src = os.path.join(source, name)
        dst = os.path.join(target, name)
        src_is_dir = os.path.isdir(src) and not os.path.islink(src)
        if src_is_dir:
            if not os.path.lexists(dst):
                written += (_count_prefix_files(stage_files, src) if stage_files is not None
                            else _count_tree_files(src))
                os.rename(src, dst)
            elif os.path.isdir(dst) and not os.path.islink(dst):
                w, s = _merge_stage_into(src, dst, overwrite, stage_files)
                written += w
                skipped += s
            else:
                raise ValueError("目标位置被同名文件占用：%s" % dst)
        elif os.path.lexists(dst):
            if overwrite:
                os.replace(src, dst)
                written += 1
            else:
                skipped += 1
        else:
            os.replace(src, dst)
            written += 1
    return written, skipped


def _commit_stage(layout, stage, job=None, overwrite=False, stage_files=None):
    """把暂存目录内容提交到最终目录，返回 (写入数, 跳过数)。"""
    if not stage or not os.path.isdir(stage):
        return 0, 0
    final = layout["final"]
    try:
        if not os.listdir(stage):
            return 0, 0
        source = stage
        if layout["single"]:
            root_src = os.path.join(stage, layout["root"])
            if os.path.lexists(root_src):
                source = root_src
        if source == stage:
            # 松散布局由暂存目录本身承载成员：按旧行为建 0755 目标目录后逐项移入。
            if os.path.lexists(final) and (os.path.islink(final) or not os.path.isdir(final)):
                raise ValueError("目标位置被同名文件或符号链接占用：%s" % final)
            os.makedirs(final, exist_ok=True)
            return _merge_stage_into(stage, final, overwrite, stage_files)
        if not os.path.lexists(final):
            os.makedirs(os.path.dirname(final) or ".", exist_ok=True)
            written = ((_count_prefix_files(stage_files, source) if stage_files is not None
                        else _count_tree_files(source))
                       if os.path.isdir(source) and not os.path.islink(source) else 1)
            os.rename(source, final)
            return written, 0
        if os.path.islink(final) or not os.path.isdir(final):
            raise ValueError("目标位置被同名文件或符号链接占用：%s" % final)
        return _merge_stage_into(source, final, overwrite, stage_files)
    finally:
        _discard_stage(stage)
        if job is not None:
            job.pop("_stage_dir", None)


def _reset_failed_attempt(job):
    """放弃一次失败的解压尝试：清理新增残留、释放目录认领与任务瞬态字段。"""
    _discard_job_stage(job)
    job.pop("_smart_note", None)
    job.pop("_last_new_files", None)


def _prompt_nested_password(job, path, reason=""):
    """阻塞等待前端提交内层包密码，返回 {action:"ok"|"skip", ...}；任务取消时抛 RuntimeError。"""
    name = os.path.basename(path)
    if reason:
        msg = "%s；点「取消」将跳过该包并保留原文件。" % reason
    else:
        msg = "内层压缩包「%s」需要密码；点「取消」将跳过该包并保留原文件。" % name
    wait = {"event": threading.Event(), "promptId": uuid.uuid4().hex[:8],
            "path": path, "name": name, "message": msg, "result": None}
    with _yz_core.JOBS_LOCK:
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        job["_pwd_wait"] = wait
    _yz_core._job_update(job, stage="等待输入内层包密码：%s" % name)
    _yz_core._job_log(job, "内层压缩包需要密码，等待输入：%s" % name)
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
    except _yz_http_helpers.PasswordRequired:
        # 密码错会留下 0 字节空文件，须丢弃暂存目录。
        _discard_job_stage(job)
        job.pop("_smart_note", None)
        raise
    except SizeConfirmRequired:
        # 体积确认发生在写盘前，目录无需扫描。
        _discard_job_stage(job)
        raise
    except BaseException:
        _reset_failed_attempt(job)
        raise
    finally:
        # 目录认领名在布局阶段占用、结束即释放；worker finally 也释放，幂等。
        _yz_archive._release_claim(job.pop("_claim", None))
    note = job.pop("_smart_note", "")
    if note:
        result["note"] = note if not result.get("note") else note + "；" + result["note"]
    return result, params, job.pop("_last_new_files", [])


def _extract_attempt_trial(job, params, path, uid, cand):
    """只跳过明确错误的密码，磁盘、权限、体积等异常原样上报。"""
    if _yz_settings.candidate_password_ok(job, path, cand, uid) is False:
        return None
    try:
        return _extract_once(job, _yz_settings._candidate_params(params, cand))
    except _yz_http_helpers.PasswordRequired:
        return None


def _report_auto_password_success(job, uid, path, cand, got, stage, label, log_prefix, log_suffix):
    """候选密码试解成功后的统一收尾：写缓存、更新阶段与日志、附 autoPassword 元信息。"""
    result, trial, new_files = got
    _yz_settings.auto_password_cache_put(uid, path, cand)
    enc_label = "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand.get("encoding")
    _yz_core._job_update(job, stage=stage)
    _yz_core._job_log(job, log_prefix + ("，编码：" + enc_label if enc_label else "") + log_suffix)
    result["autoPassword"] = {"used": True, "source": label, "encoding": enc_label}
    return result, trial, new_files


def _try_candidate_and_report(job, params, path, uid, cand, *, matched, label, log_prefix):
    """尝试一个候选密码：失败返回 None；成功返回 (result, trial, new_files) 并写缓存/日志。"""
    got = _extract_attempt_trial(job, params, path, uid, cand)
    if got is None:
        return None
    result = got[0]
    if result.get("partial") or not result.get("files"):
        return got
    return _report_auto_password_success(job, uid, path, cand, got, matched, label,
                                         log_prefix, "）")


def _extract_with_auto_password(job, params, settings, nested=False):
    """执行一次解压，密码缺失/错误时自动尝试候选密码；返回 (result, effective_params, new_files)。"""
    try:
        return _extract_once(job, params)
    except _yz_http_helpers.PasswordRequired as first_exc:
        auto_on = _yz_settings.auto_password_enabled(settings)
        if not auto_on and not nested:
            raise
        try:
            path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
        except Exception:
            raise first_exc from None
        uid = params.get("uid")
        candidates = _yz_settings._retry_passwords(uid, path, params, settings)
        if candidates:
            _yz_core._job_log(job, ("内层包" if nested else "") +
                     "密码不可用，开始自动尝试密码候选（共 %d 个）" % len(candidates))
        for idx, cand in enumerate(candidates):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            _yz_core._job_update(job, stage="正在尝试自动匹配的密码（%d/%d）" % (idx + 1, len(candidates)))
            label = _yz_settings.auto_password_source_label(cand["source"])
            got = _try_candidate_and_report(
                job, params, path, uid, cand, matched="已自动匹配密码", label=label,
                log_prefix=("内层包" if nested else "") + "已自动匹配密码（来源：%s" % label)
            if got is not None:
                return got
        if not nested:
            raise first_exc

        # 内层包：所有自动尝试失败后，才弹窗等待用户输入（可取消跳过该包）。
        reason = "密码自动尝试未成功" if candidates else "该内层包已加密"
        while True:
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            answer = _prompt_nested_password(job, path, reason)
            if (answer.get("action") or "skip") != "ok":
                raise _yz_settings.NestedPasswordSkipped("用户跳过内层包密码输入")
            pwd = answer.get("password") or ""
            enc = (answer.get("passwordEncoding") or "").strip() or "utf-8"
            cand = {"password": pwd, "encoding": enc, "source": "manual"}
            got = _try_candidate_and_report(
                job, params, path, uid, cand, matched="已匹配内层包密码", label="手动输入",
                log_prefix="内层包已用手动密码解开（手动输入")
            if got is not None:
                return got
            reason = "密码或编码不正确，请重新输入"


def do_extract(job, params):
    """解压入口：自动密码、失败清理与可选嵌套/清理/删原包后处理。"""
    settings = _yz_settings.get_settings(params.get("uid"))
    original = _yz_nested._original_identity(params.get("path")) if settings.get("deleteOriginal") else None
    result, eff_params, new_files = _extract_with_auto_password(job, params, settings)
    if result and not params.get("_nested"):
        _yz_nested._apply_post_extract_options(job, eff_params, result, new_files, settings, original)
    return result


def _zip_has_aes_entries(path):
    """ZIP 是否含 WinZip AES 加密成员（compress_type=99 且加密标志置位）。"""
    try:
        with _yz_splitstream.zip_open(path) as zf:
            return any(zi.compress_type == 99 and (zi.flag_bits & 1) for zi in zf.infolist())
    except Exception:
        return False


def _extract_context(job, params):
    """解压前置阶段：校验权限/格式/目标目录，决定布局并建暂存目录，返回共享上下文字典。"""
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
    # 7-Zip 的 -p 按原始字节传递：非 UTF-8 密码编码先转成字节载体。
    pwd_arg = _yz_settings.sevenz_password_arg(password, pwd_encoding)
    pwd_stdin = _yz_settings.sevenz_password_stdin(password, pwd_encoding) if password else None
    # 智能解压：容器只代表「解压到哪一层」，最终文件夹由归档顶层布局决定。
    # 分卷大包：合并前先用首卷列目录做一次体积检查，超限立刻弹确认，
    # 避免把十几 GB 分卷拼完（耗时很久）才提示超限。
    # 已确认的任务跳过（用户点继续后的重跑），避免重复弹框。
    if not bool(params.get("sizeConfirmed")):
        _yz_core._job_update(job, stage="正在检查压缩包")
        _yz_listing._premerge_size_check(path, job, password=pwd_arg)
    layout_entries, zpath = _smart_entries(path, params, job)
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
        # 说明先记在任务上，任何分支都要带出去。
        job["_smart_note"] = layout["note"]
    # 已存在的目标文件夹必须自身可写；新建只需容器可写。
    if os.path.isdir(final_dest) and _yz_acl.acl_denied(final_dest, uid, "write"):
        raise ValueError("当前用户没有写入目标文件夹的权限：%s" % final_dest)
    codec = params.get("codepage") or ""
    size_confirmed = bool(params.get("sizeConfirmed"))
    overwrite = bool(params.get("overwrite"))
    threads = _yz_core.parse_threads(params.get("threads"))
    members = params.get("members") or None
    if members and not isinstance(members, list):
        raise ValueError("members 必须是数组")
    # 统一暂存：所有格式都先解到容器内同文件系统的隐藏目录，成功后提交合并进最终目录；
    # 失败时整棵删除，最终目录从未被半成品污染，覆盖/跳过只在提交时按 overwrite 决定。
    target_before = _snapshot_entries(final_dest)
    os.makedirs(container, exist_ok=True)
    dest = tempfile.mkdtemp(prefix=".yuzip-stage-", dir=container)
    _yz_vault._temp_journal_add(dest)
    job["_stage_dir"] = dest
    _yz_pathutil.recheck_path(dest)
    if layout["single"] and os.path.islink(final_dest):
        raise ValueError("目标文件夹是符号链接，已拒绝写入：%s" % final_dest)

    # 分卷直读：7-Zip 从首卷定位后续卷，不拼 GB 级临时包。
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

    return {
        "path": path, "uid": uid, "archive_fmt": archive_fmt, "from_suffix": from_suffix,
        "zpath": zpath, "forced_type": forced_type, "container": container,
        "password": password, "pwd_encoding": pwd_encoding, "pwd_arg": pwd_arg, "pwd_stdin": pwd_stdin,
        "layout": layout, "final_dest": final_dest, "target_before": target_before,
        "dest": dest, "codec": codec, "size_confirmed": size_confirmed, "overwrite": overwrite,
        "threads": threads, "members": members, "merged_for_progress": merged_for_progress,
    }


def _commit_extract_stage(job, ctx, stage_files):
    """暂存目录快照 → 按 overwrite 提交进最终目录 → 记录新文件。"""
    dest, layout, final_dest = ctx["dest"], ctx["layout"], ctx["final_dest"]
    target_before, overwrite = ctx["target_before"], ctx["overwrite"]
    changed, after_files = _collect_committed_files(dest, layout, final_dest,
                                                    target_before, overwrite, stage_files)
    written, skipped = _commit_stage(layout, dest, job, overwrite, stage_files=stage_files)
    _record_last_new_files(job, final_dest, target_before, changed)
    return written, skipped, after_files


def _extract_aes_branch(job, ctx):
    """非 UTF-8 密码编码的 AES ZIP：自行派生密钥。"""
    dest, final_dest = ctx["dest"], ctx["final_dest"]
    target_before, overwrite, codec = ctx["target_before"], ctx["overwrite"], ctx["codec"]
    extract_zip_aes(
        job, ctx["zpath"], dest, ctx["password"], ctx["pwd_encoding"], ctx["members"], overwrite, codec,
        ctx["size_confirmed"], threads=ctx["threads"])
    stage_files = _snapshot_entries(dest)[0]
    written, skipped, after_files = _commit_extract_stage(job, ctx, stage_files)
    result = {"dest": final_dest, "files": written, "skipped": skipped,
              "method": "zipfile-aes", "passwordEncoding": ctx["pwd_encoding"]}
    if codec and _yz_codec.is_legacy_encoding(codec):
        result["filenameEncoding"] = codec
    return _extract_result_notes(result, before=target_before, dest=final_dest,
                                 auto_rename=False, skipped=skipped, count=written,
                                 after_files=after_files)


def _extract_codec_branch(job, ctx, codec, auto_cp):
    """旧式代码页修复路径：仅限无密码 ZIP，按指定编码读文件名并解压。"""
    dest, final_dest = ctx["dest"], ctx["final_dest"]
    target_before, overwrite = ctx["target_before"], ctx["overwrite"]
    extract_zip_with_codec(job, ctx["zpath"], dest, codec, ctx["members"], overwrite,
                           ctx["size_confirmed"], threads=ctx["threads"])
    stage_files = _snapshot_entries(dest)[0]
    written, skipped, after_files = _commit_extract_stage(job, ctx, stage_files)
    result = {"dest": final_dest, "files": written, "skipped": skipped,
              "method": "zipfile-codepage",
              "filenameEncoding": codec}
    return _extract_result_notes(result, before=target_before, dest=final_dest,
                                 auto_rename=False, skipped=skipped,
                                 count=written, auto_cp=auto_cp, after_files=after_files)


def _extract_tar_branch(job, ctx):
    """tar 流（含 .tar.gz 等包装）：经管道解压并快照暂存目录，再统一提交。"""
    dest, final_dest = ctx["dest"], ctx["final_dest"]
    target_before, overwrite = ctx["target_before"], ctx["overwrite"]
    zpath = ctx["zpath"]
    # 直读分卷首卷时 zpath 是 .001，split=True 让体积守卫跳过 gzip 尾判断。
    tar_stage = {}
    tar_result = extract_tar_stream(job, zpath, dest, ctx["members"], overwrite, ctx["threads"],
                                    ctx["password"], ctx["codec"], ctx["size_confirmed"],
                                    split=bool(_yz_splitstream.split_volume_parts(zpath)),
                                    snapshot_out=tar_stage)
    stage_files, stage_dirs = tar_stage["files"], tar_stage["dirs"]
    written, skipped, after_files = _commit_extract_stage(job, ctx, stage_files)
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
        elif ctx["members"]:
            raise RuntimeError(
                "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
        else:
            raise RuntimeError(
                "解压失败：没有解出任何文件。若目标目录里已有同名文件，请勾选「覆盖已存在文件」"
                "或「自动重命名」后重试；若压缩包为空或已损坏，请检查文件是否完整。")
    return _extract_result_notes(result, note=note, before=target_before,
                                 dest=final_dest, auto_rename=False,
                                 renamed=tar_result.get("renamed", 0),
                                 used=tar_result.get("filenameEncoding"),
                                 after_files=after_files)


def _extract_7z_branch(job, ctx):
    """主路径：7zzs x 解压到暂存目录，处理错误分类、-aou 重试与名称修复，最后统一提交。"""
    path, zpath = ctx["path"], ctx["zpath"]
    dest, final_dest = ctx["dest"], ctx["final_dest"]
    target_before, overwrite, codec = ctx["target_before"], ctx["overwrite"], ctx["codec"]
    threads, members = ctx["threads"], ctx["members"]
    merged_for_progress = ctx["merged_for_progress"]
    # -snl/-snh 保留链接成员不解成真实文件；-bsp1 管道输出百分比进度。
    args = ["x", "-snl", "-snh", "-bsp1", "-mmt=%d" % threads if threads else "-mmt=on", "-o%s" % dest]
    if ctx["password"] and ctx["pwd_stdin"] is None:
        raise ValueError("密码不支持包含换行符或回车，请修改密码后重试")
    auto_rename = False  # 自动重命名由 _smart_layout 决定整套文件夹改名；暂存目录为空，解压器不逐文件改名
    if not overwrite:
        args.append("-aos")  # 跳过磁盘上已存在的文件
    if ctx["forced_type"]:
        args.insert(1, "-t%s" % ctx["forced_type"])  # 强制指定真实归档类型
    # 只用一个 --：其后第一个文件名是归档本身，成员过滤器跟在后面。
    # 解压前先按 -slt 列表估算总体积并检查成员安全性，同时拿到成员列表以统计冲突。
    _yz_core._job_update(job, stage="正在检查压缩包")
    _total, entries = _yz_listing._archive_size_guard(zpath, job=job, password=ctx["pwd_arg"], forced_type=ctx["forced_type"],
                                          size_confirmed=ctx["size_confirmed"], members=members)
    _yz_acl._check_free_space(dest, _total, job=job)
    # 归档内文件总数（不含目录），用于精确计算被跳过的同名文件数。
    archive_files = sum(1 for e in entries if not e.get("Folder")) if entries else None
    if members:
        # 按成员解压时只有选中的成员会被写入，总数应以选中数为准。
        archive_files = len(members)
        args.append("-spd")  # 按字面匹配勾选项，避免 ? 和 * 误选其它内层包。
    args += ["--", zpath]
    if members:
        args += member_filters(members, codec)
    # 解压阶段：-bsp1 百分比驱动进度；合并过分卷映射 20→100。
    _yz_core._job_update(job, stage="正在解压", progress=20 if merged_for_progress else 0)
    rc, out = _yz_runner.run7z(args, job=job,
                    progress_base=20 if merged_for_progress else 0,
                    progress_span=80 if merged_for_progress else 100,
                    stdin_data=ctx["pwd_stdin"])
    err = _inspect_7z_errors(out)
    # 加密文件数据损坏时 7-Zip 会同时打印 Data Error 与 Wrong password。
    # 头文件已用密码解开、好文件也已解出，属数据坏。但真密码错（头不加密）也会
    # 打出完全相同的话术，只是**一个文件都解不出**。故用「本次是否写出好文件」
    # 区分：写出>0 = 部分损坏，保留好文件；写出==0 = 仍按密码错弹框。
    # 单顶层目录直接写入容器时，容器里往往有原包和其他文件，不能算作本次产出。
    raw_stage = None
    if rc and err["data_error"]:
        raw_stage = _scan_entries(dest, include_raw=True)
    written_now = len(raw_stage[0]) if raw_stage is not None else 0
    # 必须同时满足「7-Zip 明确点名了损坏成员」+「本次确实写出了好文件」才算部分损坏。
    # 仅有 CRC Failed 而无 Data Error 命名行时不算。
    # 避免单文件损坏包把 7-Zip 仍创建的空/坏文件误当「好文件」而静默放过。
    partial_corrupt = bool(rc and err["data_error"] and err["failed"]
                           and written_now > 0 and not err["no_space"])
    # 部分损坏已解出好文件：按部分成功收尾，勿落兜底 raise。
    if rc != 0 and not partial_corrupt:
        if ctx["from_suffix"] and err["not_archive"] and not err["has_pw_hint"]:
            raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
        # 真密码错：含密码提示且无好文件解出，应弹密码框而非报损坏。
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
    # 归档有文件但零产出时，自动加 -aou 重试一次。
    if raw_stage is None:
        raw_stage = _scan_entries(dest, include_raw=True)
    out, auto_rename = _retry_aou_if_skipped(
        args, job, dest, archive_files, overwrite, auto_rename, members, out, ctx["pwd_stdin"],
        stage=raw_stage)
    if auto_rename:
        raw_stage = _scan_entries(dest, include_raw=True)
    # 解压器只写暂存目录；乱码名先修好再统一提交。
    stage_dirs = set(raw_stage[1])
    renamed, used = repair_extracted_names(dest, codec, raw_stage[2], files_state=raw_stage[0])
    written, skipped, after_files = _commit_extract_stage(job, ctx, raw_stage[0])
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
        if not partial_corrupt and not members and not overwrite:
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
    return _extract_result_notes(result, note=note, before=target_before, dest=final_dest,
                                 auto_rename=auto_rename, renamed=renamed, used=used,
                                 after_files=after_files)


def _do_extract_impl(job, params):
    ctx = _extract_context(job, params)
    zpath, codec, password = ctx["zpath"], ctx["codec"], ctx["password"]
    # 非 UTF-8 密码编码的 AES ZIP：自行派生密钥（须在代码页探测前）。
    # 传统 ZipCrypto ZIP 仍走 7z 主路径。
    if (password and ctx["pwd_encoding"]
            and _yz_codec.is_legacy_encoding(ctx["pwd_encoding"])
            and _yz_format.is_zip(zpath) and _zip_has_aes_entries(zpath)):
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
