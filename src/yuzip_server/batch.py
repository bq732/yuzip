# —— 批次生命周期。对象只挂在服务端 job 上，不接受前端传入的会话标识或分卷清单。 ——
import contextlib
import fcntl
import os
import re
import tempfile
import threading
import time

class ExtractionBatch:
    def __init__(self, uid, ids, settings):
        self.owner = str(uid)
        self.pending = set(ids)
        self.lock = threading.Lock()
        self.prompt = threading.Lock()
        self.share = bool(settings["autoPassword"] and settings["batchPassword"])
        self.passwords = []
        self.pair = bool(settings["recursiveExtract"] and settings["pairVolumes"])
        # 与「解压成功后删除中间压缩包」联动：记录本批次提交时的取值。
        self.cleanup_nested = bool(settings.get("cleanupNested"))
        # 开启分卷配对的批次统一把删除外包原包延迟到配对全部完成后结算。
        self.delete_original = bool(settings.get("deleteOriginal"))
        self.deferred_sources = {}
        # 任务提交时固定设置快照，运行期间修改设置页不影响本批次及配对任务。
        self.settings_snapshot = dict(settings)
        self.options = {}
        self.groups = {}
        self.incomplete = False
        self.cleanup_blocked = False
        self.parent = None

    def finish(self, job):
        # 排队任务被取消也要结算。最后一项结束才提交分卷任务，不阻塞工作槽。
        parent = None
        had_groups = False
        with self.lock:
            if job["id"] not in self.pending:
                return
            self.pending.remove(job["id"])
            # 非收尾任务一旦计入批次就不能再被标为取消。最后一个任务在删除前仍可取消。
            with _yz_core.JOBS_LOCK:
                if self.pending or (self.parent is None and self.groups):
                    job["_batch_accounted"] = True
            result = job.get("result") or {}
            bad = (job.get("cancelled") or not job.get("ok") or result.get("partial")
                   or result.get("skipped"))
            if bad:
                self.incomplete = True
            if (bad or result.get("nestedPartial") or result.get("originalDeleteError")
                    or ((self.delete_original or self.parent is not None) and not result.get("files"))):
                self.cleanup_blocked = True
            if self.pending:
                return
            groups, self.groups = self.groups, {}
            had_groups = bool(groups)
            passwords, self.passwords = self.passwords, []
            parent = self.parent
            self.parent = None
        if parent is not None:
            # 配对任务全部结束：由父批次统一结算延迟删除的外包原包。
            parent._finish_pairing(self, job)
            return
        if not had_groups:
            if self.deferred_sources:
                self._finish_pairing(None, job)
            return
        children = []
        try:
            for name, parts in groups.items():
                children.append((_yz_jobs.new_job("extract", "分卷配对 " + name, self.owner), parts))
        except Exception:
            with _yz_core.JOBS_LOCK:
                for child_id, _ in children:
                    child = _yz_core.JOBS.get(child_id)
                    if child and not child.get("done"):
                        child.update(done=True, ok=False, cancelled=True,
                                     error="分卷配对任务提交失败", finished=time.time(),
                                     queued=False)
                        child.pop("_batch", None)
            raise
        # 分卷任务之间也共享新验证的密码，但不再从它们的产物派生新的配对任务。
        with _yz_settings.SETTINGS_LOCK:
            snapshot = dict(self.settings_snapshot)
            session = ExtractionBatch(self.owner, [jid for jid, _ in children], snapshot)
            session.pair = False
            session.share = self.share and session.share
            session.cleanup_nested = self.cleanup_nested
            session.settings_snapshot = snapshot
            session.options = dict(self.options)
            session.parent = self
            if session.share:
                session.passwords = passwords
            pair_params = {"uid": int(self.owner), "threads": 0, "options": dict(self.options)}
            with _yz_core.JOBS_LOCK:
                for jid, parts in children:
                    _yz_core.JOBS[jid].update(_volume_set=(parts, self.incomplete), _batch=session,
                                     _volume_cleanup=self.cleanup_nested,
                                     _settings_snapshot=dict(snapshot),
                                     params=dict(pair_params))
        for jid, _ in children:
            _yz_jobs.submit_job(jid, do_volume_set, dict(pair_params))

    def defer_original(self, job_id, identity, volumes=None):
        """登记待批次收尾删除的外包原包身份（含分卷组）；只有启用分卷配对且本次允许删除时生效。"""
        if not self.delete_original or not self.pair:
            return False
        if not isinstance(identity, tuple) or not identity or not job_id:
            return False
        if volumes is not None and not (isinstance(volumes, (list, tuple)) and len(volumes) >= 2):
            return False
        with self.lock:
            self.deferred_sources[job_id] = {"identity": identity, "volumes": volumes}
        return True

    def _finish_pairing(self, session, job):
        with self.lock:
            sources = dict(self.deferred_sources)
            self.deferred_sources = {}
            allowed = self.delete_original and not self.cleanup_blocked and bool(sources)
        if not sources:
            return
        pair_ok = True
        if session is not None:
            with session.lock:
                pair_ok = not session.cleanup_blocked
        if not allowed or not pair_ok:
            self._update_deferred_results(
                sources, (), "批次或分卷配对未全部完整成功，已保留原始压缩包")
            return
        try:
            removed, error = _cleanup_original_sources(sources, int(self.owner), job)
        except Exception:
            self._update_deferred_results(sources, (), "原包清理异常，请核对来源文件")
            raise
        self._update_deferred_results(sources, {jid for jid, _ in removed}, error)

    def _update_deferred_results(self, sources, removed_ids, error):
        with _yz_core.JOBS_LOCK:
            for jid in sources:
                job = _yz_core.JOBS.get(jid)
                result = job.get("result") if job else None
                if not isinstance(result, dict):
                    continue
                result.pop("originalDeferred", None)
                if job.get("done"):
                    job["finished"] = time.time()
                if jid in removed_ids:
                    result["originalDeleted"] = True
                    result.pop("originalDeleteError", None)
                    result["note"] = ((result.get("note") or "") +
                                      " 批次完整成功后已删除原始压缩包").strip()
                else:
                    result["originalDeleted"] = False
                    result["originalDeleteError"] = error or "原始压缩包清理未全部完成"
                    result["note"] = ((result.get("note") or "") + " " +
                                      result["originalDeleteError"]).strip()


def _finish_batch_job(job):
    batch = _yz_core._job_pop(job, "_batch")
    if batch:
        try:
            batch.finish(job)
        except Exception as exc:
            # 调度失败不能留下永远等待收尾的记录。
            with batch.lock:
                sources, batch.deferred_sources = batch.deferred_sources, {}
            batch._update_deferred_results(sources, (), "分卷配对未完成，已保留原始压缩包")
            _yz_core._job_log(job, "分卷配对未完成，已保留来源：" + _yz_nested._nested_short_error(exc))


def _batch_session(job, uid, settings):
    batch = job.get("_batch") if job else None
    if (not batch or batch.owner != str(uid) or not batch.share
            or not settings.get("autoPassword") or not settings.get("batchPassword")):
        return None
    return batch


def _batch_candidates(job, uid, settings):
    batch = _batch_session(job, uid, settings)
    if not batch:
        return []
    with batch.lock:
        return list(batch.passwords)


def _verified_hit(job, uid, cand, settings):
    if not cand.get("password"):
        return
    _yz_vault._record_vault_hit(uid, cand, settings)
    batch = _batch_session(job, uid, settings)
    _share_password(batch, cand)


def _share_password(batch, cand):
    if batch:
        with batch.lock:
            if batch.share:
                raw = _yz_settings.candidate_raw(cand)
                batch.passwords = [dict(cand, source="batch")] + [
                    c for c in batch.passwords if _yz_settings.candidate_raw(c) != raw][:15]


@contextlib.contextmanager
def _password_turn(job, batch):
    # 同批只展示一个未解决的询问。拿到锁后重新生成候选，复用前一个回答。
    if batch is None:
        yield
        return
    if not batch.prompt.acquire(blocking=False):
        _yz_core._job_update(job, stage="等待本批次密码验证")
        with _yz_jobs._yield_slot(job):
            while not batch.prompt.acquire(timeout=0.25):
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
    held = True

    def release():
        nonlocal held
        if held:
            held = False
            batch.prompt.release()

    try:
        yield release
    finally:
        release()


def _volume_key(path):
    name = os.path.basename(path)
    match = re.fullmatch(r"(.+)\.(\d{3})", name)
    if match:
        return match[1] + ".001", int(match[2])
    match = re.fullmatch(r"(.+\.part)(\d{1,5})(\.rar)", name, re.I)
    if match:
        return match[1] + "1" + match[3], int(match[2])
    return None


def _collect_batch_volumes(job, paths, settings, protected, stats):
    batch = job.get("_batch")
    if not batch or not batch.pair or not settings.get("pairVolumes"):
        return set()
    staged = job.pop("_volume_ids", set())
    held = set()
    for path in paths:
        key = _volume_key(path)
        if not key or os.path.islink(path) or not os.path.isfile(path):
            continue
        name, number = key
        held.add(path)
        reason = ""
        try:
            identity = _yz_nested._original_identity(path)
            if identity[1:5] not in staged:
                reason = "无法确认分卷来自本任务"
            elif _yz_nested._under_protection(path, protected):
                reason = "程序资源目录"
        except (OSError, ValueError):
            reason = "分卷已改变"
        with batch.lock:
            if name not in batch.groups and len(batch.groups) >= settings["recursiveLimit"]:
                reason = "分卷组数超限"
            if not reason:
                batch.groups.setdefault(name, []).append((number, identity))
        if reason:
            _yz_nested._stats_push(stats, "skipped", (path, reason))
            _yz_nested._nested_detail(job, stats, path, 1, "skipped", reason + "，保留分卷")
        else:
            stats["registered"] += 1
    return held


def _check_volume_set(parts, uid):
    parts = sorted(parts)
    numbers = [n for n, _ in parts]
    if len(numbers) != len(set(numbers)):
        raise ValueError("同名分卷序号冲突，已保留全部文件。请将不同组的外包分批解压")
    if len(parts) < 2 or numbers != list(range(1, len(parts) + 1)):
        raise ValueError("分卷不完整，已保留全部文件")
    with _yz_acl.fresh_scope():
        for _, identity in parts:
            path = identity[0]
            if (_yz_nested._original_identity(path) != identity or os.path.islink(path)
                    or _yz_acl.acl_denied(path, uid, "read")):
                raise ValueError("分卷已改变或没有读取权限")
    return [i[0] for _, i in parts]


def _defer_original_cleanup(job, original, volumes=None):
    batch = job.get("_batch") if job else None
    if not batch or not isinstance(original, tuple) or not original:
        return False
    return batch.defer_original(job.get("id"), original, volumes)


def _begin_cleanup(job):
    """与取消入口共用锁，核验期间可取消，开始不可逆删除后拒绝取消。"""
    if job is None:
        return True
    with _yz_core.JOBS_LOCK:
        if job.get("cancelled"):
            return False
        job["_cleanup_committing"] = True
        return True


def _cleanup_original_sources(sources, uid, job=None):
    """批次收尾统一清理外包原压缩包（含分卷组）：先整批校验身份与删除权限，任一异常全部保留。"""
    items = list(sources.items())
    if not items:
        return [], ""
    targets_map = {}
    for jid, entry in items:
        if isinstance(entry, dict):
            identity, volumes = entry.get("identity"), entry.get("volumes")
        else:
            identity, volumes = entry, None
        if volumes is None:
            targets = [identity]
        elif isinstance(volumes, (list, tuple)) and len(volumes) >= 2:
            targets = list(volumes)
        else:
            return [], "原始压缩包已改变或没有删除权限，已保留"
        targets_map[jid] = (identity, targets)
        with _yz_acl.fresh_scope():
            for ident in targets:
                path = ident[0] if isinstance(ident, tuple) and ident else ""
                try:
                    if (not path or os.path.islink(path) or not os.path.isfile(path)
                            or _yz_nested._original_identity(path) != ident
                            or not _yz_acl.may_remove_original(path, uid)):
                        return [], "原始压缩包已改变或没有删除权限，已保留"
                except (OSError, ValueError):
                    return [], "原始压缩包已改变或没有删除权限，已保留"
    if not _begin_cleanup(job):
        return [], "已取消清理，已保留原始压缩包"
    removed = []
    for jid, (identity, targets) in targets_map.items():
        try:
            for ident in reversed(targets):
                path = ident[0]
                if os.path.islink(path) or _yz_nested._original_identity(path) != ident:
                    return removed, "原始压缩包清理前发生变化，已保留其余文件"
                os.unlink(path)
            removed.append((jid, identity))
        except (OSError, ValueError) as exc:
            return removed, "删除原始压缩包失败：%s" % exc
    return removed, ""


def _cleanup_volume_set(parts, uid, job):
    """删除已配对的原分卷：整组身份未变且可删除时才执行，入口卷最后删。"""
    ordered = sorted(parts)
    try:
        _check_volume_set(ordered, uid)
    except (ValueError, OSError):
        return False, 0
    with _yz_acl.fresh_scope():
        for _, identity in ordered:
            path = identity[0]
            try:
                if (os.path.islink(path) or not os.path.isfile(path)
                        or _yz_nested._original_identity(path) != identity
                        or not _yz_acl.may_remove_original(path, uid)):
                    return False, 0
            except (OSError, ValueError):
                return False, 0
    if not _begin_cleanup(job):
        return False, 0
    removed = 0
    for _, identity in reversed(ordered):
        path = identity[0]
        try:
            if os.path.islink(path) or _yz_nested._original_identity(path) != identity:
                return False, removed
            os.unlink(path)
            removed += 1
        except (OSError, ValueError):
            return False, removed
    return True, removed


def do_volume_set(job, params):
    """只将本批次的分卷复制到独立目录，避免 7-Zip 读到同目录中的历史文件。"""
    parts, incomplete = job["_volume_set"]
    if incomplete:
        raise ValueError("批次中有未完成的任务，已停止配对并保留来源")
    uid = params["uid"]
    paths = _check_volume_set(parts, uid)
    folder = os.path.dirname(paths[0])
    if _yz_acl.acl_denied(folder, uid, "write"):
        raise ValueError("首卷所在目录不可写")
    estimate = sum(os.path.getsize(p) for p in paths)
    _yz_core._job_log(job, "分卷暂存预计最多占用 " + _yz_extract._human_bytes(estimate))
    _yz_acl._check_free_space(folder, estimate, job=job)
    stage = tempfile.mkdtemp(prefix=".yuzip-stage-", dir=folder)
    _yz_vault._temp_journal_add(stage)
    try:
        for i, path in enumerate(paths):
            _yz_pathutil.recheck_path(path)
            _yz_core._job_update(job, stage="暂存分卷 %d/%d" % (i + 1, len(paths)))
            target = os.path.join(stage, os.path.basename(path))
            with open(path, "rb") as src, open(target, "xb") as dest:
                # 支持写时复制的文件系统上使用独立快照，其他卷继续隔离复制。
                try:
                    import fcntl
                    fcntl.ioctl(dest.fileno(), 0x40049409, src.fileno())  # Linux FICLONE
                    continue
                except (ImportError, OSError):
                    dest.seek(0)
                    dest.truncate()
                while True:
                    if job.get("cancelled"):
                        raise RuntimeError("任务已取消")
                    block = src.read(1024 * 1024)
                    if not block:
                        break
                    dest.write(block)
        _check_volume_set(parts, uid)
        staged = [os.path.join(stage, os.path.basename(p)) for p in paths]
        first = staged[0]
        if not _yz_format.detect_format(first):
            raise ValueError("首卷内容未识别，已保留所有分卷")
        verified = _yz_splitstream.verified_volume_span(staged)
        params = dict(params, path=first, dest=folder, autoRename=True)
        job["_retry_nested"] = True
        _yz_acl._release_space(job)
        result = _yz_extract.do_extract(job, params)
        count = len(paths)
        cleanup = bool(job.get("_volume_cleanup"))
        if not verified:
            result["partial"] = True
            result["sourceVolumesDeleted"] = 0
            note = "无法确认全部 %d 卷属于同一归档，已保留来源文件" % count
        elif cleanup and not job.get("cancelled") and isinstance(result, dict) and result.get("files") \
                and not result.get("partial") and not result.get("skipped") \
                and not result.get("nestedPartial"):
            cleaned, removed = _cleanup_volume_set(parts, uid, job)
            result["sourceVolumesDeleted"] = removed
            if cleaned:
                note = "已配对 %d 卷，已删除原分卷" % count
            else:
                result["partial"] = True
                note = "已配对 %d 卷，原分卷清理未全部完成，已保留其余来源" % count
        elif cleanup:
            note = "已配对 %d 卷，未完整解压，保留来源文件" % count
        else:
            note = "已配对 %d 卷，保留来源文件" % count
        result["note"] = ((result.get("note") or "") + " " + note).strip()
        return result
    finally:
        _yz_acl._release_space(job)
        _yz_commit._discard_stage(stage)
