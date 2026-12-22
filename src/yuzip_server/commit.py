import json
import os
import shutil
import tempfile
import threading
import uuid

# 同盘提交。只信任暂存中的文件，不将目标目录的外部变化当成任务产物。
def _discard_stage(stage):
    if not stage:
        return
    try:
        shutil.rmtree(stage)
    except FileNotFoundError:
        pass
    except OSError as exc:
        _yz_http_helpers.log("暂存清理未完成，保留日志：%s" % exc)
        return
    _yz_vault._temp_journal_remove_many((stage,))


def _raise_walk_error(error):
    raise error


def _check_budget(job, size):
    if job and job.get("_budget") and job["_expanded"] + size > job["_budget"]:
        raise _yz_extract.ExtractLimitExceeded("超过任务累计展开体积上限（%s）" % _yz_extract._human_bytes(job["_budget"]))


def _stamp(path):
    st = os.lstat(path)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _still_owned(path, files):
    try:
        return (path in files and not os.path.islink(path) and os.path.realpath(path) == path
                and files[path] == _stamp(path))
    except OSError:
        return False


def _stage_inventory(source, final, job):
    files, dirs, size = {}, [], 0
    for folder, children, names in os.walk(source, onerror=_raise_walk_error):
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        dest = os.path.join(final, os.path.relpath(folder, source)) if folder != source else final
        dirs.append(dest)
        for name in children:
            if os.path.islink(os.path.join(folder, name)):
                raise ValueError("拒绝提交符号链接目录")
        for name in names:
            src = os.path.join(folder, name)
            if os.path.islink(src) or not os.path.isfile(src):
                raise ValueError("拒绝提交特殊文件")
            stamp = _stamp(src)
            files[os.path.join(dest, name)] = stamp
            size += stamp[2]
        _check_budget(job, size)
    return files, dirs, size


def _target_unchanged(dest, stamp, written_stamp=None):
    """目标仍是提交时的文件：前 4 项指纹一致，且（若给了）完整指纹一致。"""
    actual = _stamp(dest)
    return actual[:4] == stamp[:4] and (written_stamp is None or actual == written_stamp)


def _restore_entry(dest, old, stamp, written_stamp=None, unique=False):
    """把备份 old 放回 dest；提交回滚与 API 恢复共用同一套源/目标指纹校验。

    unique=True 时不覆盖用户后续写入（另选“恢复”名并用硬链接）；否则先删掉未被外部改动的新文件再换回原件。
    """
    _yz_pathutil.recheck_path(dest)
    if unique:
        if os.path.lexists(dest):
            dest = _yz_pathutil.unique_target(dest + ".恢复")
        os.link(old, dest, follow_symlinks=False)
        if _stamp(dest)[:4] != tuple(stamp)[:4] or _stamp(old) != _stamp(dest):
            try:
                os.unlink(dest)
            except OSError:
                pass
            raise ValueError("恢复期间文件发生变化，请手动核对")
        _sync_dir(os.path.dirname(dest))
        os.unlink(old)
        return dest
    if os.path.lexists(dest):
        if not _target_unchanged(dest, stamp, written_stamp):
            raise OSError("目标已被其他进程修改")
        os.unlink(dest)
    if old:
        os.replace(old, dest)
    return dest


def _merge_stage_into(source, final, overwrite, job, files, dirs):
    # 备份独立于暂存区，回滚失败或异常断电时保留原件及路径映射。
    undo, created, written = [], [], {}
    backup = record = recovery = journal = None
    keep = False
    try:
        for directory in dirs:
            _yz_pathutil.recheck_path(directory)
            if not os.path.lexists(directory):
                os.mkdir(directory)
                created.append(directory)
            elif not os.path.isdir(directory):
                raise ValueError("目标位置被同名文件占用：" + directory)
        pending = list(files.items())
        pos = 0
        while pos < len(pending):
            chunk = pending[pos:pos + 32]
            pos += len(chunk)
            records = []
            for dest, stamp in chunk:
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                src = os.path.join(source, os.path.relpath(dest, final))
                _yz_pathutil.recheck_path(dest)
                old = None
                if os.path.lexists(dest):
                    if not overwrite:
                        continue
                    if not os.path.isfile(dest):
                        raise ValueError("目标位置被目录占用：" + dest)
                    if backup is None:
                        backup = tempfile.mkdtemp(prefix=".yuzip-restore-", dir=os.path.dirname(final))
                        record = open(os.path.join(backup, "restore.jsonl"), "x", encoding="utf-8")
                        recovery = _open_recovery(backup, job.get("uid"))
                        journal = open(os.path.join(_registry(), recovery), "a", encoding="utf8")
                    old = os.path.join(backup, str(len(undo) + len(records)))
                    record.write(json.dumps([os.path.basename(old), dest]) + "\n")
                    journal.write(json.dumps([os.path.basename(old), dest, _stamp(dest)[:4]]) + "\n")
                records.append((dest, stamp, src, old))
            # 恢复记录先落盘，再移动原文件；同批文件共用一次 fsync，减少逐文件刷盘。
            if records and record:
                record.flush()
                os.fsync(record.fileno())
            if records and journal:
                journal.flush()
                os.fsync(journal.fileno())
            backed = []
            for dest, stamp, src, old in records:
                if old:
                    os.replace(dest, old)
                    undo.append((dest, old, stamp))
                    backed.append(dest)
            if backed:
                _sync_dir(backup)
                for directory in {os.path.dirname(dest) for dest in backed}:
                    _sync_dir(directory)
            for dest, stamp, src, old in records:
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                if not old:
                    undo.append((dest, None, stamp))
                # 排他创建，检查后并发出现的文件不允许被覆盖。
                try:
                    os.link(src, dest)
                except FileExistsError:
                    raise
                except OSError:
                    if os.path.lexists(dest):
                        raise
                    with open(dest, "xb"):
                        pass
                    try:
                        os.replace(src, dest)
                    except BaseException:
                        os.unlink(dest)
                        raise
                else:
                    try:
                        os.unlink(src)
                    except OSError:
                        try:
                            os.unlink(dest)
                        except OSError:
                            pass
                        raise
                written[dest] = _stamp(dest)
                if written[dest][:4] != stamp[:4]:
                    raise RuntimeError("目标文件在提交期间被其他程序修改")
            if records:
                for directory in {os.path.dirname(dest) for dest, _, _, _ in records}:
                    _sync_dir(directory)
        if job.get("cancelled"):
            raise RuntimeError("已停止提交，正在恢复")
        return written
    except BaseException as cause:
        leftovers = []
        for dest, old, stamp in reversed(undo):
            try:
                _restore_entry(dest, old, stamp, written.get(dest))
            except (OSError, ValueError):
                leftovers.append(dest)
        for directory in reversed(created):
            try:
                os.rmdir(directory)
            except OSError:
                pass
        if leftovers:
            keep = True
            raise RuntimeError("未完全恢复，保留外部变化。请检查 %s" % (backup or leftovers[0])) from cause
        raise
    finally:
        if journal:
            journal.close()
        if record:
            record.close()
        if recovery:
            _end_recovery(recovery, keep)
        if backup and not keep:
            shutil.rmtree(backup, ignore_errors=True)


def _commit_stage(layout, stage, job=None, overwrite=False):
    job = job if job is not None else {}
    if not stage or not os.path.isdir(stage):
        return 0, 0
    final = layout["final"]
    try:
        job["_last_new_files"] = {}
        if not os.listdir(stage):
            if job.get("_expected_files"):
                job["_short_stage"] = True
            return 0, 0
        source = stage
        if layout["single"]:
            candidate = os.path.join(stage, layout["root"])
            if os.path.isdir(candidate) and not os.path.islink(candidate):
                source = candidate
        files, dirs, _size = _stage_inventory(source, final, job)
        # 大小写不敏感卷、解码后同名等仍可能在暂存阶段合并，不可当作成功。
        expected = job.get("_expected_paths")
        if expected:
            prefix = layout["root"] + "/" if source != stage else ""
            for path in files:
                expected.discard(prefix + os.path.relpath(path, final))
        if expected or len(files) < job.get("_expected_files", 0):
            job["_short_stage"] = True
        _yz_pathutil.recheck_path(final)
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        _yz_extract._set_stage(job, "正在提交文件")
        if not os.path.lexists(final):
            if source == stage:
                os.chmod(stage, 0o755)
            os.rename(source, final)
            if source == stage:
                _yz_vault._temp_journal_remove_many((stage,))
                stage = None
            written = files
        else:
            written = _merge_stage_into(source, final, overwrite, job, files, dirs)
        job["_last_new_files"] = written
        if getattr(job.get("_batch"), "pair", False):
            job["_volume_ids"] = {stamp[:4] for p, stamp in written.items() if _yz_batch._volume_key(p)}
        if job.get("_budget"):
            job["_expanded"] += sum(stamp[2] for stamp in written.values())
        return len(written), len(files) - len(written)
    finally:
        _discard_stage(stage)
        job.pop("_stage_dir", None)


# 可信索引仅存于应用数据目录。用户目录内的映射供人工查看，不用于决定恢复路径。
_recovery_lock = threading.Lock()
_active_backups = set()


def _registry():
    return os.path.join(os.path.dirname(_yz_vault.TEMP_JOURNAL), "recovery")


def _sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _open_recovery(backup, uid):
    directory = _registry()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    key = uuid.uuid4().hex
    path = os.path.join(directory, key)
    with _recovery_lock:
        with open(path, "x", encoding="utf8") as output:
            output.write(json.dumps([str(uid), backup, _stamp(backup)[:2]]) + "\n")
            output.flush()
            os.fsync(output.fileno())
        _sync_dir(directory)
        _sync_dir(os.path.dirname(backup))
        _active_backups.add(key)
    return key


def _end_recovery(key, keep):
    with _recovery_lock:
        if not keep:
            try:
                os.unlink(os.path.join(_registry(), key))
            except OSError:
                pass
        _active_backups.discard(key)


def _records(uid, key):
    if key in _active_backups or len(key) != 32 or not key.isalnum():
        return
    path = os.path.join(_registry(), key)
    # 同一恢复记录内重复的目录权限检查只向网关核实一次。
    denied_memo = {}

    def denied(target, mode):
        token = (target, mode)
        if token not in denied_memo:
            denied_memo[token] = _yz_acl.acl_denied(target, uid, mode)
        return denied_memo[token]

    with open(path, encoding="utf8") as src:
        owner, folder, identity = json.loads(next(src))
        if owner != str(uid) or tuple(identity) != _stamp(folder)[:2]:
            return
        _yz_pathutil.recheck_path(folder)
        if denied(folder, "read"):
            return
        for line in src:
            # 每条完整记录同步后才允许移走原件。断电产生的半行不影响此前已同步的记录。
            if not line.endswith("\n"):
                break
            index, dest, stamp = json.loads(line)
            old = os.path.join(folder, index)
            if not os.path.lexists(old):
                continue
            _yz_pathutil.recheck_path(old)
            _yz_pathutil.recheck_path(dest)
            if (not os.path.isfile(old) or os.path.islink(old) or _stamp(old)[:4] != tuple(stamp)
                    or denied(old, "read")
                    or denied(os.path.dirname(dest), "write")):
                continue
            yield old, dest, stamp


def recoveries(uid):
    rows = []
    with _recovery_lock:
        try:
            keys = os.listdir(_registry())
        except FileNotFoundError:
            return rows
        with _yz_acl.fresh_scope():
            for key in keys:
                try:
                    paths = []
                    count = 0
                    for old, dest, _ in _records(uid, key):
                        if count < 20:
                            paths.append(dest)
                        count += 1
                    if count:
                        rows.append({"id": key, "count": count, "folder": os.path.dirname(old),
                                     "paths": paths})
                except (OSError, ValueError, StopIteration, RuntimeError):
                    continue
    return rows


def restore(uid, key):
    """不覆盖用户的后续写入。以排他硬链接恢复，源和目标在同盘。"""
    restored = []
    with _recovery_lock:
        old = None
        denied_memo = {}
        with _yz_acl.fresh_scope():
            for old, dest, stamp in _records(uid, key):
                target = os.path.dirname(old)
                if target not in denied_memo:
                    denied_memo[target] = _yz_acl.acl_denied(target, uid, "write")
                if denied_memo[target]:
                    raise ValueError("没有恢复目录写权限")
                restored.append(_restore_entry(dest, old, stamp, unique=True))
        if not restored:
            raise ValueError("没有可恢复的文件，请刷新并检查权限")
        # 未恢复、被修改的备份保留。只清理已空的恢复目录。
        folder = os.path.dirname(old)
        if os.listdir(folder) == ["restore.jsonl"]:
            os.unlink(os.path.join(folder, "restore.jsonl"))
            os.rmdir(folder)
            os.unlink(os.path.join(_registry(), key))
    return restored
