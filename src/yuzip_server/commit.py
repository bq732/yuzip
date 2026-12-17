import json
import os
import shutil
import tempfile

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
    _yz_vault._temp_journal_remove(stage)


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


def _merge_stage_into(source, final, overwrite, job, files, dirs):
    # 备份独立于暂存区，回滚失败或异常断电时保留原件及路径映射。
    undo, created, written = [], [], {}
    backup = record = None
    keep = False
    try:
        for directory in dirs:
            _yz_pathutil.recheck_path(directory)
            if not os.path.lexists(directory):
                os.mkdir(directory)
                created.append(directory)
            elif not os.path.isdir(directory):
                raise ValueError("目标位置被同名文件占用：" + directory)
        for dest, stamp in files.items():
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
                old = os.path.join(backup, str(len(undo)))
                record.write(json.dumps([os.path.basename(old), dest]) + "\n")
                record.flush()
                os.fsync(record.fileno())
                os.replace(dest, old)
            undo.append((dest, old, stamp))
            # 排他创建，检查后并发出现的文件不允许被覆盖。
            try:
                os.link(src, dest)
                os.unlink(src)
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
            written[dest] = _stamp(dest)
            if written[dest][:4] != stamp[:4]:
                raise RuntimeError("目标文件在提交期间被其他程序修改")
        return written
    except BaseException as cause:
        leftovers = []
        for dest, old, stamp in reversed(undo):
            try:
                _yz_pathutil.recheck_path(dest)
                if os.path.lexists(dest):
                    actual = _stamp(dest)
                    if actual[:4] != stamp[:4] or (dest in written and actual != written[dest]):
                        raise OSError("目标已被其他进程修改")
                    os.unlink(dest)
                if old:
                    os.replace(old, dest)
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
        if record:
            record.close()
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
            return 0, 0
        source = stage
        if layout["single"]:
            candidate = os.path.join(stage, layout["root"])
            if os.path.isdir(candidate) and not os.path.islink(candidate):
                source = candidate
        files, dirs, size = _stage_inventory(source, final, job)
        _yz_pathutil.recheck_path(final)
        if job.get("cancelled"):
            raise RuntimeError("任务已取消")
        _yz_core._job_update(job, stage="正在提交文件")
        if not os.path.lexists(final):
            if source == stage:
                os.chmod(stage, 0o755)
            os.rename(source, final)
            if source == stage:
                _yz_vault._temp_journal_remove(stage)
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
