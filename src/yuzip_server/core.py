# —— 职责：任务与并发基础：uid 校验、任务锁辅助、并行配置、并发槽位与 LRU 缓存 ——

import collections
import json
import os
import re
import tempfile
import threading
import time

from . import config as _yz_config

def valid_uid(uid):
    """网关 uid 必须是纯数字（避免 isdigit 接受 unicode 数字）。"""
    return bool(re.fullmatch(r"[0-9]+", str(uid if uid is not None else "")))
JOBS = {}
JOBS_LOCK = threading.Lock()
# 同步重接口（列目录/预检/探测）共用的 7z 并发槽位；多包预检内部也逐包占用同一上限。
# 槽位数单独命名，供批量预检决定线程池大小，避免线程数与实际并发不一致。
HEAVY_CONCURRENCY = 2
HEAVY_SYNC = threading.BoundedSemaphore(HEAVY_CONCURRENCY)


def _job_update(job, **fields):
    """在 JOBS_LOCK 下批量更新任务字段，保证读侧快照的多个字段一致。"""
    if job is None:
        return
    with JOBS_LOCK:
        if ("stage" in fields and fields["stage"] != job.get("stage")) or fields.get("done"):
            now = time.monotonic()
            prev = job.get("_phase")
            if prev:
                timings = job.setdefault("_timings", {})
                timings[prev] = round(timings.get(prev, 0) + now - job["_phase_at"], 3)
            text = fields.get("stage", "")
            job["_phase"] = next((k for k in ("等待", "密码", "检查", "合并", "提交", "暂存", "压缩", "解压")
                                  if k in text), "其他")
            job["_phase_at"] = now
        job.update(fields)


def _job_log(job, msg):
    """在 JOBS_LOCK 下追加一条任务日志。"""
    if job is None:
        return
    with JOBS_LOCK:
        job["log"].append(msg)


def _job_progress(job, value):
    """在 JOBS_LOCK 下更新进度。"""
    if job is None:
        return
    with JOBS_LOCK:
        job["progress"] = value


def _job_bump_progress(job, value):
    """在 JOBS_LOCK 下只增式更新进度（7z 退格刷新会重复上报旧值）。"""
    if job is None:
        return
    with JOBS_LOCK:
        if value > job.get("progress", 0):
            job["progress"] = value


def _job_speed_total(job, total):
    """记录本轮解压的字节总量并重置速度采样。"""
    if job is None:
        return
    try:
        total = int(total or 0)
    except (TypeError, ValueError):
        total = 0
    with JOBS_LOCK:
        job["_speed_total"] = total if total > 0 else 0
        job["_speed_base"] = None
        job["_speed_done"] = 0
        job["_speed_t"] = time.monotonic()
        job["_speed_bps"] = 0.0


def _job_speed_bytes(job, done):
    """按已处理字节更新实时速度（EWMA，避免数字大幅跳动）。"""
    if job is None:
        return
    now = time.monotonic()
    with JOBS_LOCK:
        total = job.get("_speed_total") or 0
        if not total:
            return
        try:
            done = int(done)
        except (TypeError, ValueError):
            return
        prev = job.get("_speed_done")
        if prev is None or done < prev:
            job["_speed_done"] = done
            job["_speed_t"] = now
            return
        dt = now - job.get("_speed_t", now)
        if dt < 0.15:
            return
        inst = (done - prev) / dt
        old = job.get("_speed_bps") or 0.0
        job["_speed_bps"] = inst if old <= 0 else old * 0.6 + inst * 0.4
        job["_speed_done"] = done
        job["_speed_t"] = now


def _job_speed_progress(job, pct):
    """7z 百分比进度换算为已解压字节后更新速度；首次进度作为本轮基线。"""
    if job is None:
        return
    with JOBS_LOCK:
        total = job.get("_speed_total") or 0
        if not total:
            return
        if job.get("_speed_base") is None:
            job["_speed_base"] = pct
            job["_speed_t"] = time.monotonic()
            return
        base = job["_speed_base"]
        span = max(1.0, 100.0 - base)
        done = max(0, int(total * max(0.0, pct - base) / span))
    _job_speed_bytes(job, done)


def _job_append(job, key, value):
    """在 JOBS_LOCK 下向任务的列表字段追加一项。"""
    if job is None:
        return
    with JOBS_LOCK:
        job.setdefault(key, []).append(value)


def _job_pop(job, key, default=None):
    """在 JOBS_LOCK 下取出并移除任务字段，返回原值。"""
    if job is None:
        return default
    with JOBS_LOCK:
        return job.pop(key, default)


def stop_procs(procs, timeout, kill_wait=False):
    """终止一组子进程：terminate 后等 timeout 秒，仍存活则 kill；kill_wait 时再等一轮。"""
    alive = []
    for p in procs:
        if p is None:
            continue
        try:
            if p.poll() is None:
                alive.append(p)
        except Exception:
            # 与原 http_server 清理路径一致：poll 异常时仍尝试 wait/kill。
            alive.append(p)
    for p in alive:
        try:
            p.terminate()
        except Exception:
            pass
    for p in alive:
        try:
            p.wait(timeout=timeout)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
            if kill_wait:
                try:
                    p.wait(timeout=timeout)
                except Exception:
                    pass


# 输出名分配与临时文件清理需串行，避免并发写入互相覆盖。
OUTPUT_NAME_LOCK = threading.Lock()

MAX_BODY = 2 * 1024 * 1024
# 小成员在内存里解密后再写盘，避免落地中转文件（≤4 MiB）。
AES_MEMORY_LIMIT = 4 * 1024 * 1024
JOB_KEEP_SECONDS = 3600
JOB_MAX = 200
# /api/stat 统计上限：限制路径数与单目录递归文件数，防止同步阻塞DoS。
STAT_MAX_PATHS = 200
STAT_MAX_FILES = 100000

# 解压容量上限，防止压缩炸弹写满磁盘（可用环境变量覆盖）。
EXTRACT_MAX_BYTES = int(os.environ.get("YUZIP_EXTRACT_MAX_BYTES", str(64 * 1024 ** 3)))
EXTRACT_MAX_RATIO = int(os.environ.get("YUZIP_EXTRACT_MAX_RATIO", "2000"))
# 解压前预留的磁盘空间：可用空间须大于「解压体积 + 该预留」才放行。
EXTRACT_FREE_MARGIN = int(os.environ.get("YUZIP_EXTRACT_FREE_MARGIN", str(512 * 1024 ** 2)))

# 任务并行：最多 get_parallel() 个 heavy 任务，其余排队，上限可持久化。
DEFAULT_PARALLEL = 3
PARALLEL_MIN, PARALLEL_MAX = 1, 16
# 持久化在运行数据目录（TRIM_PKGVAR 由 fnOS 注入）。
PARALLEL_FILE = os.environ.get("YUZIP_PARALLEL_FILE", os.path.join(
    os.environ.get("TRIM_PKGVAR") or _yz_config.APPDEST,
    "parallel.json"))
PARALLEL_LOCK = threading.Lock()
# 内存缓存一份，避免 /api/jobs 每秒轮询都读盘。
_PARALLEL_CACHE = None

# 并发槽位：heavy 按配置上限，light 按核数放宽。
LIGHT_MAX = 16          # light 上限，防止核数很多时一次起太多进程
LIGHT_TASK_MB = 160
# heavy 按可用内存预算动态收缩并发，避免 OOM。
HEAVY_TASK_MB = int(os.environ.get("YUZIP_HEAVY_TASK_MB", "512"))
HEAVY_FMTS = frozenset((
    "7z", "xz", "txz", "tar.xz", "bz2", "tbz2", "tar.bz2",
    "zst", "zstd", "tzst", "tar.zst",
))

_JOB_QUEUE = collections.deque()
_RUNNING = 0
_RUNNING_LIGHT = 0
_MEM_CACHE = None      # (monotonic, 可用内存 MB)，避免轮询反复读 /proc
# 以下缓存用 OrderedDict 实现 LRU，均在 _CACHE_LOCK 下访问。
_FORMAT_CACHE = collections.OrderedDict()
_FORMAT_CACHE_MAX = 256  # 缓存上限，防止长期运行后无限增长
# 前缀探测要读尾部 64 KiB，按 (大小, mtime_ns) 缓存。
_ZIP_PREFIX_CACHE = collections.OrderedDict()
_ZIP_PREFIX_CACHE_MAX = 256
# RAR 前缀探测要扫描最多 4 MiB，同样按 (大小, mtime_ns) 缓存。
_RAR_PREFIX_CACHE = collections.OrderedDict()
_RAR_PREFIX_CACHE_MAX = 256

def _lru_get(cache, key, miss=None):
    """命中则移到末尾并返回 (True, value)，未命中返回 (False, miss)。须持锁。"""
    if key in cache:
        cache.move_to_end(key)
        return True, cache[key]
    return False, miss

def _lru_put(cache, key, value, max_size):
    """写入一个条目，超限时淘汰最久未用项。须持锁调用。"""
    cache[key] = value
    cache.move_to_end(key)
    if len(cache) > max_size:
        cache.popitem(last=False)

def get_parallel():
    global _PARALLEL_CACHE
    if _PARALLEL_CACHE is not None:
        return _PARALLEL_CACHE
    try:
        with open(PARALLEL_FILE, "r", encoding="utf-8") as fh:
            n = int(json.load(fh).get("max"))
        _PARALLEL_CACHE = max(PARALLEL_MIN, min(PARALLEL_MAX, n))
    except Exception as exc:
        _yz_http_helpers.log("读取并发配置失败，使用默认值: %s" % exc)
        _PARALLEL_CACHE = DEFAULT_PARALLEL
    return _PARALLEL_CACHE

def set_parallel(n):
    try:
        n = max(PARALLEL_MIN, min(PARALLEL_MAX, int(n)))
    except (TypeError, ValueError):
        raise ValueError("并行任务数必须是 %d-%d 的整数" % (PARALLEL_MIN, PARALLEL_MAX))
    directory = os.path.dirname(PARALLEL_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".YuZip-parallel-", dir=directory)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"max": n}, fh)
    os.replace(tmp, PARALLEL_FILE)
    global _PARALLEL_CACHE
    _PARALLEL_CACHE = n
    return n

def cpu_count():
    """可用 CPU 数：优先按进程亲和性取，兼容容器/cgroup 限制。"""
    try:
        n = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        n = os.cpu_count() or 4
    return max(1, n)

def available_mb():
    """Linux 可用内存 MB，取不到返回 None；缓存 2 秒。"""
    global _MEM_CACHE
    now = time.monotonic()
    with _yz_config._CACHE_LOCK:
        if _MEM_CACHE and now - _MEM_CACHE[0] < 2.0:
            return _MEM_CACHE[1]
    value = None
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    value = int(line.split()[1]) // 1024
                    break
    except (OSError, ValueError, IndexError):
        value = None
    with _yz_config._CACHE_LOCK:
        _MEM_CACHE = (now, value)
    return value

def light_limit(running_heavy=0):
    """light 并发上限：按 heavy 数 + 1 平分，内存紧张时收缩。"""
    cores = cpu_count()
    limit = min(LIGHT_MAX, cores)
    free = available_mb()
    if free is not None and free > 0:
        limit = min(limit, max(1, free // LIGHT_TASK_MB))
    if running_heavy:
        limit = min(limit, max(1, cores // (running_heavy + 1)))
    return max(1, limit)

def heavy_limit():
    """heavy 并发上限：配置值按可用内存预算收缩，最低 1；取不到内存只看配置。"""
    limit = get_parallel()
    free = available_mb()
    if free is not None and free > 0:
        limit = min(limit, max(1, free // HEAVY_TASK_MB))
    return max(1, limit)

def parse_threads(value):
    """线程数参数收敛为 int：0/空/非法视为自动（0），范围 1..16×核数。"""
    try:
        if value in (None, "", 0, "0"):
            return 0
        n = int(value)
    except (TypeError, ValueError):
        return 0
    return max(1, min(n, 16 * cpu_count()))

def job_slot_kind(fn, params):
    """按格式/线程数判断槽位类别（heavy/light）；不嗅探文件。"""
    name = getattr(fn, "__name__", "")
    if name in ("do_extract", "do_volume_set"):
        # -mmt 来自用户线程选择：显式 1 线程才可多开，自动/多线程会吃满核，必须随解压包一起限并发，否则多个 light 解压各占全核导致超订阅。
        return "light" if parse_threads(params.get("threads")) == 1 else "heavy"
    if name != "do_archive":
        return "light"
    fmt = (params.get("fmt") or "7z").strip().lower()
    if fmt == "zip":        # 自研 ZIP 写入器是单线程的
        return "light"
    return "heavy" if fmt in HEAVY_FMTS else "light"
