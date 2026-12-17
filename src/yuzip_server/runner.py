# —— 职责：子进程执行：进度累计、run7z、管道泵 ——
import os
import queue as _queue
import subprocess
import threading
import time
from . import config as _yz_config

# 7z 单次调用允许的最长「无输出」时间（秒）：这是停滞超时而非墙钟超时——分卷压缩大包动辄数小时，只要还在吐进度就续期，只有真卡死（损坏归档、无响应挂载）才触发。
RUN7Z_TIMEOUT = int(os.environ.get("YUZIP_RUN_TIMEOUT", "3600"))

class _ProgressLogAccumulator:
    """把 7-Zip -bsp1 的二进制输出块累积成 job.progress 百分比 + 完整日志行；run7z 与 _pump_pipeline 的解析逻辑完全一致（退格刷新取末段、\\d{1,3}% 正则、8 字节尾巴防截断、logbuf 封顶），集中此处避免两处各维护一份。"""
    def __init__(self, job=None, progress_base=0, progress_span=100):
        self.job = job
        self.base = progress_base
        self.span = progress_span
        self.tail = b""
        self.logbuf = ""

    @staticmethod
    def _final_line(raw):
        line = raw.rstrip("\r")
        if "\x08" in line:
            line = line.rsplit("\x08", 1)[-1]
        return line

    def feed(self, chunk):
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", "surrogateescape")
        scan = self.tail + chunk
        # 7z -bsp1 用退格反复刷新百分比；只需取本块的最大值，不必对每个旧值加锁写回。
        best = -1
        for m in _yz_config.PROGRESS_RE.finditer(scan):
            val = int(m.group(1))
            if 0 <= val <= 100:
                mapped = self.base + int(val * self.span / 100)
                if mapped > best:
                    best = mapped
                # 7z -bsp1 的退格刷新单调不减；命中 100% 即封顶，提前退出省去后续扫描。
                if best >= self.base + self.span:
                    break
        if best >= 0:
            _yz_core._job_bump_progress(self.job, best)
        self.tail = scan[-_yz_config.LOG_TAIL:]  # 防 "4" 与 "5%" 被切到两个块
        self.logbuf += chunk.decode("utf-8", "surrogateescape")
        lines = []
        while "\n" in self.logbuf:
            raw, self.logbuf = self.logbuf.split("\n", 1)
            lines.append(self._final_line(raw))
        if len(self.logbuf) > _yz_config.LOG_BUFFER_MAX:
            self.logbuf = self.logbuf.rsplit("\x08", 1)[-1][-_yz_config.LOG_KEEP_TAIL:]
        return lines

    def flush(self):
        if self.logbuf:
            line = self._final_line(self.logbuf)
            self.logbuf = ""
            return [line]
        return []

def run7z(args, job=None, timeout=None, capture_log=True, progress_base=0, progress_span=100, listing=None, stdin_data=None):
    # -y 必须紧跟命令，否则 -- 之后会被当成文件名。
    cmd = [_yz_config.SEVENZ, args[0], "-y"] + args[1:]
    _yz_http_helpers.log("7z job=%s action=%s" % ((job or {}).get("id", "preview"), args[0] if args else "-"))
    timeout = timeout if timeout is not None else RUN7Z_TIMEOUT
    # 统一用二进制块读取：capture_log=False 时不解析进度、整块累积（逐行解析在 2 万条目时占 57% 耗时）；
    # capture_log=True 时用累加器解析 -bsp1 进度（退格刷新取末段、正则取百分比、块间尾部防截断）并还原日志行。
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    if stdin_data is not None:
        try:
            proc.stdin.write(stdin_data)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
    _yz_core._job_update(job, proc=proc)
    queue = _queue.Queue()

    def _reader():
        try:
            while True:
                chunk = proc.stdout.read(_yz_config.LOG_CHUNK)
                if not chunk:
                    break
                queue.put(chunk)
        except Exception as exc:
            _yz_http_helpers.log("reader thread failed: %s" % exc)  # 静默吞异常会掩盖中途读失败
        finally:
            queue.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    lines = []
    chunks = []
    live_log = bool(capture_log) and job is not None
    acc = _ProgressLogAccumulator(job, progress_base, progress_span) if live_log else None
    # 停滞超时：每收到一块输出就续期，正常长任务不会被墙钟误杀。
    last = [time.monotonic()]

    def _flush_line(line):
        lines.append(line)
        if line.strip():
            _yz_core._job_log(job, line)

    try:
        while True:
            remaining = last[0] + timeout - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            # 取消自检：/api/cancel 读进程表与这里写 job["proc"] 之间有窄竞态，轮询兜底保证 cancelled 置位后至多 0.5 秒内杀掉子进程。
            if _cancelled(job):
                proc.kill()
                proc.wait()
                raise RuntimeError("任务已取消")
            try:
                chunk = queue.get(timeout=min(0.5, remaining))
            except _queue.Empty:
                continue
            if chunk is None:
                break
            last[0] = time.monotonic()
            if acc is not None:
                # 进度解析 + 退格日志行 + 尾巴防截断 + logbuf 封顶统一在累加器里。
                for line in acc.feed(chunk):
                    _flush_line(line)
            elif listing is not None:
                listing.feed(chunk)
            else:
                chunks.append(chunk)
        if acc is not None:
            for line in acc.flush():
                _flush_line(line)
        proc.wait(timeout=max(0.001, last[0] + timeout - time.monotonic()))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise RuntimeError("7-Zip 处理停滞超时（超过 %d 秒没有任何输出）" % timeout)
    finally:
        _yz_core._job_update(job, proc=None, procs=[])
    if _cancelled(job):
        raise RuntimeError("任务已取消")
    if acc is not None:
        return proc.returncode, "\n".join(lines)
    if listing is not None:
        return proc.returncode, listing.finish()
    # text=True 模式默认转换换行符，这里保持同样输出口径。
    text = b"".join(chunks).decode("utf-8", "surrogateescape")
    return proc.returncode, text.replace("\r\n", "\n").replace("\r", "\n")

def _pump_pipeline(job, procs, timeout=None, stream=None, log=None,
                   collect=False, deadline=None, parse_percent=False,
                   progress_base=0, progress_span=100):
    """多进程管道的带 deadline 等待（与 run7z 同款停滞超时：只要还在吐输出就续期，连续无输出才判卡死；任一环超时都 kill 全部 procs 并回收，抛不含 argv 的 RuntimeError）。"""
    timeout = timeout if timeout is not None else RUN7Z_TIMEOUT
    # deadline 显式传入时退化为绝对时限（保持原有调用方语义），不随输出续期。
    fixed_deadline = deadline
    # last[0]：最近一次有输出的时刻；固定 deadline 模式下不续期。
    last = [time.monotonic()]
    lines = []

    def _remaining():
        if fixed_deadline is not None:
            return fixed_deadline - time.monotonic()
        return last[0] + timeout - time.monotonic()

    def _expired():
        # 异常命令串只用作内部信号，外层统一转成不含 argv 的 RuntimeError。
        raise subprocess.TimeoutExpired("pipeline", timeout)

    def _kill_all():
        for p in procs:
            if p is None:
                continue
            try:
                if p.poll() is None:
                    p.kill()
            except Exception:
                pass
        for p in procs:
            if p is None:
                continue
            try:
                p.wait()
            except Exception:
                pass

    def _append_line(line):
        if collect:
            lines.append(line)
        if log is not None and line.strip():
            _yz_core._job_log(job, line)

    # parse_percent 分支的进度/日志解析统一走累加器，与 run7z 同一份实现。
    acc = _ProgressLogAccumulator(job, progress_base, progress_span)
    try:
        if stream is not None:
            q = _queue.Queue()
            if parse_percent:
                # 二进制块读，避免 \x08 刷新的进度积压到退出；管道若以 text=True 打开（tar 流式压缩）读到的仍是 str，这里统一转成 bytes 才不会类型混用。
                def _reader():
                    try:
                        while True:
                            chunk = stream.read(_yz_config.LOG_CHUNK)
                            if not chunk:
                                break
                            if isinstance(chunk, str):
                                chunk = chunk.encode("utf-8", "surrogateescape")
                            q.put(chunk)
                    finally:
                        q.put(None)
            else:
                def _reader():
                    try:
                        for line in stream:
                            q.put(line)
                    finally:
                        q.put(None)

            threading.Thread(target=_reader, daemon=True).start()
            while True:
                remaining = _remaining()
                if remaining <= 0:
                    _expired()
                if _cancelled(job):
                    _kill_all()
                    raise RuntimeError("任务已取消")
                try:
                    item = q.get(timeout=min(0.5, remaining))
                except _queue.Empty:
                    continue
                if item is None:
                    break
                last[0] = time.monotonic()
                if parse_percent:
                    # 累加器已做退格取末段，直接收结果，不再经 _flush_line 二次处理。
                    for line in acc.feed(item):
                        _append_line(line)
                else:
                    line = item.rstrip("\r\n")
                    _append_line(line)
            if parse_percent:
                for line in acc.flush():
                    _append_line(line)
        # 所有进程都必须在同一 deadline 内结束；逐行读取提前结束时也要等生产者。
        for p in procs:
            if p is None:
                continue
            remaining = _remaining()
            if remaining <= 0:
                _expired()
            p.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _kill_all()
        raise RuntimeError("管道处理停滞超时（超过 %d 秒没有任何输出）" % timeout) from None
    finally:
        _yz_core._job_update(job, proc=None, procs=[])
    return "\n".join(lines)


def _cancelled(job):
    if job is None:
        return False
    event = job.get("_cancel_event")
    if event and event.is_set():
        job["cancelled"] = True
    return job.get("cancelled")
