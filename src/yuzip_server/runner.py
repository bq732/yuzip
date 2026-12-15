# —— 职责：子进程执行：进度累计、run7z、管道泵 ——
# 7z 单次调用允许的最长「无输出」时间（秒）。这是停滞超时而非墙钟超时：
# 分卷压缩大包动辄数小时，但只要 7-Zip 还在吐进度就持续续期，
# 只有真正卡死（损坏归档、无响应挂载）才触发，避免正常大任务被误杀。
RUN7Z_TIMEOUT = int(os.environ.get("YUZIP_RUN_TIMEOUT", "3600"))

class _ProgressLogAccumulator:
    """把 7-Zip -bsp1 的二进制输出块累积成 job.progress 百分比 + 完整日志行。

    run7z 的进度分支与 _pump_pipeline 的 parse_percent 分支逻辑完全一致
    （退格刷新取末段、\\d{1,3}% 正则、8 字节尾巴防截断、logbuf 65536 封顶），
    集中到这里避免两处各维护一份、改一处漏一处。

    feed() 返回本次解析出的最终日志行列表（可能含空串，由调用方决定是否记入日志）；
    flush() 在流结束后吐出最后一段无换行文本。str 块（text=True 的 tar 流）统一转 bytes。
    """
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
        for m in PROGRESS_RE.finditer(scan):
            val = int(m.group(1))
            if 0 <= val <= 100:
                mapped = self.base + int(val * self.span / 100)
                if mapped > best:
                    best = mapped
                # 7z -bsp1 的退格刷新单调不减；命中 100% 即封顶，提前退出省去后续扫描。
                if best >= self.base + self.span:
                    break
        if best >= 0:
            _job_bump_progress(self.job, best)
        self.tail = scan[-LOG_TAIL:]  # 防 "4" 与 "5%" 被切到两个块
        self.logbuf += chunk.decode("utf-8", "surrogateescape")
        lines = []
        while "\n" in self.logbuf:
            raw, self.logbuf = self.logbuf.split("\n", 1)
            lines.append(self._final_line(raw))
        if len(self.logbuf) > LOG_BUFFER_MAX:
            self.logbuf = self.logbuf.rsplit("\x08", 1)[-1][-LOG_KEEP_TAIL:]
        return lines

    def flush(self):
        if self.logbuf:
            line = self._final_line(self.logbuf)
            self.logbuf = ""
            return [line]
        return []

def run7z(args, job=None, timeout=None, capture_log=True, progress_base=0, progress_span=100):
    # -y 必须紧跟命令，否则 -- 之后会被当成文件名。
    cmd = [SEVENZ, args[0], "-y"] + args[1:]
    log("run: %s" % mask_secrets(cmd))
    timeout = timeout if timeout is not None else RUN7Z_TIMEOUT
    # capture_log=False 时整块读取：逐行解析在 2 万条目时占 57% 耗时。
    # 仍用 Popen 而非 subprocess.run：要注册 job["proc"] 供 /api/cancel 终止，
    # 并在等待期间轮询 cancelled，避免解压预扫（l -slt）阶段点停止无响应。
    if job is None or not capture_log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                errors="surrogateescape")
        _job_update(job, proc=proc)
        chunks = []
        # last[0] 记录最近一次有输出/进度的时刻，用于停滞超时续期。
        last = [time.monotonic()]

        def _reader():
            try:
                while True:
                    chunk = proc.stdout.read(LOG_CHUNK)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    last[0] = time.monotonic()
            except Exception as exc:
                log("reader thread failed: %s" % exc)  # 静默吞异常会掩盖中途读失败

        reader = threading.Thread(target=_reader, daemon=True)
        reader.start()
        try:
            while reader.is_alive():
                remaining = last[0] + timeout - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                if job is not None and job.get("cancelled"):
                    proc.kill()
                    proc.wait()
                    raise RuntimeError("任务已取消")
                reader.join(timeout=min(POLL_TICK, remaining))
            proc.wait(timeout=max(0.001, last[0] + timeout - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            # 异常字符串带完整 argv（含 -p明文密码），不能冒泡到 job["error"]。
            raise RuntimeError("7-Zip 处理停滞超时（超过 %d 秒没有任何输出）" % timeout) from None
        finally:
            _job_update(job, proc=None)
        if job is not None and job.get("cancelled"):
            raise RuntimeError("任务已取消")
        return proc.returncode, "".join(chunks)
    # -bsp1 进度用退格覆盖刷新、无换行，故按二进制块读取：正则从块中取百分比
    # （块间保留尾部防截断），日志按 \n 还原并截掉退格段，避免进度污染日志。
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, bufsize=0)
    _job_update(job, proc=proc)
    queue = _queue.Queue()

    def _reader():
        try:
            while True:
                chunk = proc.stdout.read(LOG_CHUNK)
                if not chunk:
                    break
                queue.put(chunk)
        finally:
            queue.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    lines = []
    # 停滞超时：每收到一块输出就续期，正常长任务不会被墙钟误杀。
    last = [time.monotonic()]
    acc = _ProgressLogAccumulator(job, progress_base, progress_span)

    def _flush_line(line):
        lines.append(line)
        if line.strip():
            _job_log(job, line)

    try:
        while True:
            remaining = last[0] + timeout - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            # 取消自检：/api/cancel 读进程表与这里写 job["proc"] 之间有窄竞态，
            # 轮询兜底保证 cancelled 置位后至多 0.5 秒内杀掉子进程。
            if job.get("cancelled"):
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
            # 进度解析 + 退格日志行 + 尾巴防截断 + logbuf 封顶统一在累加器里。
            for line in acc.feed(chunk):
                _flush_line(line)
        for line in acc.flush():
            _flush_line(line)
        proc.wait(timeout=max(0.001, last[0] + timeout - time.monotonic()))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise RuntimeError("7-Zip 处理停滞超时（超过 %d 秒没有任何输出）" % timeout)
    finally:
        _job_update(job, proc=None, procs=[])
    if job.get("cancelled"):
        raise RuntimeError("任务已取消")
    return proc.returncode, "\n".join(lines)

def _pump_pipeline(job, procs, timeout=None, stream=None, log=None,
                   collect=False, deadline=None, parse_percent=False,
                   progress_base=0, progress_span=100):
    """多进程管道的带 deadline 等待（与 run7z 同款超时防护）。

    - stream: 要逐行读取的 stdout（通常是管道最后一个进程的 stdout）；None 表示仅等待进程。
    - log: 可选列表（一般为 job["log"]），仅非空行追加进去。
    - collect: 是否收集全部行并以 "\\n" 拼接返回。
    - parse_percent=True：按二进制块读流，正则解析 -bsp1 的百分比写 job["progress"]
      （映射到 progress_base..progress_base+progress_span），日志按退格符取最终显示文本。
      与 run7z 的进度分支一致：7-Zip 的进度用退格符覆盖刷新、无换行，逐行读会积压到退出。
    - 超时是「停滞超时」：只要管道还在吐输出就续期，正常长任务（大包分卷压缩）
      不会被墙钟误杀；只有连续 timeout 秒无任何输出才判定卡死。
    - 任一环节超时都 kill 全部 procs 并回收，清理 job 的 proc/procs 状态，
      抛不带 argv（明文密码）的 RuntimeError。
    """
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
            _job_log(job, line)

    def _flush_line(raw):
        line = raw.rstrip("\r")
        if parse_percent:
            # 退格刷新的进度段在终端上最终只显示最后一段，避免日志堆满 "0% 45%"。
            if "\x08" in line:
                line = line.rsplit("\x08", 1)[-1]
        _append_line(line)

    # parse_percent 分支的进度/日志解析统一走累加器，与 run7z 同一份实现。
    acc = _ProgressLogAccumulator(job, progress_base, progress_span)
    try:
        if stream is not None:
            q = _queue.Queue()
            if parse_percent:
                # 二进制块读，避免 \x08 刷新的进度积压到退出。
                # 管道若以 text=True 打开（tar 流式压缩），读到的仍是 str；
                # 这里统一转成 bytes，后续按字节解析进度才不会类型混用。
                def _reader():
                    try:
                        while True:
                            chunk = stream.read(LOG_CHUNK)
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
                if job is not None and job.get("cancelled"):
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
        _job_update(job, proc=None, procs=[])
    return "\n".join(lines)

