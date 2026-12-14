#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YuZip 后端：fnOS 网关后的 Unix-socket HTTP 服务，仅用标准库。

压缩交给内置 7zzs；旧式编码文件名的 ZIP 走 zipfile，以便按代码页修复乱码。
"""

import bisect
import collections
import contextlib
import ctypes
import ctypes.util
import queue as _queue
import hashlib
import hmac
import io as _io
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler

# 可选依赖，缺失时回退到内置的字节评分逻辑。
try:
    from charset_normalizer import from_bytes as charset_from_bytes
except ImportError:
    charset_from_bytes = None

# AES 后端优先级：pycryptodome → libcrypto EVP → openssl CLI → 纯 Python。
try:
    from Crypto.Cipher import AES as _PyCryptoAES
except ImportError:
    _PyCryptoAES = None
_AES_ECB_CACHE = {}       # key -> 可复用的 ECB cipher（无需每次重新做密钥扩展）
_AES_ECB_CACHE_MAX = 16
_CACHE_LOCK = threading.RLock()  # 保护下列共享缓存的读写与淘汰
_EVP_AES = None           # libcrypto EVP 函数集（首次使用时初始化）
_EVP_AES_FAILED = False   # 初始化失败后不再重试，避免每次解密都去 dlopen

APP_NAME = "com.yu.yuzip"
APPDEST = os.environ.get("TRIM_APPDEST", os.path.dirname(os.path.abspath(__file__)))
WWW_DIR = os.environ.get("YUZIP_WWW", os.path.join(APPDEST, "www"))
SEVENZ = os.environ.get("YUZIP_7Z", os.path.join(APPDEST, "bin", "7zzs"))
GATEWAY_PREFIX = os.environ.get("GATEWAY_PREFIX", "/app/com-yu-yuzip").rstrip("/")
SOCKET_PATH = os.environ.get("SOCKET_PATH", os.path.join(APPDEST, "app.sock"))
# socket 访问模式：默认仅属主可访问，网关以其他用户运行时可用环境变量放宽。
SOCKET_MODE = int(os.environ.get("YUZIP_SOCKET_MODE", "0o600"), 8)
API_SOCKET = "/var/run/trim_open_gateway_apiscope.socket"

VOL_RE = re.compile(r"^/vol\d+(/|$)")
VOL_ROOT_RE = re.compile(r"^/vol\d+$")

def valid_uid(uid):
    """网关 uid 必须是纯数字，避免 isdigit 接受 unicode 数字后 int() 行为不一致。"""
    return bool(re.fullmatch(r"[0-9]+", str(uid or "")))
JOBS = {}
JOBS_LOCK = threading.Lock()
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

# 任务并行
# 最多并行 get_parallel() 个 heavy 任务，其余排队；上限可持久化。
DEFAULT_PARALLEL = 3
PARALLEL_MIN, PARALLEL_MAX = 1, 16
# 持久化在运行数据目录（TRIM_PKGVAR 由 fnOS 注入）。
PARALLEL_FILE = os.environ.get("YUZIP_PARALLEL_FILE", os.path.join(
    os.environ.get("TRIM_PKGVAR") or APPDEST,
    "parallel.json"))
PARALLEL_LOCK = threading.Lock()
# 内存缓存一份，避免 /api/jobs 每秒轮询都读盘。
_PARALLEL_CACHE = None

# 并发槽位
# heavy：7z/xz 等自带多线程的进程（含自动/多线程解压），多开只增抢核，用界面配置的上限。
# light：zip/tar.gz 与单线程解压，按核数放宽。
LIGHT_MAX = 16          # light 上限，防止核数很多时一次起太多进程
LIGHT_TASK_MB = 160     # 单个 light 任务的经验内存峰值
HEAVY_FMTS = frozenset((
    "7z", "xz", "txz", "tar.xz", "bz2", "tbz2", "tar.bz2",
    "zst", "zstd", "tzst", "tar.zst",
))

_JOB_QUEUE = collections.deque()   # (任务号, 函数, 参数, 槽位类别)
_RUNNING = 0           # heavy 占用数
_RUNNING_LIGHT = 0     # light 占用数
_MEM_CACHE = None      # (monotonic, 可用内存 MB)，避免轮询反复读 /proc
# 下列缓存用 OrderedDict 实现真 LRU：命中 move_to_end，超限淘汰最久未用项。均在 _CACHE_LOCK 下访问。
_FORMAT_CACHE = collections.OrderedDict()  # 路径 -> ((大小, mtime_ns), 格式)
_FORMAT_CACHE_MAX = 256  # 缓存上限，防止长期运行后无限增长
# 前缀探测要读尾部 64 KiB，按 (大小, mtime_ns) 缓存。
_ZIP_PREFIX_CACHE = collections.OrderedDict()
_ZIP_PREFIX_CACHE_MAX = 256
# RAR 前缀探测要扫描最多 4 MiB，同样按 (大小, mtime_ns) 缓存。
_RAR_PREFIX_CACHE = collections.OrderedDict()
_RAR_PREFIX_CACHE_MAX = 256
# ZIP 名称是否需代码页修复：按 (realpath, 大小, mtime_ns) 缓存判定，
# 避免同一次解压在列目录、体积守卫、代码页探测里反复全量扫中央目录。
_CODEPAGE_CACHE = collections.OrderedDict()
_CODEPAGE_CACHE_MAX = 128

def _lru_get(cache, key, miss=None):
    """命中则把 key 移到末尾并返回 (True, value)；未命中返回 (False, miss)。须持锁调用。"""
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
    except Exception:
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
    """可用 CPU 数：优先按进程亲和性取，容器/cgroup 限制下也能拿到真实核数。"""
    try:
        n = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        n = os.cpu_count() or 4
    return max(1, n)

def available_mb():
    """Linux 可用内存 MB，取不到返回 None。缓存 2 秒，避免轮询反复读 /proc。"""
    global _MEM_CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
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
    with _CACHE_LOCK:
        _MEM_CACHE = (now, value)
    return value

def light_limit(running_heavy=0):
    """light 并发上限：heavy 吃核，按「heavy 数 + 1」平分；内存紧张时收缩防 OOM。"""
    cores = cpu_count()
    limit = min(LIGHT_MAX, cores)
    free = available_mb()
    if free is not None and free > 0:
        limit = min(limit, max(1, free // LIGHT_TASK_MB))
    if running_heavy:
        limit = min(limit, max(1, cores // (running_heavy + 1)))
    return max(1, limit)

def parse_threads(value):
    """把前端线程数参数收敛成 int；0/空/非法都视为「自动」（0）。"""
    try:
        return int(value) if value not in (None, "", 0, "0") else 0
    except (TypeError, ValueError):
        return 0

def job_slot_kind(fn, params):
    """按格式/线程数判断槽位类别：heavy 自身多线程占满核，light 单线程可多开。不嗅探文件。"""
    name = getattr(fn, "__name__", "")
    if name == "do_extract":
        # 解压的 -mmt 来自用户线程选择：显式 1 线程才可多开；自动/多线程会吃满核，
        # 必须跟着解压包一起限制并发，否则多个 light 解压各占全核导致超订阅。
        return "light" if parse_threads(params.get("threads")) == 1 else "heavy"
    if name != "do_archive":
        return "light"
    fmt = (params.get("fmt") or "7z").strip().lower()
    if fmt == "zip":        # 自研 ZIP 写入器是单线程的
        return "light"
    return "heavy" if fmt in HEAVY_FMTS else "light"

# 辅助函数

def log(msg):
    # 命令可能带原始字节，先转成可编码文本再记录。
    try:
        msg = "%s" % msg
    except Exception:
        pass
    print("[YuZip] %s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), json_safe(msg)), flush=True)

def json_safe(obj):
    """递归把字符串中的原始字节转成专用区文本，保证响应能编码成 JSON。"""
    if isinstance(obj, str):
        return pua_escape(obj)
    if isinstance(obj, dict):
        # 大列表里绝大多数值是不可变标量，直接复用省掉一整轮递归调用。
        return {json_safe(k): (json_safe(v) if isinstance(v, (str, dict, list, tuple)) else v)
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [json_safe(v) if isinstance(v, (str, dict, list, tuple)) else v
                for v in obj]
    return obj

def json_response(handler, code, obj):
    body = json.dumps(json_safe(obj), ensure_ascii=False).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)

def error(handler, code, message, **extra):
    payload = {"ok": False, "error": message}
    payload.update(extra)
    json_response(handler, code, payload)

class PasswordRequired(Exception):
    """压缩包需要密码时抛出，前端据此弹出密码框而不是红字错误。"""

    def __init__(self, message, encrypted=True):
        super(PasswordRequired, self).__init__(message)
        self.encrypted = encrypted

def read_json(handler):
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        raise ValueError("invalid Content-Length")
    if length <= 0 or length > MAX_BODY:
        raise ValueError("request body too large")
    raw = handler.rfile.read(length)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON object expected")
    return data

def safe_path(path, must_exist=False):
    """校验用户（前端）提供的 /volN/... 路径。"""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("路径不能为空")
    path = path.strip()
    if not path.startswith("/"):
        raise ValueError("路径必须是 /volN/... 开头的绝对路径")
    norm = os.path.normpath(path)
    if not VOL_RE.match(norm) or VOL_ROOT_RE.match(norm):
        raise ValueError("只允许访问 /volN/ 存储路径（不能直接使用卷根目录）")
    real = os.path.realpath(norm)
    if not VOL_RE.match(real) or VOL_ROOT_RE.match(real):
        raise ValueError("路径指向存储区域之外")
    if must_exist and not os.path.exists(real):
        raise ValueError("路径不存在: %s" % path)
    # 返回解析后的 realpath，让校验与后续读写针对同一个名称。
    return real

def recheck_path(path):
    """写入前复核：校验后父目录若被换成软链指向别处，立即拒绝。

    path 来自 safe_path，已是 realpath；若期间有上级目录被替换成符号链接，
    重新求 realpath 会与传入值不一致，据此拦下 TOCTOU 越界写。
    """
    if os.path.realpath(path) != path:
        raise ValueError("目标路径在校验后发生变化，已取消: %s" % path)

def stat_sources(paths, uid):
    """返回每个源文件的大小/类型信息，以便界面显示文件列表。"""
    if not isinstance(paths, list):
        raise ValueError("paths 必须是数组")
    if len(paths) > STAT_MAX_PATHS:
        raise ValueError("一次最多统计 %d 个路径" % STAT_MAX_PATHS)
    out = []
    for raw in paths:
        item = {"path": raw, "size": 0, "files": 0, "dir": False, "error": ""}
        try:
            p = safe_path(raw, must_exist=True)
            item["path"] = p
            if acl_denied(p, uid, "read"):
                raise ValueError("没有读取权限")
            if os.path.isdir(p):
                item["dir"] = True
                for root, _dirs, files in os.walk(p):
                    for name in files:
                        if item["files"] >= STAT_MAX_FILES:
                            item["error"] = "目录文件过多，仅统计前 %d 个" % STAT_MAX_FILES
                            break
                        try:
                            item["size"] += os.path.getsize(os.path.join(root, name))
                            item["files"] += 1
                        except OSError:
                            pass
                    if item["files"] >= STAT_MAX_FILES:
                        break
            else:
                item["size"] = os.path.getsize(p)
                item["files"] = 1
        except Exception as exc:
            item["error"] = str(exc)
        out.append(item)
    return out

def authorized_roots(uid):
    """列出当前用户可访问的存储根，供浏览器快捷跳转。

    只枚举卷根与用户主目录（不扫全盘），逐个按 ACL 与真实访问能力复核。
    """
    roots = []
    seen = set()
    uid_text = str(uid)

    def add(path, label):
        if path in seen or not os.path.isdir(path):
            return
        try:
            if acl_denied(path, uid, "read"):
                return
        except Exception:
            return
        seen.add(path)
        roots.append({"path": path, "label": label})

    for number in range(1, 10):
        root = "/vol%d" % number
        if not os.path.isdir(root):
            continue
        add(root, "卷 %d" % number)
        home = os.path.join(root, uid_text)
        if os.path.isdir(home):
            add(home, "卷 %d · 用户目录" % number)
    return roots

def browse_dirs(path, uid):
    """列出 /volN/... 下的文件或文件夹供路径选择器使用；允许卷根与用户主目录根本身。"""
    if not path:
        for vol in range(1, 10):
            guess = "/vol%d/%d" % (vol, int(uid)) if valid_uid(uid) else "/vol%d/1000" % vol
            if os.path.isdir(guess):
                path = guess
                break
        if not path:
            raise ValueError("找不到可浏览的目录")
    path = os.path.normpath(path.strip())
    if not VOL_RE.match(path) and not VOL_ROOT_RE.match(path):
        raise ValueError("只能浏览 /volN/ 下的目录")
    real = os.path.realpath(path)
    if not VOL_RE.match(real) and not VOL_ROOT_RE.match(real):
        raise ValueError("路径指向存储区域之外")
    if not os.path.isdir(real):
        raise ValueError("不是目录: %s" % path)
    entries = []
    # 一次 scandir 同时拿名字与类型；DirEntry.is_dir/is_file 内部缓存 stat，
    # 避免旧写法「listdir + 每条目 isdir + isfile」的 2N 次额外系统调用。
    try:
        with os.scandir(real) as it:
            scanned = []
            for entry in it:
                if entry.name.startswith("."):
                    continue
                try:
                    is_dir = entry.is_dir()
                    if not (is_dir or entry.is_file()):
                        continue
                except OSError:
                    continue
                scanned.append((entry.name, entry.path, is_dir))
    except OSError as exc:
        raise ValueError("无法读取目录: %s" % exc)
    scanned.sort(key=lambda t: t[0])

    def _visible(item):
        name, child, is_dir = item
        if acl_denied(child, uid, "read"):
            return None
        return {"name": name, "path": child, "dir": is_dir}

    # ACL 查询是网络往返，大目录首次浏览串行会拖到数秒；小并发池摊平延迟。
    todo = scanned
    if len(todo) > 1:
        with ThreadPoolExecutor(max_workers=min(8, len(todo))) as pool:
            entries = [e for e in pool.map(_visible, todo) if e]
    else:
        entries = [e for e in (_visible(t) for t in todo) if e]
    return {"path": real, "entries": entries}

def safe_join(base, member, base_real=None):
    """将一个压缩包成员拼接到 base 下，拒绝目录穿越/绝对路径。

    base_real 可由批量调用方预先算好传入，避免逐成员重复 realpath(base)。
    """
    member = member.replace("\\", "/").lstrip("/")
    parts = []
    for part in member.split("/"):
        if part in ("", ".", ".."):
            if part == "..":
                raise ValueError("压缩包包含非法路径: %s" % member)
            continue
        parts.append(part)
    target = os.path.normpath(os.path.join(base, *parts))
    if base_real is None:
        base_real = os.path.realpath(base)
    target_real = os.path.realpath(target)
    if target_real != base_real and not target_real.startswith(base_real + os.sep):
        raise ValueError("压缩包包含越界路径: %s" % member)
    return target_real

def unique_target(path):
    """被占用时按 7-Zip 规则造不冲突的新名字。

    序号插在最后一个扩展名前（a.tar.gz → a.tar_1.gz）；无扩展名或点开头时接末尾。
    """
    if not os.path.exists(path):
        return path
    folder, name = os.path.split(path)
    stem, ext = os.path.splitext(name)
    number = 1
    while True:
        candidate = os.path.join(folder, "%s_%d%s" % (stem, number, ext))
        if not os.path.exists(candidate):
            return candidate
        number += 1

# 7-Zip 无法解码的名字有两种表示：旧版映射到专用区 U+EF00+byte，
# 26.x 透传原始字节（Python 解码成代理转义 U+DC80..U+DCFF）。
PUA_BASE = 0xEF00

def has_raw_bytes(name):
    """当名称携带的是无法解码的文件名字节而非文本时为 True。"""
    # 纯 ASCII 名不可能落入 PUA/代理转义区，走快路径省掉逐字符 ord()。
    if name.isascii():
        return False
    return any(0xEF00 <= ord(ch) <= 0xEFFF or 0xDC80 <= ord(ch) <= 0xDCFF
               for ch in name)

def pua_escape(name):
    """把名称中的原始字节暂存为专用区文本（U+EF00+byte），以便编码成 JSON。

    必须整名转换：旧式编码里某些字节序列本身合法 UTF-8，只改代理字符会丢字节。
    """
    # ASCII 名不含代理转义字节，直接返回；列表里绝大多数条目走这条路径。
    if name.isascii():
        return name
    if not any(0xDC80 <= ord(ch) <= 0xDCFF for ch in name):
        return name
    return "".join(chr(b) if b < 0x80 else chr(PUA_BASE + b)
                   for b in name_to_bytes(name))

def name_to_bytes(name):
    """把 7-Zip 列表中的名称还原为压缩包里存储的原始字节。"""
    if any(0xEF00 <= ord(ch) <= 0xEFFF for ch in name):
        out = bytearray()
        for ch in name:
            code = ord(ch)
            if 0xEF00 <= code <= 0xEFFF:
                out.append(code - PUA_BASE)
            elif code < 0x80:
                out.append(code)
            else:
                out += ch.encode("utf-8", "surrogateescape")
        return bytes(out)
    if any(0xDC80 <= ord(ch) <= 0xDCFF for ch in name):
        return name.encode("utf-8", "surrogateescape")
    try:
        return name.encode("utf-8")
    except UnicodeEncodeError:
        return name.encode("cp437", "replace")

def fix_name(name, codec, from_bytes=False):
    """按选定代码页重新解码成员名（7-Zip 给出的名称可能是 PUA 或代理转义）。"""
    if not codec or codec.lower() in ("utf-8", "utf8", "auto"):
        return pua_escape(name)
    try:
        if from_bytes:
            return name_to_bytes(name).decode(codec)
        return name.encode("cp437").decode(codec)
    except (UnicodeEncodeError, UnicodeDecodeError, LookupError):
        return pua_escape(name)

def looks_garbled(name):
    """当列表中的名称不是纯文本（即字节并非 UTF-8）时为 True。"""
    # ASCII 名既无 PUA/代理字符，也不含正则要求的 \x80-\xff 后继，直接判定。
    if name.isascii():
        return False
    return has_raw_bytes(name) or any(0x2500 <= ord(ch) <= 0x259F for ch in name) or bool(
        re.search(r"[ÃÂÐÑÒÓÔÕÖØÙÚÛÜÝÞß][\x80-\xff]", name)
    )

CODEPAGES = ("gbk", "gb18030", "big5", "cp932", "cp949", "cp850", "cp437")

def score_decoded(text):
    """粗评解码结果像不像真实文件名：汉字加分，半角片假名、控制字符、未知区段扣分。"""
    score = 0
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or 0x7F <= cp <= 0x9F:
            score -= 5
        elif 0xFF61 <= cp <= 0xFF9F:
            # 半角片假名：CP932 误吞 GBK 字节时的典型产物。
            score -= 3
        elif 0x3040 <= cp <= 0x30FF:
            score += 1  # 真正的假名
        elif 0x4E00 <= cp <= 0x9FFF or 0x3400 <= cp <= 0x4DBF:
            score += 3
        elif 0xAC00 <= cp <= 0xD7AF:
            score += 3
        elif cp >= 0xF900:
            score -= 2  # 专用区/兼容性副产物
    return score

# 面向中文 Windows 生成的旧式压缩包，得分相同时优先 GBK/Big5。
CODEPAGE_PRIOR = {"gbk": 2, "big5": 1}

def score_codepages(byte_names):
    """用内置评分从候选代码页里挑出最能解释这批原始字节名的那个。

    byte_names 是一串 bytes（原始文件名字节），返回 (最佳编码, 得分)。
    pick_codepage 的回退路径与 repair_extracted_names 共用这里，避免两处
    各写一遍 CODEPAGES × score_decoded 循环。
    """
    best, best_score = "", 0
    for codec in CODEPAGES:
        score = CODEPAGE_PRIOR.get(codec, 0)
        for name in byte_names:
            try:
                decoded = name.decode(codec)
            except (UnicodeDecodeError, LookupError):
                continue
            score += score_decoded(decoded)
        if score > best_score:
            best, best_score = codec, score
    return best, best_score

def pick_codepage(names):
    """选出最能解释这些名称字节的代码页；优先 charset_normalizer，缺失时用内置评分。"""
    if not names:
        return ""
    if charset_from_bytes is not None:
        # 拼接所有名称的原始字节再判定，单个短文件名统计信息不足。
        blob = b"\n".join(name_to_bytes(n) for n in names if n)
        if blob:
            try:
                matches = charset_from_bytes(blob).best()
                if matches and matches.encoding:
                    enc = matches.encoding.lower().replace("_", "-")
                    aliases = {"gb2312": "gbk", "cp936": "gbk", "gb18030": "gb18030",
                               "big5": "big5", "cp950": "big5", "shift-jis": "cp932",
                               "shift_jis": "cp932", "cp932": "cp932", "euc-kr": "cp949",
                               "cp949": "cp949"}
                    if enc in aliases:
                        return aliases[enc]
            except Exception:
                pass
    best, _ = score_codepages([name_to_bytes(n) for n in names if n])
    return best

def guess_codepage(entries):
    """为含有无法解码名称的列表挑选旧式代码页。"""
    return pick_codepage([e.get("Path", "") for e in entries if has_raw_bytes(e.get("Path", ""))])

def codepage_choices():
    return [
        {"value": "", "label": "自动 / UTF-8（默认）"},
        {"value": "gbk", "label": "GBK / CP936（简体中文）"},
        {"value": "gb18030", "label": "GB18030（简体中文扩展）"},
        {"value": "big5", "label": "Big5 / CP950（繁体中文）"},
        {"value": "cp932", "label": "Shift-JIS / CP932（日文）"},
        {"value": "cp949", "label": "EUC-KR / CP949（韩文）"},
        {"value": "cp437", "label": "CP437（DOS 西欧）"},
        {"value": "cp850", "label": "CP850（DOS 拉丁）"},
    ]

# ACL 查询结果短 TTL 缓存：browse 大目录会对每个条目各做一次 unix-socket 往返，
# 串行下千级条目要数秒且阻塞请求线程。只缓存读模式（写/删权限每次实时查询，收紧安全面）。
ACL_CACHE_TTL = float(os.environ.get("YUZIP_ACL_CACHE_TTL", "10"))
_ACL_CACHE = {}
_ACL_CACHE_LOCK = threading.Lock()

def _acl_cached(cache_key):
    if ACL_CACHE_TTL <= 0:
        return None
    with _ACL_CACHE_LOCK:
        hit = _ACL_CACHE.get(cache_key)
        if hit is None:
            return None
        expires, value = hit
        if expires <= time.monotonic():
            _ACL_CACHE.pop(cache_key, None)
            return None
        return value

def _acl_cache_store(cache_key, value):
    if ACL_CACHE_TTL <= 0:
        return
    with _ACL_CACHE_LOCK:
        _ACL_CACHE[cache_key] = (time.monotonic() + ACL_CACHE_TTL, value)

def check_acl(path, uid, mode="read"):
    """为当前网关用户调用 trim.file.checkUserACL：True 允许、False 拒绝。

    默认拒绝失败关闭；只有显式打开开发开关且没有网关 token 时才返回 None。
    """
    token = os.environ.get("TRIM_API_TOKEN", "")
    if not token:
        if os.environ.get("YUZIP_DEV_NO_ACL", "") in ("1", "true", "yes", "on"):
            # 仅本地开发显式放行；生产缺 token 必须拒绝。
            return None
        log("ACL check: missing TRIM_API_TOKEN, denying")
        return False
    if not valid_uid(uid):
        # 缺/非法网关注入的 uid：既说明请求并非来自网关，也保证下面 int(uid)
        # 不会因非数字或超长数字（Python 3.11+ int 位数上限）抛未捕获异常。
        log("ACL check: missing or invalid X-Trim-Userid, denying")
        return False
    # 读模式走缓存；缓存键含路径，每个条目独立。
    cache_key = ("read", path, uid) if mode == "read" else None
    if cache_key is not None:
        cached = _acl_cached(cache_key)
        if cached is not None:
            return cached
    payload = {
        "reqId": str(int(time.time() * 1000)),
        "req": "trim.file.checkUserACL",
        "appName": APP_NAME,
        "data": {"uid": int(uid), "path": path},
    }
    body = json.dumps(payload).encode("utf-8")
    req = (
        "POST /api/v1/trimapp HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer %s\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n" % (token, len(body))
    ).encode("utf-8") + body
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(API_SOCKET)
        s.sendall(req)
        chunks = []
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        s.close()
        raw = b"".join(chunks)
        payload = raw.split(b"\r\n\r\n", 1)[-1]
        result = json.loads(payload.decode("utf-8", "replace"))
        if result.get("code") != 0:
            log("ACL check failed: %s" % result.get("msg"))
            return False
        data = result.get("data") or {}
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            log("ACL check: unexpected response shape, denying")
            return False
        key = {"read": "readable", "write": "writable", "delete": "deletable"}.get(mode, "readable")
        result = bool(data.get(key, False))
        if cache_key is not None:
            _acl_cache_store(cache_key, result)
        return result
    except Exception as exc:
        # ACL 不可达必须拒绝，不能退化成所有人可读写。
        log("ACL check failed (%s), denying" % exc)
        return False

def nearest_existing(path):
    """向上找到第一个已存在的目录；用于在目标目录尚未创建时检查写权限。"""
    cur = path
    for _ in range(64):
        if os.path.isdir(cur):
            return cur
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return cur
        cur = parent
    return cur

def _check_free_space(dest, need_bytes, job=None):
    """解压前检查目标盘剩余空间，不足则中止并给出明确提示。

    need_bytes 是预估的解压后总体积；再加一层预留空间给文件系统元数据与
    并发写入。取目标目录最近的存在祖先所在分区的 statvfs，兼容 dest 尚不存在
    的情况。statvfs 不可用（Windows 等）时不阻断，交给后续写入报错。
    """
    try:
        st = os.statvfs(nearest_existing(dest))
    except (AttributeError, OSError):
        return
    free = st.f_bavail * st.f_frsize   # 非 root 可用空间才算数
    need = need_bytes + EXTRACT_FREE_MARGIN
    if free >= need:
        return
    msg = ("目标磁盘剩余空间不足：需要约 %s（含 %s 预留），当前仅剩 %s，"
           "已中止解压，请先清理磁盘或更换输出目录"
           % (_human_bytes(need), _human_bytes(EXTRACT_FREE_MARGIN),
              _human_bytes(free)))
    if job is not None:
        job["log"].append(msg)
    raise ExtractLimitExceeded(msg)

def _existing_child_dirs(path, limit=3):
    """取目录下最多 limit 个已存在的子目录，供“授权继承”取证用。"""
    out = []
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        out.append(entry.path)
                except OSError:
                    continue
                if len(out) >= limit:
                    break
    except OSError:
        return []
    return out


def _children_prove_grant(path, uid, mode):
    """网关对“已授权的共享目录根”有已知误报（writable=false，子目录正常）。

    fnOS 的授权按目录树继承，所以抽查最多 3 个已存在子目录：全部可写才认定该
    目录已授权。空目录没有可抽查的子目录、或任一子目录不可写时仍拒绝——
    宁可误拦，也不放行没有授权证据的写入。
    """
    if not os.path.isdir(path):
        return False
    children = _existing_child_dirs(path)
    if not children:
        return False
    if all(check_acl(child, uid, mode) is True for child in children):
        log("ACL: %s 被网关拒绝，但子目录均授予写权限，按授权继承放行" % path)
        return True
    return False


def acl_denied(path, uid, mode="read"):
    """网关 ACL 明确拒绝即拦下；尚未创建的新目标改问最近的已存在父目录。

    不再按属主或进程实际可写兜底：即使管理员/目录所有者，也要先被网关授予该路径
    的权限，否则进程权限会把文件写进没有单独授权的目录。路径不存在时网关同样
    返回 false，因此写入模式落不到目标时，只能以目标所在目录的权限为准，改问最近
    的已存在上级目录一次。开发开关下 check_acl 返回 None，视为放行。

    唯一的例外是网关对已授权共享目录根的已知误报：明确拒绝时，若该目录下已存在
    的子目录全部可写，按授权继承认定该目录已授权（见 _children_prove_grant）。
    该例外仅适用于写"已存在的目录本身"：新建目标（target != path）只能依赖最近
    存在父目录的明确授权，不得用子目录取证——父目录真无权限、仅个别子目录授权时，
    子目录取证会越权放行在父目录里新建文件。
    """
    if check_acl(path, uid, mode) is not False:
        return False
    if mode == "write":
        target = nearest_existing(path)
        if target != path and check_acl(target, uid, mode) is not False:
            return False
        # 子目录取证只对写已存在的目标目录本身生效；新建目标回退到了父目录，
        # 此处不得取证，否则会用子目录授权覆盖父目录的明确拒绝（越权新建）。
        if target == path and _children_prove_grant(target, uid, mode):
            return False
    log("ACL denied: %s uid=%s mode=%s" % (path, uid, mode))
    return True

def mask_secrets(argv):
    """在记录命令行之前隐藏 -p<password> 的值。"""
    out = []
    for arg in argv:
        if isinstance(arg, bytes):
            text = arg.decode("utf-8", "surrogateescape")
            out.append("-p***" if text.startswith("-p") and len(text) > 2 else text)
        elif arg.startswith("-p") and len(arg) > 2:
            out.append("-p***")
        else:
            out.append(arg)
    return " ".join(out)

# 密码库
# 按网关用户分别存储，权限 0600，绝不以明文回传浏览器。

VAULT_FILE = os.environ.get("YUZIP_VAULT", os.path.join(
    os.environ.get("TRIM_PKGVAR") or APPDEST,
    "passwords.json"))
VAULT_KEY_FILE = VAULT_FILE + ".key"
VAULT_LOCK = threading.Lock()
VAULT_MAX = 200
_VAULT_KEY = None

def _vault_key_bytes():
    """0600 的随机密钥文件；兼容首次启动时旧的明文库。"""
    global _VAULT_KEY
    if _VAULT_KEY is not None:
        return _VAULT_KEY
    try:
        with open(VAULT_KEY_FILE, "rb") as fh:
            key = fh.read(32)
        if len(key) < 32:
            raise ValueError("短密钥")
    except (OSError, ValueError):
        key = os.urandom(32)
        directory = os.path.dirname(VAULT_KEY_FILE)
        if directory:
            os.makedirs(directory, exist_ok=True)
        fd = os.open(VAULT_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
    _VAULT_KEY = key
    return key

# 用户目录临时产物日志：.YuZip-over-/.YuZip-aes- 等建在输出/解压目录里，
# /tmp 扫清扫不到；进程崩溃时 job["tempfiles"] 随进程消失，落一条日志到运行数据目录，
# 启动清扫时按文件 mtime 兜底删除。每行一个路径（不含换行的常规路径）。
TEMP_JOURNAL = os.environ.get("YUZIP_TEMP_JOURNAL", os.path.join(
    os.environ.get("TRIM_PKGVAR") or tempfile.gettempdir(),
    "tempfiles.journal"))
_TEMP_JOURNAL_LOCK = threading.Lock()

def _temp_journal_add(path):
    try:
        with _TEMP_JOURNAL_LOCK, open(TEMP_JOURNAL, "a", encoding="utf-8") as fh:
            fh.write(path + "\n")
    except OSError:
        pass

def _temp_journal_remove(path):
    """成功清理后从日志去掉对应行；路径不在日志里时不动文件。"""
    try:
        with _TEMP_JOURNAL_LOCK:
            try:
                with open(TEMP_JOURNAL, "r", encoding="utf-8") as fh:
                    lines = fh.readlines()
            except OSError:
                return
            rest = [ln for ln in lines if ln.rstrip("\n") != path]
            if len(rest) == len(lines):
                return
            with open(TEMP_JOURNAL, "w", encoding="utf-8") as fh:
                fh.writelines(rest)
    except OSError:
        pass

def _unlink_quiet(path):
    """尽力删除；不存在或无权删除时静默忽略（清理路径不应盖过原始错误）。"""
    try:
        os.unlink(path)
        _temp_journal_remove(path)
    except OSError:
        pass

def _vault_ctr_xor(key, iv, data):
    """密码库用的 AES-ECB 计数器流异或：iv 按大端整数从 1 递增（与老版本密码库格式兼容）。"""
    stream = b"".join(_aes_ecb_encrypt(key, (int.from_bytes(iv, "big") + i).to_bytes(16, "big"))
                      for i in range(1, len(data) // 16 + 2))
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream[:len(data)], "big")).to_bytes(len(data), "big")

def _cleanup_truncated_zip(out, job):
    """写 ZIP 失败时删掉截断包，但绝不删运行前就存在的用户文件。"""
    preexisting = job.get("_preexisting") or set()
    if os.path.basename(out) not in preexisting:
        _unlink_quiet(out)

def _vault_dec(value):
    """密文为 base64(iv+密文)，明文兼容旧库。"""
    if not isinstance(value, str):
        return value
    if not value.startswith("enc:"):
        return value
    try:
        import base64
        raw = base64.b64decode(value[4:])
        if len(raw) <= 16:
            return ""
        key = _vault_key_bytes()
        iv, body = raw[:16], raw[16:]
        return _vault_ctr_xor(key, iv, body).decode("utf-8")
    except Exception:
        return ""

def _vault_enc(text):
    import base64
    if not isinstance(text, str) or not text:
        return text
    key = _vault_key_bytes()
    iv = os.urandom(16)
    data = text.encode("utf-8")
    cipher = _vault_ctr_xor(key, iv, data)
    return "enc:" + base64.b64encode(iv + cipher).decode("ascii")

def _vault_load():
    """读库并把密码解成明文，兼容旧版未加密的条目。"""
    try:
        with open(VAULT_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    for items in data.values():
        if not isinstance(items, list):
            continue
        for it in items:
            if isinstance(it, dict) and "password" in it:
                it["password"] = _vault_dec(it["password"])
    return data

def _vault_save(data):
    """落盘前把密码加密，磁盘上不保留明文。"""
    directory = os.path.dirname(VAULT_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)
    stored = {}
    for key, items in data.items():
        if not isinstance(items, list):
            stored[key] = items
            continue
        entry_list = []
        for it in items:
            if isinstance(it, dict) and "password" in it:
                clone = dict(it)
                clone["password"] = _vault_enc(it["password"])
                entry_list.append(clone)
            else:
                entry_list.append(it)
        stored[key] = entry_list
    fd, tmp = tempfile.mkstemp(prefix=".YuZip-vault-", dir=directory)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(stored, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, VAULT_FILE)
    try:
        os.chmod(VAULT_FILE, 0o600)
    except OSError:
        pass

def _vault_key(uid):
    return str(uid or 0)

def vault_list(uid):
    """某个用户已保存的密码条目（包含密码：用户自己拥有这些密码）。"""
    with VAULT_LOCK:
        items = _vault_load().get(_vault_key(uid)) or []
    return [it for it in items if isinstance(it, dict) and it.get("password")]

def vault_remember(uid, password, label=""):
    """保存一次密码；已存在则原样保留该条目，不覆盖用户自定义的备注。"""
    # 密码原样保存，首尾空格可能是密码的一部分。
    password = password if password is not None else ""
    if not password:
        return False
    with VAULT_LOCK:
        data = _vault_load()
        key = _vault_key(uid)
        items = data.get(key) or []
        entry = None
        for it in items:
            if isinstance(it, dict) and it.get("password") == password:
                entry = it
                break
        is_new = entry is None
        if is_new:
            entry = {"id": uuid.uuid4().hex[:10], "password": password,
                     "label": (label or "未命名").strip()}
            items.append(entry)
        data[key] = items[-VAULT_MAX:]
        _vault_save(data)
    # 返回是否新建，界面据此区分「已存入」与「已存在」。
    return is_new

def vault_update(uid, entry_id, password, label):
    """按条目 id 修改密码或备注；密码不能为空，且改后不能与别的条目重复。"""
    # 同 vault_remember：密码不裁剪。
    password = password if password is not None else ""
    if not password:
        return False
    with VAULT_LOCK:
        data = _vault_load()
        key = _vault_key(uid)
        items = data.get(key) or []
        target = None
        for it in items:
            if isinstance(it, dict) and it.get("id") == entry_id:
                target = it
                break
        if target is None:
            return False
        # 与别的条目重复时删掉那条，避免重复密码。
        items = [it for it in items
                 if it is target or not (isinstance(it, dict) and it.get("password") == password)]
        target["password"] = password
        if label is not None:
            target["label"] = (label or "未命名").strip()
        data[key] = items
        _vault_save(data)
        return True

def vault_forget(uid, entry_id):
    with VAULT_LOCK:
        data = _vault_load()
        key = _vault_key(uid)
        items = [it for it in (data.get(key) or [])
                 if not (isinstance(it, dict) and it.get("id") == entry_id)]
        data[key] = items
        _vault_save(data)
    return True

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
        for m in re.finditer(rb"(\d{1,3})\s*%", scan):
            val = int(m.group(1))
            if 0 <= val <= 100:
                mapped = self.base + int(val * self.span / 100)
                if self.job is not None and mapped > self.job["progress"]:
                    self.job["progress"] = mapped
        self.tail = scan[-8:]  # 防 "4" 与 "5%" 被切到两个块
        self.logbuf += chunk.decode("utf-8", "surrogateescape")
        lines = []
        while "\n" in self.logbuf:
            raw, self.logbuf = self.logbuf.split("\n", 1)
            lines.append(self._final_line(raw))
        if len(self.logbuf) > 65536:
            self.logbuf = self.logbuf.rsplit("\x08", 1)[-1][-4096:]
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
        if job is not None:
            job["proc"] = proc
        chunks = []
        # last[0] 记录最近一次有输出/进度的时刻，用于停滞超时续期。
        last = [time.monotonic()]

        def _reader():
            try:
                while True:
                    chunk = proc.stdout.read(1 << 16)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    last[0] = time.monotonic()
            except Exception:
                pass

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
                reader.join(timeout=min(0.5, remaining))
            proc.wait(timeout=max(0.001, last[0] + timeout - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            # 异常字符串带完整 argv（含 -p明文密码），不能冒泡到 job["error"]。
            raise RuntimeError("7-Zip 处理停滞超时（超过 %d 秒没有任何输出）" % timeout) from None
        finally:
            if job is not None:
                job["proc"] = None
        if job is not None and job.get("cancelled"):
            raise RuntimeError("任务已取消")
        return proc.returncode, "".join(chunks)
    # -bsp1 进度用退格覆盖刷新、无换行，故按二进制块读取：正则从块中取百分比
    # （块间保留尾部防截断），日志按 \n 还原并截掉退格段，避免进度污染日志。
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, bufsize=0)
    job["proc"] = proc
    queue = _queue.Queue()

    def _reader():
        try:
            while True:
                chunk = proc.stdout.read(1 << 16)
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
            job["log"].append(line)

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
        job["proc"] = None
        job["procs"] = []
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
            log.append(line)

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
                            chunk = stream.read(1 << 16)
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
        if job is not None:
            job["proc"] = None
            job["procs"] = []
    return "\n".join(lines)

def _dos_datetime(ts):
    t = time.localtime(ts)
    if t.tm_year < 1980:
        return 0, 0x21  # 1980-01-01 00:00:00
    # DOS 日期年份上限 2107（7 位），超出会溢出到非法日期。
    year = min(t.tm_year, 2107)
    ddate = ((year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    dtime = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2)
    return dtime, ddate

def _zip_entries_from_sources(sources):
    """把待压缩路径展开为 (源路径, 归档成员名, 是否目录) 列表；目录按稳定顺序遍历。"""
    entries = []
    for src in sources:
        if os.path.isdir(src):
            base = os.path.basename(os.path.normpath(src))
            for root, dirs, files in os.walk(src):
                dirs.sort()
                rel_root = os.path.relpath(root, src).replace(os.sep, "/")
                if rel_root == ".":
                    rel_root = ""
                # 目录记录用于保留空文件夹（ZIP 以结尾斜杠识别）。
                arc_dir = (base + ("/" + rel_root if rel_root else "") + "/") if base else (rel_root + "/" if rel_root else "")
                if arc_dir:
                    entries.append((root, arc_dir, True))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, src).replace(os.sep, "/")
                    entries.append((full, (base + "/" + rel) if base else rel, False))
        else:
            entries.append((src, os.path.basename(src), False))
    return entries

def zip_archive_with_codec(job, sources, out, codec, level=6, volume=None):
    """用 Python 直接写 ZIP 头，使成员名保持 GBK/Big5 等原始字节（UTF-8 标志位清零）。"""
    import struct
    import zlib

    try:
        "测试".encode(codec)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("无效的文件名编码: %s" % codec)
    if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
        raise ValueError("传统编码 ZIP 不支持分卷；如需分卷请选择 UTF-8 或 7z 格式")

    entries = _zip_entries_from_sources(sources)
    if not entries:
        raise ValueError("没有可压缩的文件")
    # 传统 ZIP 尾部 32 位大小/偏移，越界直接拒绝，不写 ZIP64。
    if len(entries) > 65535:
        raise ValueError("文件数量超过 65535 个，GBK 编码的 ZIP 无法记录；请改用 UTF-8 编码或 7z 格式")
    total_bytes = 0
    for full, _arc, is_dir in entries:
        if is_dir:
            continue
        try:
            total_bytes += os.path.getsize(full)
        except OSError:
            pass
        if total_bytes > 0xFFFFFFFE:
            raise ValueError("总大小超过 4 GB，GBK 编码的 ZIP 无法记录；请改用 UTF-8 编码或 7z 格式")
    total = max(1, len(entries))
    level = max(1, min(9, int(level or 6)))

    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        _write_zip(fh_path=out, entries=entries, codec=codec, level=level, job=job,
                   total=total)
    except Exception:
        _cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "filenameEncoding": codec,
            "method": "raw-zip-headers(deflate)", "count": len(entries)}

def _write_zip(fh_path, entries, codec, level, job, total):
    import struct
    import zlib

    with open(fh_path, "wb") as fh:
        central = []
        for i, (full, arc, is_dir) in enumerate(entries):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            try:
                name = arc.encode(codec)
            except UnicodeEncodeError:
                raise ValueError("文件名「%s」含有 %s 无法表示的字符（如 emoji），请改用 UTF-8 编码" % (arc, codec))
            st = os.stat(full)
            if is_dir:
                dtime, ddate = _dos_datetime(st.st_mtime)
                offset = fh.tell()
                fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, dtime, ddate,
                                     0, 0, 0, len(name), 0) + name)
                central.append((name, 0, 0, 0, offset, dtime, ddate, True))
                job["progress"] = int((i + 1) * 100 / total)
                continue
            dtime, ddate = _dos_datetime(st.st_mtime)
            offset = fh.tell()
            # 本地文件头：deflate，不设置 UTF-8 标志，占位符稍后修补
            fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 8, dtime, ddate,
                                 0, 0, 0, len(name), 0) + name)
            co = zlib.compressobj(level, zlib.DEFLATED, -15)
            crc = 0
            csize = 0
            usize = 0
            with open(full, "rb") as sf:
                while True:
                    chunk = sf.read(1024 * 1024)
                    if not chunk:
                        break
                    if job.get("cancelled"):
                        raise RuntimeError("任务已取消")
                    usize += len(chunk)
                    crc = zlib.crc32(chunk, crc)
                    data = co.compress(chunk)
                    if data:
                        fh.write(data)
                        csize += len(data)
            tail = co.flush()
            fh.write(tail)
            csize += len(tail)
            crc &= 0xFFFFFFFF
            end = fh.tell()
            fh.seek(offset + 14)
            fh.write(struct.pack("<3L", crc, csize, usize))
            fh.seek(end)
            central.append((name, crc, csize, usize, offset, dtime, ddate, False))
            job["progress"] = int((i + 1) * 100 / total)
            job["log"].append(arc)

        cd_start = fh.tell()
        for name, crc, csize, usize, offset, dtime, ddate, is_dir in central:
            method = 0 if is_dir else 8
                # 创建者设为 UNIX (3)，external_attr 才能携带真实 mode 位。
            made_by = (3 << 8) | 20
            ext_attr = ((0o40755 if is_dir else 0o100644) & 0xFFFF) << 16
            fh.write(struct.pack("<4s6H3L5H2L", b"PK\x01\x02", made_by, 20, 0, method,
                                 dtime, ddate, crc, csize, usize, len(name), 0, 0, 0, 0,
                                 ext_attr, offset) + name)
        cd_size = fh.tell() - cd_start
        fh.write(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(central), len(central),
                             cd_size, cd_start, 0))

def zip_archive_aes(job, sources, out, password, encoding="gbk", level=6):
    """用 WinZip AES-256 写加密 ZIP，密码按指定编码派生密钥。

    7-Zip 的 -p 只按 UTF-8 派生，与老工具互操作只能自写：
    method=99 + 0x9901(strength=3)，每成员 salt16+verifier2+AES-CTR+HMAC-SHA1(10)。
    """
    import struct
    import zlib

    try:
        pwbytes = password.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)

    entries = []
    for src in sources:
        if os.path.isdir(src):
            base = os.path.basename(os.path.normpath(src))
            for root, dirs, files in os.walk(src):
                dirs.sort()
                rel_root = os.path.relpath(root, src).replace(os.sep, "/")
                if rel_root == ".":
                    rel_root = ""
                arc_dir = (base + ("/" + rel_root if rel_root else "") + "/") if base else (rel_root + "/" if rel_root else "")
                if arc_dir:
                    entries.append((root, arc_dir, True))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    rel = os.path.relpath(full, src).replace(os.sep, "/")
                    entries.append((full, (base + "/" + rel) if base else rel, False))
        else:
            entries.append((src, os.path.basename(src), False))
    if not entries:
        raise ValueError("没有可压缩的文件")
    # 与传统编码 ZIP 同样的 32 位头部限制，不写 ZIP64。
    if len(entries) > 65535:
        raise ValueError("文件数量超过 65535 个；请减少文件或改用 7z 格式")
    total_bytes = 0
    for full, _arc, is_dir in entries:
        if is_dir:
            continue
        try:
            total_bytes += os.path.getsize(full)
        except OSError:
            pass
        if total_bytes > 0xFFFFFFFE:
            raise ValueError("总大小超过 4 GB；请改用 7z 格式")
    total = max(1, len(entries))
    level = max(1, min(9, int(level or 6)))
    # WinZip AES-256：salt 16 字节，派生 66 字节 = key32 + mac32 + verifier2。
    aes_extra = struct.pack("<HHH2sBH", 0x9901, 7, 1, b"AE", 3, 8)
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        with open(out, "wb") as fh:
            central = []
            chunk_size = 1024 * 1024
            for i, (full, arc, is_dir) in enumerate(entries):
                if job.get("cancelled"):
                    raise RuntimeError("任务已取消")
                # 成员名按 UTF-8 存并置 0x800：加密包不需要乱码修复。
                name = arc.encode("utf-8")
                st = os.stat(full)
                dtime, ddate = _dos_datetime(st.st_mtime)
                if is_dir:
                    offset = fh.tell()
                    fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0x800, 0, dtime, ddate,
                                         0, 0, 0, len(name), 0) + name)
                    central.append((name, 0, 0, 0, offset, dtime, ddate, True, 0))
                    job["progress"] = int((i + 1) * 100 / total)
                    continue
                offset = fh.tell()
                salt = os.urandom(16)
                derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000, 66)
                key, mac, verifier = derived[:32], derived[32:64], derived[64:66]
                # 本地头 method=99；compress_size 先占位，写完回填。
                # uncompressed_size 是真实大小。
                fh.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0x801, 99, dtime, ddate,
                                     0, 0, st.st_size, len(name), len(aes_extra))
                         + name + aes_extra + salt + verifier)
                co = zlib.compressobj(level, zlib.DEFLATED, -15)
                ctr = _AES_CTR(key)
                hm = hmac.new(mac, digestmod=hashlib.sha1)
                crc = 0
                usize = 0
                csize = len(salt) + len(verifier)
                with open(full, "rb") as sf:
                    while True:
                        chunk = sf.read(chunk_size)
                        if not chunk:
                            break
                        if job.get("cancelled"):
                            raise RuntimeError("任务已取消")
                        usize += len(chunk)
                        crc = zlib.crc32(chunk, crc)
                        data = co.compress(chunk)
                        if data:
                            # HMAC 覆盖密文，与解压端一致。
                            enc = ctr.decrypt(data)   # CTR 加密与解密是同一操作
                            hm.update(enc)
                            fh.write(enc)
                            csize += len(data)
                tail = co.flush()
                if tail:
                    enc = ctr.decrypt(tail)
                    hm.update(enc)
                    fh.write(enc)
                    csize += len(tail)
                fh.write(hm.digest()[:10])
                csize += 10
                crc &= 0xFFFFFFFF
                end = fh.tell()
                fh.seek(offset + 14)
                fh.write(struct.pack("<3L", crc, csize, st.st_size))
                fh.seek(end)
                central.append((name, crc, csize, st.st_size, offset, dtime, ddate, False, len(aes_extra)))
                job["progress"] = int((i + 1) * 100 / total)
                job["log"].append(arc)

            cd_start = fh.tell()
            for name, crc, csize, usize, offset, dtime, ddate, is_dir, extra_len in central:
                method = 0 if is_dir else 99
                flag = 0x801 if not is_dir else 0x800   # bit0 加密，bit11 标记名称为 UTF-8
                made_by = (3 << 8) | 20
                ext_attr = ((0o40755 if is_dir else 0o100644) & 0xFFFF) << 16
                fh.write(struct.pack("<4s6H3L5H2L", b"PK\x01\x02", made_by, 20, flag, method,
                                     dtime, ddate, crc, csize, usize, len(name), extra_len, 0, 0, 0,
                                     ext_attr, offset) + name + (aes_extra if extra_len else b""))
            cd_size = fh.tell() - cd_start
            fh.write(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(central), len(central),
                                 cd_size, cd_start, 0))
    except Exception:
        _cleanup_truncated_zip(out, job)
        raise
    return {"output": out, "format": "zip", "method": "raw-zip-aes(deflate)",
            "passwordEncoding": encoding, "count": len(entries)}

def _head_bytes(path, n=512):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""

def _tar_octal(raw):
    """解析 tar 头里的八进制字段（NUL/空格结尾），无效返回 None。"""
    raw = raw.split(b"\0", 1)[0].strip()
    if not raw:
        return 0
    try:
        return int(raw, 8)
    except ValueError:
        return None

def is_tar_header(header):
    """判断 512 字节是否为有效 tar 头（v7 无魔数，靠校验和与字段格式确认）。"""
    if len(header) < 512:
        return False
    if header[257:262] == b"ustar":
        return True
    stored = _tar_octal(header[148:156])
    size = _tar_octal(header[124:136])
    if stored is None or size is None or size < 0:
        return False
    name = header[0:100].split(b"\0", 1)[0]
    if not name or any(b < 0x20 for b in name):
        return False
    # typeflag：'\0' 与 '0'~'7' 为普通项，GNU/PAX 扩展头也合法。
    if header[156] not in (0, 48, 49, 50, 51, 52, 53, 54, 55, 76, 75, 120, 103):
        return False
    # tar 校验和：校验和字段按空格算，无符号/带符号求和都要比。
    with_space = header[:148] + b" " * 8 + header[156:]
    unsigned = sum(with_space)
    signed = sum(b - 256 if b >= 128 else b for b in with_space)
    return stored == unsigned or stored == signed

def is_gzip_tar(path):
    """gzip/bzip2/xz 流解压后是 tar 时为 True；只解前 512 字节。"""
    # 必须读满 6 字节，xz 魔数就是 6 字节。
    head = _head_bytes(path, 6)
    if head[:2] == b"\x1f\x8b":
        import gzip
        opener = gzip.open
    elif head[:3] == b"BZh":
        import bz2
        opener = bz2.open
    elif head[:6] == b"\xfd7zXZ\x00":
        import lzma
        opener = lzma.open
    else:
        return ""
    try:
        with opener(path, "rb") as f:
            inner = f.read(512)
    except Exception:
        return ""
    return "tar" if is_tar_header(inner) else ""

def detect_format(path):
    """按魔数（不看扩展名）返回规范化格式标签，未知返回空串；结果按 (大小, mtime) 缓存。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _CACHE_LOCK:
            found, hit = _lru_get(_FORMAT_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    fmt = _detect_format_uncached(path)
    if key is not None:
        with _CACHE_LOCK:
            # 双重检查：并发探测同一路径时只写一次，避免淘汰互相覆盖。
            found, hit = _lru_get(_FORMAT_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
            _lru_put(_FORMAT_CACHE, path, (key, fmt), _FORMAT_CACHE_MAX)
    return fmt

# 魔数认不出时的后缀兜底；复合后缀在前（.tar.gz 先于 .gz）。
SUFFIX_FORMATS = (
    (".tar.gz", "tar.gz"), (".tar.bz2", "tar.bz2"), (".tar.xz", "tar.xz"),
    (".tar.zst", "tar.zst"), (".tgz", "tar.gz"), (".tbz2", "tar.bz2"),
    (".txz", "tar.xz"), (".tzst", "tar.zst"),
    (".zip", "zip"), (".jar", "zip"), (".apk", "zip"), (".docx", "zip"),
    (".xlsx", "zip"), (".pptx", "zip"), (".odt", "zip"), (".ods", "zip"),
    (".odp", "zip"), (".epub", "zip"), (".whl", "zip"),
    (".7z", "7z"), (".rar", "rar"), (".tar", "tar"),
    (".gz", "gzip"), (".bz2", "bzip2"), (".xz", "xz"),
    (".zst", "zstd"), (".zstd", "zstd"), (".cab", "cab"), (".iso", "iso"),
    (".arj", "arj"), (".lzh", "lzh"), (".lha", "lzh"), (".lzma", "lzma"),
    (".wim", "wim"), (".deb", "deb"), (".rpm", "rpm"), (".cpio", "cpio"),
    (".xar", "xar"), (".chm", "chm"), (".hfs", "hfs"), (".dmg", "dmg"),
)

def format_from_suffix(path):
    """魔数识别失败时按扩展名推断压缩包类型；认不出返回空串。"""
    lower = path.lower()
    for suffix, fmt in SUFFIX_FORMATS:
        if lower.endswith(suffix):
            return fmt
    return ""

def detect_with_fallback(path):
    """返回 (格式, 是否由后缀推断)：魔数优先，失败时按后缀兜底，都没有则格式为空。"""
    fmt = detect_format(path)
    if fmt:
        return fmt, False
    suffix_fmt = format_from_suffix(path)
    if suffix_fmt:
        return suffix_fmt, True
    return "", False

def sevenz_type_for(fmt):
    """把内部格式标签换成 7-Zip 的 -t 参数值；复合 tar 流取其外层压缩器。"""
    return {
        "tar.gz": "gzip", "tar.bz2": "bzip2", "tar.xz": "xz", "tar.zst": "zstd",
        "gzip": "gzip", "bzip2": "bzip2", "xz": "xz", "zstd": "zstd",
        "zip": "zip", "7z": "7z", "rar": "rar", "rar5": "rar",
        "tar": "tar", "cab": "cab", "iso": "iso",
        "arj": "arj", "lzh": "lzh", "lzma": "lzma", "wim": "wim",
        "deb": "deb", "rpm": "rpm", "cpio": "cpio", "xar": "xar",
        "chm": "chm", "hfs": "hfs", "dmg": "dmg",
    }.get(fmt, "")

def _detect_format_uncached(path):
    """真正执行魔数嗅探（无缓存版本）。

    先做 O(1) 头部魔数判断，绝大多数归档在此即可确定；带前缀的自解压/伪装包
    才落到读尾部或扫描大段的前缀探测，避免每个文件都无谓地付这份代价。
    """
    head = _head_bytes(path, 512)
    if not head:
        return ""
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    # 开头就是 RAR 标志的普通包，头部即可区分 4.x / 5.x。
    if head.startswith((b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00")):
        return "rar5" if head.startswith(b"Rar!\x1a\x07\x01") else "rar"
    # 开头是 PK 本地头的普通 ZIP 直接认定，无需反推 EOCD。
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if is_tar_header(head):
        return "tar"
    if head[:2] == b"\x1f\x8b":
        return "tar.gz" if is_gzip_tar(path) == "tar" else "gzip"
    if head[:3] == b"BZh":
        return "tar.bz2" if is_gzip_tar(path) == "tar" else "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "tar.xz" if is_gzip_tar(path) == "tar" else "xz"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if head.startswith(b"MSCF"):
        return "cab"
    # 头部魔数认不出：可能是带长前缀的自解压 ZIP / EXE 外壳 RAR。
    # ZIP 即使前面拼了很长的前缀仍是 ZIP（见 zip_prefix_offset）。
    if zip_prefix_offset(path) >= 0:
        return "zip"
    rar_offset = rar_prefix_offset(path)
    if rar_offset >= 0:
        with open(path, "rb") as f:
            f.seek(rar_offset)
            sig = f.read(8)
        return "rar5" if sig.startswith(b"Rar!\x1a\x07\x01") else "rar"
    try:
        with open(path, "rb") as f:
            f.seek(32769)
            if f.read(5) == b"CD001":
                return "iso"
    except Exception:
        pass
    return ""

def is_zip(path):
    """当文件根据魔数或已知的容器后缀判定为 ZIP 时为 True。"""
    if os.path.splitext(path)[1].lower() in (
        ".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".whl"
    ):
        return True
    return detect_format(path) == "zip"

TAR_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz")
TAR_STREAMS = {"gz": "gzip", "bz2": "bzip2", "xz": "xz", "zst": "zstd", "zstd": "zstd"}

def tar_wrapper(path):
    """path 是 tar.gz 等单流文件时返回内层压缩器名：需展开两层才能列出/解压。"""
    # 魔数优先：无后缀或后缀误导的文件仍可能是 tar.gz。
    magic = is_gzip_tar(path)
    if magic == "tar":
        head = _head_bytes(path, 2)
        if head[:2] == b"\x1f\x8b":
            return "gzip"
        if head[:3] == b"BZh":
            return "bzip2"
        if head[:6] == b"\xfd7zXZ\x00":
            return "xz"
    lower = path.lower()
    if not lower.endswith(TAR_SUFFIXES):
        return None
    if lower.endswith((".tgz",)):
        return "gzip"
    if lower.endswith((".tbz2",)):
        return "bzip2"
    if lower.endswith((".txz",)):
        return "xz"
    tail = lower.rsplit(".", 1)[-1]
    return TAR_STREAMS.get(tail)

def parse_7z_listing(out):
    """解析 l -slt 的输出为成员条目，只取分隔行之后的分块。"""
    entries, cur, started = [], {}, False
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("----------"):
            started = True
            cur = {}
            continue
        if not started:
            continue
        if not stripped:
            if cur.get("Path"):
                entries.append(cur)
            cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    if cur.get("Path"):
        entries.append(cur)
    # 识别目录：-slt 的 Folder 字段在 7-Zip 24.x 输出 +（目录）/-（文件），
    # 旧版本输出 True/False。直接 bool("−") 会把所有文件误判为目录，
    # 导致体积守卫漏算文件大小、冲突统计算成 0。故显式解析。
    for e in entries:
        attrs = e.get("Attributes", "") or ""
        folder = e.get("Folder")
        if isinstance(folder, str):
            folder = folder.strip().lower() in ("+", "true", "yes", "1")
        e["Folder"] = bool(folder or attrs.lstrip().startswith("D") or
                           " D " in (" " + attrs + " "))
    folders = [e for e in entries if e["Folder"]]
    if folders:
        # 索引路径后二分求前缀总和，避免 O(n²)。
        import bisect
        pairs = sorted((x["Path"], int(float(x.get("Size", 0) or 0)))
                       for x in entries if not x["Folder"])
        paths = [p for p, _ in pairs]
        cumulative = [0]
        for _, size in pairs:
            cumulative.append(cumulative[-1] + size)
        for e in folders:
            prefix = e["Path"].rstrip("/") + "/"
            lo = bisect.bisect_left(paths, prefix)
            hi = bisect.bisect_right(paths, prefix + "\U0010ffff")
            under = cumulative[hi] - cumulative[lo]
            own = int(float(e.get("Size", 0) or 0))
            e["Size"] = max(own, under)
        entries.sort(key=lambda x: (not x["Folder"], x["Path"].lower()))
    return entries

# 列目录短缓存：同一归档常被列两三次（体积守卫、分卷探测、解压前检查、前端预览），
# 7z l 对大包或网络盘不便宜，tar 流还要整包解压一遍。键含 realpath/size/mtime/密码
# 指纹/强制类型；条目存解析后的列表，命中时浅拷贝，避免调用方补字段污染缓存。
_LIST_CACHE = {}
_LIST_CACHE_LOCK = threading.Lock()
_LIST_CACHE_TTL = 600.0
_LIST_CACHE_MAX_KEYS = 24
_LIST_CACHE_MAX_ENTRIES = 120000

def _list_cache_key(path, password="", forced_type=""):
    try:
        st = os.stat(path)
    except OSError:
        return None
    pwd = ""
    if password:
        pwd = hashlib.sha256(password.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    return (os.path.realpath(path), st.st_size, st.st_mtime_ns, pwd, forced_type or "")

def _list_cache_get(key):
    if not key:
        return None
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        item = _LIST_CACHE.get(key)
        if not item:
            return None
        if now - item[0] > _LIST_CACHE_TTL:
            _LIST_CACHE.pop(key, None)
            return None
        return [dict(e) for e in item[1]]

def _list_cache_put(key, entries):
    if not key or not entries or len(entries) > 80000:
        return
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        _LIST_CACHE[key] = (now, [dict(e) for e in entries])
        while len(_LIST_CACHE) > _LIST_CACHE_MAX_KEYS:
            oldest = min(_LIST_CACHE, key=lambda k: _LIST_CACHE[k][0])
            _LIST_CACHE.pop(oldest, None)
        total = sum(len(v[1]) for v in _LIST_CACHE.values())
        while total > _LIST_CACHE_MAX_ENTRIES and _LIST_CACHE:
            oldest = min(_LIST_CACHE, key=lambda k: _LIST_CACHE[k][0])
            total -= len(_LIST_CACHE[oldest][1])
            _LIST_CACHE.pop(oldest, None)

# 解压前的安全/体积判定缓存：只存两个数，不占多少内存。
# 大归档（成员数超过列表缓存上限）列完目录后条目不会留在 _LIST_CACHE 里，
# 但解压只需“安全 + 总体积”，缓存判定就能免掉解压前再整包解一遍。
_LIST_VERDICTS = {}
_LIST_VERDICT_TTL = 600.0
_LIST_VERDICT_MAX = 64

def _verdict_get(key):
    if not key:
        return None
    now = time.monotonic()
    with _LIST_CACHE_LOCK:
        item = _LIST_VERDICTS.get(key)
        if not item:
            return None
        if now - item[0] > _LIST_VERDICT_TTL:
            _LIST_VERDICTS.pop(key, None)
            return None
        return item[1]

def _verdict_put(key, total):
    if not key:
        return
    with _LIST_CACHE_LOCK:
        _LIST_VERDICTS[key] = (time.monotonic(), total)
        while len(_LIST_VERDICTS) > _LIST_VERDICT_MAX:
            oldest = min(_LIST_VERDICTS, key=lambda k: _LIST_VERDICTS[k][0])
            _LIST_VERDICTS.pop(oldest, None)


def _tar_list_pipeline(job, path):
    """把外层流展开成 tar 后交给 7z 列目录；返回 -slt 原始输出。"""
    p1 = subprocess.Popen([SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen([SEVENZ, "l", "-slt", "-ttar", "-si"], stdin=p1.stdout,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="surrogateescape")
    p1.stdout.close()
    job["procs"] = [p1, p2]
    job["proc"] = p2
    out = _pump_pipeline(job, [p1, p2], stream=p2.stdout, collect=True)
    if job.get("cancelled"):
        raise RuntimeError("任务已取消")
    if p1.returncode not in (0, 1, None):
        raise RuntimeError("无法读取压缩包：数据流校验未通过（退出码 %d），文件可能已损坏或被截断"
                           % p1.returncode)
    return out

def _normalize_member_path(name):
    """统一成员路径口径：/ 分隔、去空段与首尾斜杠，与前端 selected 一致。"""
    return "/".join(p for p in str(name).replace("\\", "/").split("/")
                    if p and p != ".")

def _selected_member_size(items, wanted):
    """按选中成员估算解压体积；选中目录时计入其下所有文件。

    items 为 (名称或名称别名元组, 体积, 是否目录)，wanted 为已规范化的选中路径集合。
    匹配不到任何成员时返回 None：调用方回退整包口径，避免误判为 0 绕过体积守卫。
    """
    if not wanted:
        return None
    total, matched = 0, False
    for raw_name, size, is_dir in items:
        if is_dir:
            continue
        names = (raw_name,) if isinstance(raw_name, str) else raw_name
        hit = False
        for name in names:
            norm = _normalize_member_path(name)
            if norm in wanted or any(norm.startswith(w + "/") for w in wanted):
                hit = True
                break
        if hit:
            matched = True
            try:
                total += int(float(size or 0))
            except (TypeError, ValueError):
                pass
    return total if matched else None

def _ratio_guard(plain, packed):
    """按整包体积与压缩体积之比拦截压缩炸弹；拿不到压缩体积时不做判断。

    与 _extract_guard 的逐块累计口径不同，这里用列表阶段的一次性估算，
    覆盖 7-Zip 主路径与 tar 流路径（自研 zipfile 写入/读取路径另有逐块守卫）。
    用户确认体积继续解压不解除该限制——炸弹的体积往往正是用户已确认的那个数。
    """
    if packed <= 0 or plain <= 0:
        return
    if plain > packed * EXTRACT_MAX_RATIO:
        raise ExtractLimitExceeded(
            "压缩比异常（解压后约 %s，压缩包仅 %s，超过 %d 倍），疑似压缩炸弹，已中止"
            % (_human_bytes(plain), _human_bytes(packed), EXTRACT_MAX_RATIO))

def _check_archive_members(entries, total, link_getter, size_confirmed=False,
                           unsafe_message="归档包含不安全的成员路径或链接，已拒绝解压",
                           members=None, fallback_size=0):
    """体积守卫共用的成员判定：拒绝绝对路径/.. /链接成员，累加非目录成员的 Size。

    link_getter(entry) 返回成员是否为链接；不同 listing 的链接字段不同。
    members 为界面选中的成员时，体积按选中项估算（目录含其下文件），而非整包。
    体积超限时：未确认则抛 SizeConfirmRequired 等用户拍板；已确认则放行。
    压缩比超限一律拒绝，即使用户已确认体积继续解压也不放行。
    """
    packed = 0
    for e in entries:
        raw = e.get("Path") or ""
        name = raw.replace("\\", "/")
        parts = [p for p in name.split("/") if p]
        if name.startswith("/") or ".." in parts or link_getter(e):
            raise ExtractLimitExceeded(unsafe_message)
        if e.get("Folder"):
            continue
        try:
            total += int(float(e.get("Size", 0) or 0))
        except (TypeError, ValueError):
            pass
        # 压缩比：-slt 的 Packed Size 只在每个 solid 块的首个成员上出现，
        # 各块累加即为整体压缩体积；缺字段（zipfile 自建条目）按 0 计，跳过该项。
        try:
            packed += int(float(e.get("Packed Size", 0) or 0))
        except (TypeError, ValueError):
            pass
    _ratio_guard(total, packed)
    size = total
    if members:
        wanted = {_normalize_member_path(m) for m in members}
        items = [((e.get("Path") or "", e.get("FixedPath") or ""),
                  e.get("Size", 0), bool(e.get("Folder"))) for e in entries]
        selected = _selected_member_size(items, wanted)
        if selected is not None:
            size = selected
    # 列表完全拿不到体积（例如 l -slt 对加密/特殊包列不出成员）时，size 会是 0，
    # 静默放行会让超限包绕过确认。用归档磁盘大小作保守下限：宁可多弹一次确认，也不漏拦截。
    if size <= 0 and fallback_size > 0:
        size = fallback_size
    if not size_confirmed and size > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(size)
    return size

def _archive_size_guard(zpath, job=None, password=None, forced_type=None,
                        size_confirmed=False, members=None):
    """7z 主路径解压前用 l -slt 预估总解压体积，超过上限时按确认状态拒绝或放行。

    同时扫描成员路径：拒绝 ..、绝对路径与链接成员，防止路径穿越和链接逃逸。
    返回 (总体积, 成员条目列表)，供上层统计归档内文件总数以识别同名冲突。
    """
    args = ["l", "-slt"]
    if forced_type:
        args.insert(1, "-t%s" % forced_type)
    if password:
        args.append("-p%s" % password)
    args += ["--", zpath]
    key = _list_cache_key(zpath, password, forced_type)
    entries = _list_cache_get(key)
    if entries is None:
        _rc, out = run7z(args, job=job, capture_log=False)
        entries = parse_7z_listing(out)
        if not entries and is_zip(zpath):
            # 第三方 ZIP 分卷的中央目录常在末卷，7-Zip 读首卷列不出成员；
            # 改由 SplitReader 直读，成员路径校验与体积统计才不会漏掉。
            try:
                with zip_open(zpath) as zf:
                    entries = [{"Path": zi.filename, "Size": str(zi.file_size),
                                "Folder": zi.is_dir(),
                                "Attributes": "D" if zi.is_dir() else ""}
                               for zi in zf.infolist()]
            except Exception:
                entries = []
        if entries:
            _list_cache_put(key, entries)
    # 列不出成员时不阻断，交给后续解压命令报错；用归档磁盘大小作保守体积兜底。
    try:
        fallback = os.path.getsize(zpath)
    except OSError:
        fallback = 0
    total = _check_archive_members(
        entries, 0, lambda e: bool(e.get("LinkTarget")) or "L" in (e.get("Attributes", "") or "").split(),
        size_confirmed=size_confirmed, members=members, fallback_size=fallback)
    return total, entries

def _premerge_size_check(path, job, password=None):
    """分卷解压前的早期体积检查：直接用首卷列目录估算解压体积，不合并。

    数字分卷的合并（materialize_split_archive）要把全部分卷逐字节拼成临时归档，
    十几 GB 上耗时很久；若等合并完才做体积守卫，用户会「处理很久才看到超限提示」。
    首卷 .001 带有归档目录，7-Zip 可直接列出成员体积，故合并前先查一次：
    超限立即抛 SizeConfirmRequired，让确认框第一时间弹出。
    ZIP 分卷的中央目录常在末卷，7-Zip 读首卷列不出成员，改用 SplitReader 顺序
    读各卷（同样不落地）拿体积；两边都列不出时不阻断，交给后面的既有守卫。

    注意：不要加 -t 强制类型——实测 -t7z 会让首卷直读失败（rc=2），
    不指定时 7-Zip 才能自行从首卷定位并列出成员。
    """
    if not split_volume_parts(path):
        return
    args = ["l", "-slt"]
    if password:
        args.append("-p%s" % password)
    args += ["--", path]
    key = _list_cache_key(path, password)
    entries = _list_cache_get(key)
    if entries is None:
        try:
            _rc, out = run7z(args, job=job, capture_log=False)
        except Exception:
            return  # 早期检查失败不阻断，交给合并后的既有守卫
        entries = parse_7z_listing(out)
        if not entries and is_zip(path):
            try:
                with zip_open(path) as zf:
                    entries = [{"Path": zi.filename, "Folder": zi.is_dir(),
                                "Size": str(zi.file_size)} for zi in zf.infolist()]
            except Exception:
                entries = []
        if entries:
            _list_cache_put(key, entries)
    if not entries:
        return  # 列不出成员就跳过，避免误报/漏报
    total = 0
    for e in entries:
        if e.get("Folder"):
            continue
        try:
            total += int(float(e.get("Size", 0) or 0))
        except (TypeError, ValueError):
            pass
    if total > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(total)

def _split_direct_ok(path, job, password=None):
    """探测 7-Zip 能否从分卷首卷直接列出成员，用于决定能否跳过 GB 级临时包合并。

    - tar.gz 等单流分卷：直读走「首卷 x -so | 7z l -ttar -si」管道，7-Zip 对
      数字分卷的字节流拼接是通用能力，`7z l` 读首卷反而因尾部不是 gzip 尾而不可靠，
      故这类直接信任（由 extract_tar_stream 的 split 参数关闭 ISIZE 误判）。
    - 其他分卷（7z/zip/rar）：`7z l -slt` 能列出成员即认为可从首卷直读。
      列不出（旧版/某些构建无法从首卷定位后续卷）返回 False，回退合并保兼容。
    """
    if tar_wrapper(path):
        return True
    if is_zip(path):
        # ZIP 分卷的中央目录可能落在末卷：7-Zip 读首卷不一定成功，但 Python 侧
        # 用 SplitReader 顺序读多卷总能定位。任一方式能列出成员即可直读。
        try:
            with zip_open(path) as zf:
                listed = [{"Path": zi.filename, "Size": str(zi.file_size),
                           "Folder": zi.is_dir(),
                           "Attributes": "D" if zi.is_dir() else ""}
                          for zi in zf.infolist()]
                if listed:
                    _list_cache_put(_list_cache_key(path, password), listed)
                    return True
        except Exception:
            pass
    args = ["l", "-slt"]
    if password:
        args.append("-p%s" % password)
    args += ["--", path]
    try:
        rc, out = run7z(args, job=job, capture_log=False)
    except Exception:
        return False
    if rc != 0:
        return False
    entries = parse_7z_listing(out)
    if entries:
        _list_cache_put(_list_cache_key(path, password), entries)
    return bool(entries)

def _tar_stream_size_guard(path, job=None, size_confirmed=False, members=None, split=False):
    """tar.gz/tar.bz2/tar.xz 等单流归档解压前的体积与链接防护。

    gzip 头部的 ISIZE 只有低 32 位可靠（mod 2^32），仅作为快速否决；
    准确估值走「外层解压 -> 7z l -ttar -si」拿 tar 内成员 Size 之和，
    同时扫描绝对路径、.. 与符号/硬链接成员，防止路径穿越与链接逃逸。
    估值失败时不阻断，交给后续解压命令报错；真正的链接防护还由 -snl -snh 兜底。
    split=True 表示 path 是数字分卷首卷：其尾部只是分片字节，ISIZE 读到的是垃圾值，
    必须跳过快速否决，改用下方 pipeline 精确估算。
    """
    total = 0
    # gzip 流可直接读尾部 ISIZE 做一次快速否决（膨胀超过 4 GiB 时必然触发）。
    # 分卷首卷尾部不是 gzip 尾，ISIZE 无意义，跳过。
    if not split:
        try:
            import struct
            with open(path, "rb") as fh:
                head = fh.read(2)
                if head == b"\x1f\x8b":
                    fh.seek(-4, os.SEEK_END)
                    isize = struct.unpack("<I", fh.read(4))[0]
                    # 按成员解压时 ISIZE 是整流体积，不能代表选中部分，跳过该快速否决，
                    # 交给下方按选中成员精确估算。
                    if not members and not size_confirmed and isize > EXTRACT_MAX_BYTES:
                        raise SizeConfirmRequired(isize)
        except SizeConfirmRequired:
            raise
        except OSError:
            pass

    out = ""
    key = _list_cache_key(path)
    entries = _list_cache_get(key)
    # 整包解压只需「成员安全 + 总体积」：成员列表缓存不下（超大归档）时复用判定缓存，
    # 避免整包重解；小包走列表缓存以保留条目数，供上层统计同名跳过数。
    if entries is None and not members:
        cached_total = _verdict_get(key)
        if cached_total is not None:
            if not size_confirmed and cached_total > EXTRACT_MAX_BYTES:
                raise SizeConfirmRequired(cached_total)
            return cached_total, None
    if entries is None:
        out = _tar_list_pipeline(job, path)
        entries = parse_7z_listing(out)
        if entries:
            _list_cache_put(key, entries)
    # tar 的链接以 Symbolic Link/Hard Link 字段标记，故沿用各自的链接判定。
    # 返回条目数供上层统计归档文件数、识别被跳过的同名冲突。
    try:
        fallback = os.path.getsize(path)
    except OSError:
        fallback = 0
    # 单流归档的「压缩体积」就是整份文件（tar 成员列表里没有 Packed Size 字段），
    # 补进成员条目供压缩比守卫使用；分卷首卷只是一片，改用全部分卷之和。
    packed = fallback
    parts = split_volume_parts(path) if split else None
    if parts:
        try:
            packed = sum(os.path.getsize(p) for p in parts)
        except OSError:
            packed = fallback
    _ratio_guard(sum(int(float(e.get("Size", 0) or 0)) for e in entries
                      if not e.get("Folder")), packed)
    try:
        total = _check_archive_members(entries, 0, lambda e: bool(
            e.get("Symbolic Link") or e.get("Hard Link")
            or "L" in (e.get("Attributes", "") or "").split()),
            size_confirmed=size_confirmed, members=members, fallback_size=fallback)
    except SizeConfirmRequired as exc:
        # 体积已知且安全，先记下判定；用户确认后重跑不必再解一遍。
        # 仅在条目没能进列表缓存时留判定，供超大归档免重复解包。
        if not members and entries and len(entries) > 80000:
            _verdict_put(key, exc.size_bytes)
        raise
    if not members and entries and len(entries) > 80000:
        _verdict_put(key, total)
    return total, entries

# 任务管理

def sweep_jobs():
    """清理旧的已完成任务，使长时间运行的服务不会无限膨胀。"""
    now = time.time()
    with JOBS_LOCK:
        dead = [jid for jid, j in JOBS.items()
                if j.get("done") and now - j.get("finished", now) > JOB_KEEP_SECONDS]
        for jid in dead:
            JOBS.pop(jid, None)
        if len(JOBS) > JOB_MAX:
            finished = sorted((j.get("finished", 0), jid) for jid, j in JOBS.items() if j.get("done"))
            for _, jid in finished[:len(JOBS) - JOB_MAX]:
                JOBS.pop(jid, None)

def _seal_job_params(params):
    """把提交参数里明文密码换成密文再存入 job，避免明文在 job 内存驻留 1 小时。

    体积超限确认后需要原密码重新提交，故不能简单丢弃；用密码库同一把密钥加密，
    仅服务端可读，且绝不进入 job_view（响应里从不含 params）。
    """
    if not params:
        return None
    sealed = dict(params)
    pwd = sealed.get("password")
    if isinstance(pwd, str) and pwd:
        sealed["password"] = _vault_enc(pwd)
        # 标记过 Vault 条目 id：确认重提时据此还原，避免误把用户明文密码当密文。
        sealed["_sealedPassword"] = True
    return sealed

def _unseal_job_params(params):
    """取回 job 提交参数：若密码被封存则解密还原，供确认重提使用。"""
    if not params:
        return None
    out = dict(params)
    if out.pop("_sealedPassword", False):
        out["password"] = _vault_dec(out.get("password"))
    return out

def new_job(kind, title="", uid=None, params=None):
    jid = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        JOBS[jid] = {
            "id": jid, "kind": kind, "title": title or kind, "done": False, "ok": False,
            "progress": 0, "stage": "", "log": collections.deque(maxlen=300), "error": None, "result": None,
            "proc": None, "procs": [], "cancelled": False,
            "queued": True, "started": time.time(), "finished": None,  # queued→False，worker 启动时改为 False
            "uid": str(uid) if uid is not None else None,
            # 保留提交参数：体积超限确认后可据此重新提交。参数存在服务端，
            # 前端重开（仅刷新 Web、后端仍在）后依然能处理，不依赖前端内存里的 jobParams。
            # 密码封存为密文，避免明文长期驻留内存。
            "params": _seal_job_params(params),
        }
    sweep_jobs()
    return jid

def job_view(jid, uid=None):
    with JOBS_LOCK:
        job = JOBS.get(jid)
        if not job:
            return None
        owner = job.get("uid")
        if owner is not None and str(uid) != owner:
            return None
        return {
            "id": job["id"], "kind": job["kind"], "title": job.get("title", job["kind"]),
            "done": job["done"], "ok": job["ok"], "progress": job["progress"],
            "stage": job.get("stage", ""),
            "log": list(job["log"])[-60:], "error": job["error"], "result": job["result"],
            "cancelled": job.get("cancelled", False),
            "queued": job.get("queued", False),
            "started": job.get("started", 0),
            "elapsed": round((job.get("finished") or time.time()) - job.get("started", 0), 1),
            # 需要密码时置位，界面据此弹输入框而非报错。
            "needPassword": job.get("needPassword", False),
            # 体积超限时置位，界面据此弹确认框让用户决定是否继续解压。
            "needConfirm": job.get("needConfirm", False),
            # 超限任务是否已被用户处理（确认继续或取消）。处理后前端不再弹框/标"待确认"，
            # 可据此显示"已确认继续解压"/"已取消"等终态，避免僵尸状态。
            "confirmResolved": job.get("confirmResolved", None),
        }

def list_jobs(uid=None):
    """当前用户保留任务的快照，最新的在前，供监控面板使用。"""
    with JOBS_LOCK:
        ids = list(JOBS)
    views = [job_view(jid, uid) for jid in ids]
    views = [v for v in views if v]
    views.sort(key=lambda v: v.get("started", 0), reverse=True)
    return views

def worker(jid, fn, params):
    with JOBS_LOCK:
        job = JOBS.get(jid)
    if job is None:
        return
    job["queued"] = False   # 已占用槽位，真正开始运行
    # 排队中被取消则不起子进程，覆盖「已出队未开始」竞态。
    if job.get("cancelled"):
        job["error"] = "任务已取消"
        job["done"] = True
        job["finished"] = time.time()
        job["proc"] = None
        job["procs"] = []
        return
    try:
        result = fn(job, params)
        job["result"] = result
        job["ok"] = True
        job["progress"] = 100
    except PasswordRequired as exc:
        job["error"] = str(exc)
        job["needPassword"] = True
        log("job %s needs password" % jid)
    except SizeConfirmRequired as exc:
        job["error"] = str(exc)
        job["needConfirm"] = True
        job["result"] = {"sizeBytes": exc.size_bytes}
        log("job %s needs size confirm" % jid)
    except Exception as exc:
        _run_partial_cleanup(job)
        if job.get("cancelled"):
            job["error"] = "任务已取消"
        else:
            job["error"] = "%s: %s" % (type(exc).__name__, exc)
        log("job %s failed: %s" % (jid, job["error"]))
    finally:
        job.pop("_partial_cleanup", None)
        job["done"] = True
        job["finished"] = time.time()
        job["proc"] = None
        job["procs"] = []
        _release_claim(job.pop("_claim", None))
        for tmp in job.pop("tempfiles", []):
            _unlink_quiet(tmp)

def submit_job(jid, fn, params):
    """将任务排队，并在对应类别的槽位空闲时启动它。"""
    kind = job_slot_kind(fn, params)
    with PARALLEL_LOCK:
        _JOB_QUEUE.append((jid, fn, params, kind))
        pump_jobs_locked()

def pump_jobs():
    with PARALLEL_LOCK:
        pump_jobs_locked()

def pump_jobs_locked():
    """按类别启动任务，调用方须持有 PARALLEL_LOCK。

    扫整队挑第一个能进槽的任务而非 popleft，heavy 占满时后面的 light 仍能启动。
    """
    global _RUNNING, _RUNNING_LIGHT
    heavy_limit = get_parallel()
    started = True
    while started and _JOB_QUEUE:
        started = False
        # 每轮按 heavy 占用重算 light 配额，启动后 break 重来。
        light_lim = light_limit(_RUNNING)
        for item in list(_JOB_QUEUE):
            jid, fn, params, kind = item
            if kind == "heavy":
                if _RUNNING >= heavy_limit:
                    continue
                _RUNNING += 1
            else:
                if _RUNNING_LIGHT >= light_lim:
                    continue
                _RUNNING_LIGHT += 1
            _JOB_QUEUE.remove(item)
            started = True
            _spawn_worker(jid, fn, params, kind)
            break   # 计数已变，重新扫描

def _spawn_worker(jid, fn, params, kind):
    def run():
        try:
            worker(jid, fn, params)
        finally:
            global _RUNNING, _RUNNING_LIGHT
            with PARALLEL_LOCK:
                if kind == "heavy":
                    _RUNNING -= 1
                else:
                    _RUNNING_LIGHT -= 1
                pump_jobs_locked()   # 释放槽位后拉起下一个
    threading.Thread(target=run, daemon=True).start()

def job_queue_info():
    with PARALLEL_LOCK:
        return {"max": get_parallel(), "running": _RUNNING,
                "queued": len(_JOB_QUEUE),
                "lightMax": light_limit(_RUNNING), "lightRunning": _RUNNING_LIGHT}

# 操作

# MP4 头伪装 ZIP 时，从文件头往后有界扫描 PK 魔数的上限（16 MiB）。
MP4_ZIP_SCAN_LIMIT = 16 * 1024 * 1024


def zip_prefix_offset(path):
    """返回 ZIP 在文件中的起始偏移；按 (大小, mtime) 缓存，避免同一文件反复读尾部。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _CACHE_LOCK:
            found, hit = _lru_get(_ZIP_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    offset = _zip_prefix_offset_uncached(path)
    if key is not None:
        with _CACHE_LOCK:
            found, hit = _lru_get(_ZIP_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
            _lru_put(_ZIP_PREFIX_CACHE, path, (key, offset), _ZIP_PREFIX_CACHE_MAX)
    return offset

def _zip_prefix_offset_uncached(path):
    """真正执行 ZIP 前缀探测（无缓存版本）。"""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            if size < 22:
                return -1
            # 第一优先：从 EOCD 反推 ZIP 起点，能精确定位长前缀或自解压包。
            tail = min(size, 65557)  # 64 KiB + EOCD 大小
            f.seek(size - tail)
            data = f.read()
            idx = data.rfind(b"PK\x05\x06")
            if idx >= 0 and idx + 22 <= len(data):
                eocd_abs = size - tail + idx
                cd_size, cd_off = struct.unpack_from("<II", data, idx + 12)
                if cd_size != 0xFFFFFFFF and cd_off != 0xFFFFFFFF:  # ZIP64 另走回退
                    prefix = eocd_abs - cd_size - cd_off
                    if 0 <= prefix < size:
                        f.seek(prefix)
                        if f.read(4) in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                            return prefix
            # 回退：MP4/MOV/HEIC 等 ISO BMFF 头伪装（如 .mp4 实为 ZIP）。
            # 这类文件把 ZIP 藏在伪造的 ftyp/free box 之后，EOCD 的偏移
            # 也可能被改写，EOCD 反推会失败；此时从头部有界扫描 PK 本地头。
            # 先确认尾部确有 EOCD，避免普通 MP4 里的偶然 PK 字节被误判成 ZIP。
            f.seek(0)
            head = f.read(64)
            if len(head) >= 12 and head[4:8] == b"ftyp" and b"PK\x05\x06" in data:
                # 从头重新扫描：上面读 head 已把指针推到偏移 64，
                # 不重置会错过紧随 ftyp/free 之后的 PK 本地头。
                f.seek(0)
                limit = min(size, MP4_ZIP_SCAN_LIMIT)
                block = 1024 * 1024
                overlap = 3
                prev_tail = b""
                pos = 0
                while pos < limit:
                    chunk = f.read(min(block, limit - pos))
                    if not chunk:
                        break
                    data2 = prev_tail + chunk
                    base = pos - len(prev_tail)
                    hit = data2.find(b"PK\x03\x04")
                    if hit < 0:
                        hit = data2.find(b"PK\x05\x06")
                    if hit < 0:
                        hit = data2.find(b"PK\x07\x08")
                    if hit >= 0:
                        return base + hit
                    prev_tail = data2[-overlap:]
                    pos += len(chunk)
        return -1
    except Exception:
        return -1

def split_volume_parts(path):
    """返回 .001/.002… 分卷的有序路径；非数字分卷返回 None，缺号抛错。"""
    if not re.search(r"\.\d{3}$", path):
        return None
    base = path[:-4]                      # 去掉末尾的 .001
    directory = os.path.dirname(path) or "."
    stem = os.path.basename(base)
    try:
        names = os.listdir(directory)
    except OSError:
        return None
    parts = {}
    pattern = re.compile(r"^" + re.escape(stem) + r"\.(\d{3})$")
    for name in names:
        m = pattern.match(name)
        if m:
            parts[int(m.group(1))] = os.path.join(directory, name)
    if not parts:
        return None
    if len(parts) == 1 and 1 in parts:
        raise ValueError("分卷不完整：只找到第 001 卷，请把其余分卷放在同一目录后重试")
    expected = list(range(1, max(parts) + 1))
    missing = [n for n in expected if n not in parts]
    if missing:
        raise ValueError(
            "分卷不完整：缺少第 %s 卷（请确认所有分卷都在同一目录）。"
            % ("、".join("%03d" % n for n in missing[:10]),))
    return [parts[n] for n in expected]

class SplitReader:
    """把 .001/.002… 数字分卷当成一个连续可读的文件对象，供 zipfile 直接读。

    只保留一个打开的分卷句柄，seek 时按各卷长度换算偏移，不产生任何磁盘中转。
    """

    def __init__(self, parts):
        self.parts = parts
        self.sizes = [os.path.getsize(p) for p in parts]
        # 各卷结束位置（累计和），二分定位避免每读一块就线性扫一遍全部分卷。
        self.ends = []
        off = 0
        for size in self.sizes:
            off += size
            self.ends.append(off)
        self.total = off
        self.pos = 0
        self._idx = -1
        self._fh = None

    def _locate(self, pos):
        idx = bisect.bisect_right(self.ends, pos)
        if idx >= len(self.parts):
            raise ValueError("读取越过分卷末尾")
        return idx, pos - (self.ends[idx - 1] if idx else 0)

    def _fh_at(self, idx):
        if idx != self._idx or self._fh is None:
            if self._fh is not None:
                try:
                    self._fh.close()
                except OSError:
                    pass
            self._fh = open(self.parts[idx], "rb")
            self._idx = idx
        return self._fh

    def readable(self):
        return True

    def writable(self):
        return False

    def seekable(self):
        return True

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.total - self.pos
        if n <= 0 or self.pos >= self.total:
            return b""
        n = min(n, self.total - self.pos)
        out = bytearray()
        while n > 0:
            idx, local = self._locate(self.pos)
            fh = self._fh_at(idx)
            fh.seek(local)
            chunk = fh.read(n)
            if not chunk:
                break
            out += chunk
            self.pos += len(chunk)
            n -= len(chunk)
        return bytes(out)

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        if whence == 0:
            pos = offset
        elif whence == 1:
            pos = self.pos + offset
        elif whence == 2:
            pos = self.total + offset
        else:
            raise ValueError("不支持的 seek 模式")
        if pos < 0:
            raise ValueError("seek 到负偏移")
        self.pos = pos
        return self.pos

    def close(self):
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
            self._idx = -1


@contextlib.contextmanager
def _zip_source(path):
    """把「分卷 / 单文件」统一成一个可 seek 的文件对象。

    数字分卷用 SplitReader 顺序读（ZipFile 只需要 seek/read/tell），
    普通文件直接打开——两者对 zipfile 而言完全等价，因此上层不必分支。
    分卷不合并也能读（中央目录可能在末卷），Python 侧不再拼 GB 级临时包。
    """
    parts = split_volume_parts(path)
    if parts:
        reader = SplitReader(parts)
        try:
            yield reader
        finally:
            reader.close()
    else:
        with open(path, "rb") as f:
            yield f


@contextlib.contextmanager
def zip_open_stream(path):
    """打开 ZIP，同时给出底层可 seek 的文件对象。

    分卷与单文件在这里已经归一，是全项目**唯一**构造 zipfile.ZipFile 的地方；
    AES 自行解析局部头需要底层文件对象，所以它返回 (zf, src)。
    """
    with _zip_source(path) as src:
        with zipfile.ZipFile(src) as zf:
            yield zf, src


@contextlib.contextmanager
def zip_open(path):
    """只要 ZipFile 对象时的便捷封装（绝大多数调用点用它）。"""
    with zip_open_stream(path) as (zf, _src):
        yield zf


def stream_dummy():
    """tar 流式压缩里 -so 的占位归档名：优先 /dev/null，绝不落盘。"""
    if os.path.exists(os.devnull):
        return os.devnull
    return os.path.join(tempfile.gettempdir(), ".YuZip-stream-%s.tar" % uuid.uuid4().hex)

def discard_stream_dummy(dummy):
    """清理 -so 占位名：/dev/null 是设备节点，绝不能删（root 下会真删掉）。"""
    if not dummy or os.path.realpath(dummy) == os.path.realpath(os.devnull):
        return
    _unlink_quiet(dummy)


def materialize_split_archive(path, job, preferred_dir=None):
    """把数字分卷按序拼成临时归档，绕开 7-Zip 的续卷查找；临时文件由任务结束时清理。

    临时归档可达数 GiB，必须放到有足够空间的位置。优先用 preferred_dir
    （解压目标盘所在目录）：目标盘既然容得下解压结果，就必然容得下压缩的分卷
    归档。其次是分卷所在目录，最后才回退系统临时目录（NAS 上常是容量很小的
    tmpfs）。任一候选只读/无权限/空间不足都自动换下一个，全部失败才报错。
    """
    parts = split_volume_parts(path)
    if not parts:
        return path
    # 合并阶段也报告进度：按已拷贝字节 / 全部分卷总字节写 job["progress"]（0→20%）。
    # 解压阶段从 20% 起，run7z 的百分比映射覆盖 20-100。
    try:
        total_bytes = sum(os.path.getsize(p) for p in parts)
    except OSError:
        total_bytes = 0
    merged_bytes = 0
    ext = os.path.splitext(path[:-4])[1] or ""
    first_dir = os.path.dirname(parts[0]) or "."
    # 去重复候选：目标盘 > 分卷目录 > 系统临时目录（None）。
    candidates = []
    for d in (preferred_dir, first_dir):
        if d and os.path.isdir(d) and d not in candidates:
            candidates.append(d)
    candidates.append(None)  # None = 系统临时目录
    tmp = None
    last_err = None
    for directory in candidates:
        try:
            parent = directory if directory is not None else tempfile.gettempdir()
            fd, tmp = tempfile.mkstemp(prefix="YuZip-split-", suffix=ext, dir=parent)
            os.close(fd)
            with open(tmp, "wb") as dst:
                for part in parts:
                    with open(part, "rb") as src:
                        while True:
                            if job.get("cancelled"):
                                raise RuntimeError("任务已取消")
                            chunk = src.read(1024 * 1024)
                            if not chunk:
                                break
                            dst.write(chunk)
                            merged_bytes += len(chunk)
                            if total_bytes:
                                job["progress"] = int(min(20, merged_bytes * 20 / total_bytes))
            job.setdefault("tempfiles", []).append(tmp)
            # 临时归档可能落在用户解压目录（preferred_dir=dest），进程崩溃时
            # job["tempfiles"] 随进程消失，启动清扫只扫系统临时目录 + journal。
            # 登记到 journal，确保崩溃遗留也能在下次启动按 mtime 清理。
            _temp_journal_add(tmp)
            log("合并 %d 个分卷到临时归档（位于 %s）" % (len(parts), parent))
            return tmp
        except OSError as exc:
            last_err = exc
            if tmp is not None:
                _unlink_quiet(tmp)
                tmp = None
            # 该候选只读/无权限/空间不足，换下一个候选再试。
            continue
        except Exception:
            # 取消或其他写失败：删除本次半成的临时文件再抛出。
            if tmp is not None:
                _unlink_quiet(tmp)
            raise
    raise ExtractLimitExceeded(
        "合并分卷失败：目标目录、分卷所在目录和系统临时目录空间都不足或不可写（系统提示 %s）。"
        "请先清理磁盘或更换输出目录后重试。" % (last_err or "无法创建临时文件")) from None

def _looks_like_split_failure(path, out):
    """判断 7-Zip 的失败输出是否像「找不到后续分卷」。"""
    if not split_volume_parts(path):
        return False
    lowered = (out or "").lower()
    return any(s in lowered for s in (
        "cannot open the file as", "can not open file as", "unexpected end of archive",
        "is not archive", "no such file", "can not open", "cannot open",
    ))



# 带 EXE 启动段的自解压 RAR：标志常在 0x40000 附近，做一次有界扫描。
RAR_SIGNATURES = (b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00")
RAR_PREFIX_SCAN_LIMIT = 4 * 1024 * 1024


def rar_prefix_offset(path):
    """返回 EXE 前缀之后 RAR 标志的偏移；文件开头就是 RAR 时返回 0。按 (大小, mtime) 缓存。"""
    try:
        st = os.stat(path)
        key = (st.st_size, st.st_mtime_ns)
        with _CACHE_LOCK:
            found, hit = _lru_get(_RAR_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
    except OSError:
        key = None
    offset = _rar_prefix_offset_uncached(path)
    if key is not None:
        with _CACHE_LOCK:
            # 双重检查：并发探测同一路径时只写一次，避免淘汰互相覆盖。
            found, hit = _lru_get(_RAR_PREFIX_CACHE, path)
            if found and hit[0] == key:
                return hit[1]
            _lru_put(_RAR_PREFIX_CACHE, path, (key, offset), _RAR_PREFIX_CACHE_MAX)
    return offset

def _rar_prefix_offset_uncached(path):
    """真正执行 RAR 前缀扫描（无缓存版本）。"""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(min(size, 64))
            if head.startswith(RAR_SIGNATURES):
                return 0
            # 回到文件开头重扫，保证偏移从 0 算起。
            f.seek(0)
            # 只读前 4 MiB 分块滑动查找，避免大文件整个读进内存。
            limit = min(size, RAR_PREFIX_SCAN_LIMIT)
            block = 1024 * 1024
            overlap = max(len(sig) for sig in RAR_SIGNATURES) - 1
            prev_tail = b""
            pos = 0
            while pos < limit:
                chunk = f.read(min(block, limit - pos))
                if not chunk:
                    break
                data = prev_tail + chunk
                base = pos - len(prev_tail)
                # 4.x 与 5.x 签名长度不同，取所有签名里最靠前的命中，
                # 否则可能定位到一个靠后的假偏移。
                hits = [base + data.find(sig) for sig in RAR_SIGNATURES if data.find(sig) >= 0]
                if hits:
                    return min(hits)
                prev_tail = data[-overlap:]
                pos += len(chunk)
    except OSError:
        pass
    return -1

def sfx_archive_path(path, job):
    """统一处理 ZIP / RAR 自解压包：返回 7-Zip 能直接识别的归档路径和类型。

    带前缀的伪装包（自解压头、伪装成 MP4 等）直接读原文件：7-Zip 会自行补偿
    归档内部偏移，配合强制类型 -t zip/-t rar/-t rar5 即可识别，无需复制整包剥前缀。
    探测只用于确认格式，强制类型经 forced_type 传到列表守卫与解压命令。
    """
    fmt = detect_format(path)
    if fmt == "zip":
        if zip_prefix_offset(path) > 0:
            return path, "zip"
        return path, ""
    if fmt in ("rar", "rar5"):
        offset = rar_prefix_offset(path)
        if offset > 0:
            # 直读原包 + 强制类型，不生成临时副本。
            return path, fmt
        return path, ""
    return path, ""

def detect_mislabeled(path):
    """扩展名与真实格式不符时返回可展示的提示；带前缀的有效 ZIP 不算不符。"""
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    archive_exts = {
        "zip", "7z", "rar", "rar5", "tar", "gz", "tgz", "bz2", "tbz2", "tbz",
        "xz", "txz", "zst", "tzst", "lzma", "lz", "arj", "cab", "iso", "wim",
        "ar", "deb", "rpm", "cpio", "jar", "apk", "xpi", "whl", "epub",
    }
    if ext not in archive_exts:
        return ""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except Exception:
        return ""
    # 真正的 ZIP（含带前缀的）不算格式不符。
    if zip_prefix_offset(path) >= 0:
        return ""
    # 偏移 4 处的 ftyp = ISO BMFF（MP4/M4V/MOV/HEIC）。不是归档。
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12].decode("ascii", "replace").strip()
        label = {"isom": "MP4 视频", "mp41": "MP4 视频", "mp42": "MP4 视频",
                 "qt  ": "MOV 视频", "heic": "HEIC 图片"}.get(brand, "视频/媒体文件")
        return "这个文件其实是 %s（扩展名是 .%s，但内容是 %s 格式），不是压缩包，无法解压。" % (
            label, ext, brand or "MP4")
    magic_labels = [
        (b"\x89PNG\r\n\x1a\n", "PNG 图片"),
        (b"\xff\xd8\xff", "JPEG 图片"),
        (b"%PDF", "PDF 文档"),
    ]
    for sig, label in magic_labels:
        if head.startswith(sig) and label:
            return "这个文件其实是 %s（扩展名是 .%s），不是压缩包，无法解压。" % (label, ext)
    return ""

def probe_archive(path, uid=None):
    """按文件头探测能否作为压缩包打开，失败返回可直接展示的中文提示。

    与列目录一致做读权限校验，避免借探测接口猜他人目录下的文件。
    """
    path = safe_path(path, must_exist=True)
    if acl_denied(path, uid):
        raise ValueError("当前用户没有读取该文件的权限")
    if os.path.isdir(path):
        raise ValueError("这是一个文件夹，不是压缩包")
    fmt, from_suffix = detect_with_fallback(path)
    if not fmt:
        raise ValueError("无法识别该文件为压缩包（按文件头和扩展名都没有匹配到已知压缩格式），已中止操作")
    result = {"path": path, "format": fmt, "zip": is_zip(path) or fmt == "zip"}
    if from_suffix:
        # 魔数没认出但后缀匹配：允许打开，并告知是按后缀尝试的。
        result["fromSuffix"] = True
        result["notice"] = "文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % fmt
    return result

def assert_archive(path):
    """打开/解压前统一校验，非压缩包抛出可直接展示的中文错误。

    返回 True 表示格式靠后缀兜底推断，调用方据此强制 7-Zip 类型并提示。
    """
    fmt, from_suffix = detect_with_fallback(path)
    if not fmt:
        raise ValueError("无法识别该文件为压缩包（按文件头和扩展名都没有匹配到已知压缩格式），已中止操作")
    return from_suffix

def do_list(job, params):
    # 打开大包/分卷耗时定位：逐阶段计时，随响应返回 timings 并写服务端日志。
    # NAS 上的 7-Zip 版本/网络盘与本地不同，只有现场数据才能 pinpoint 瓶颈。
    _tm = {"validate": 0.0, "probe": 0.0, "run7z": 0.0, "merge": 0.0,
           "parse": 0.0, "names": 0.0}
    _lap_t = [time.perf_counter()]
    def _mark(key):
        _now = time.perf_counter()
        _tm[key] += _now - _lap_t[0]
        _lap_t[0] = _now
    path = safe_path(params.get("path"), must_exist=True)
    uid = params.get("uid")
    if acl_denied(path, uid):
        raise ValueError("当前用户没有读取该文件的权限")
    from_suffix = assert_archive(path)
    mismatch = detect_mislabeled(path)
    if mismatch:
        raise ValueError(mismatch)
    _mark("validate")
    codec = params.get("codepage") or ""
    lpassword = params.get("password") or ""
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    # AES ZIP 按指定编码派生密钥，7z -p 固定 UTF-8 会误报密码错误；
    # WinZip AES 文件名头部是明文，用 zipfile 直接列目录（具体构建需实测）。
    aes_entries = None
    if (lpassword and pwd_encoding.lower() not in ("utf-8", "utf8", "auto")
            and is_zip(path)):
        try:
            with zip_open(path) as zf:
                aes_entries = [{
                    "Path": zi.filename,
                    "Size": str(zi.file_size),
                    "Folder": zi.is_dir(),
                    "Attributes": "D" if zi.is_dir() else "",
                } for zi in zf.infolist()]
        except (OSError, zipfile.BadZipFile, RuntimeError):
            aes_entries = None
    largs = ["l", "-slt"]
    if lpassword:
        largs.append("-p%s" % lpassword)
    wrapper = tar_wrapper(path)
    if wrapper:
        _mark("probe")
        # tar 流列目录要把整包解压一遍，重复打开同一归档（列表→解压前守卫）代价高，
        # 命中缓存时直接复用成员列表。
        _cached = _list_cache_get(_list_cache_key(path, lpassword))
        if _cached is not None:
            out, rc = "", 0
            aes_entries = _cached
        else:
            out = list_tar_stream(job, path)
            rc = 0
        _mark("run7z")
    else:
        zpath, forced_type = sfx_archive_path(path, job)
        if forced_type:
            largs.insert(1, "-t%s" % forced_type)  # 剥离前缀后强制指定真实归档类型
        elif from_suffix:
            # 后缀兜底时强制 7-Zip 按该类型试，失败就明确报错。
            forced_type = sevenz_type_for(detect_with_fallback(path)[0])
            if forced_type:
                largs.insert(1, "-t%s" % forced_type)
        largs += ["--", zpath]
        _mark("probe")
        _cached = _list_cache_get(_list_cache_key(zpath, lpassword, forced_type))
        if _cached is not None:
            rc, out = 0, ""
            aes_entries = _cached
        else:
            # 某些构建从首卷定位后续分卷会失败，拼成完整归档再试。
            rc, out = run7z(largs, job=job, capture_log=False)
        _mark("run7z")
        if rc != 0 and _looks_like_split_failure(path, out):
            # ZIP 分卷先试内存直读：SplitReader 顺序读各卷，中央目录在末卷也能定位，
            # 不落任何中转文件；列不出才回退合并。
            listed = None
            if is_zip(path):
                try:
                    with zip_open(path) as zf:
                        listed = [{
                            "Path": zi.filename,
                            "Size": str(zi.file_size),
                            "Folder": zi.is_dir(),
                            "Attributes": "D" if zi.is_dir() else "",
                        } for zi in zf.infolist()]
                except Exception:
                    listed = None
            if listed:
                aes_entries = listed
                rc = 0
            else:
                try:
                    # 列表阶段没有解压目标目录，临时归档落在分卷目录，避免再去挤系统盘。
                    merged = materialize_split_archive(
                        path, job, preferred_dir=os.path.dirname(path) or ".")
                except ValueError as exc:
                    raise ValueError(str(exc)) from None
                _mark("merge")
                largs[-1] = merged
                rc, out = run7z(largs, job=job, capture_log=False)
                _mark("run7z")
    lowered = (out or "").lower()
    if aes_entries is None and ("enter password" in lowered or "wrong password" in lowered):
        raise PasswordRequired("该压缩包已加密（含文件名），需要密码才能列出内容")
    if aes_entries is not None:
        parsed = aes_entries
    else:
        parsed = parse_7z_listing(out)
        if rc != 0 and not parsed:
            # 魔数与后缀都走不通时给明确的「非压缩包」提示。
            if from_suffix and "is not archive" in lowered:
                raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
            raise RuntimeError("7-Zip 无法读取压缩包（可能需要密码或分卷不完整）")
    entries = parsed
    # 前端「先列表、后解压」会让同一归档在守卫/探测/列表里被列多次；此处回填缓存。
    cache_path, cache_type = path, ""
    if not wrapper:
        cache_path, cache_type = zpath, forced_type
    _list_cache_put(_list_cache_key(cache_path, lpassword, cache_type), parsed)
    # 无法解码的名称按所选代码页以文本回传。
    guessed = ""
    _mark("parse")
    # 每条目的乱码判定只算一次并复用。
    garbled_flags = [looks_garbled(e.get("Path", "")) for e in entries]
    if not codec and any(garbled_flags):
        guessed = guess_codepage(entries)
    effective = codec or guessed
    for e, garbled in zip(entries, garbled_flags):
        original = e.get("Path", "")
        if effective and garbled:
            e["FixedPath"] = fix_name(original, effective, from_bytes=True)
        else:
            e["FixedPath"] = original
        e["Garbled"] = garbled
    _mark("names")
    # 耗时明细写服务端日志（毫秒），并随响应返回给前端便于现场定位。
    _tm_ms = {k: round(v * 1000, 1) for k, v in _tm.items()}
    try:
        log("列目录耗时 path=%s entries=%d %s" % (path, len(entries), _tm_ms))
    except Exception:
        pass
    return {
        "path": path, "entries": entries, "count": len(entries),
        "zip": is_zip(path), "format": detect_format(path), "codepage": effective,
        "guessedCodepage": guessed,
        "suggestCodepage": bool(guessed),
        "output": out[-4000:],
        "fromSuffix": from_suffix,
        "notice": ("文件头未能识别格式，已按扩展名尝试作为 %s 打开；若打开失败请确认文件格式。" % detect_with_fallback(path)[0]) if from_suffix else "",
        "timings": _tm_ms,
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
    # 四舍五入后可能正好进位到 1024（如 1048575 B 会显示成 1024 KB），再升一级。
    if float(text) >= 1024 and i < len(units) - 1:
        i += 1
        text = "%.1f" % (float(text) / 1024)
    return "%s %s" % (text, units[i])

class SizeConfirmRequired(RuntimeError):
    """解压体积超过上限，等待用户确认是否继续；携带估算体积供界面展示。"""
    def __init__(self, size_bytes):
        self.size_bytes = size_bytes
        super().__init__("解压后体积约 %s，超过 %s 上限，已暂停。是否继续解压？"
                         % (_human_bytes(size_bytes), _human_bytes(EXTRACT_MAX_BYTES)))

def _extract_guard(state, plain_bytes, packed_bytes):
    """累计解出字节与压缩比，超限立即中止，防止压缩炸弹写满磁盘。

    packed 口径是每个成员只累加一次 compress_size（由调用方传 0 表示已计入）。
    state["size_confirmed"] 为真时跳过体积上限（用户已确认），压缩比守卫仍保留。
    """
    if packed_bytes:
        state["packed"] += packed_bytes
    state["plain"] += plain_bytes
    if not state.get("size_confirmed") and state["plain"] > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(state["plain"])
    if state["packed"] > 0 and state["plain"] > state["packed"] * EXTRACT_MAX_RATIO:
        raise ExtractLimitExceeded("压缩比异常（疑似压缩炸弹），已中止")

def _zip_extract_plan(path, dest, members, name_codec, job, size_confirmed):
    """两条 Python ZIP 解压路径共用的前置：列中央目录、估算体积、体积/空间守卫。

    返回 (zinfos, need, wanted)；wanted 为 None 表示未指定成员（解压全部）。
    """
    os.makedirs(dest, exist_ok=True)
    with zip_open(path) as _zf:
        zinfos = _zf.infolist()
    need = sum(i.file_size for i in zinfos if not i.is_dir())
    wanted = None
    if members:
        # 原始 7-Zip 名称与修复后名称都接受。
        wanted = set()
        for m in members:
            wanted.add(m)
            wanted.add(fix_name(m, name_codec, from_bytes=True))
        # 按选中成员估算体积：只算真正会被写出的文件，避免整包超限误报。
        wanted_norm = {_normalize_member_path(w) for w in wanted}
        items = [((i.filename, fix_name(i.filename, name_codec)), i.file_size, i.is_dir())
                 for i in zinfos]
        selected = _selected_member_size(items, wanted_norm)
        if selected is not None:
            need = selected
    if not size_confirmed and need > EXTRACT_MAX_BYTES:
        raise SizeConfirmRequired(need)
    _check_free_space(dest, need, job=job)
    return zinfos, need, wanted

def _write_plain_zip_member(zf, zi, target, overwrite, limit_state, name,
                            chunk=1024 * 1024, zlib_corrupt_msg=None):
    """ZIP 普通（非 AES）成员写出：覆盖走临时名、CRC 通过再原子替换，失败清残留。

    zlib_corrupt_msg 非空时用它格式化 zlib.error 提示（代码页路径专用）；否则按
    通用「解压失败」处理（AES 路径）。
    """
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
            while True:
                block = src.read(chunk)
                if not block:
                    break
                _extract_guard(limit_state, len(block),
                               zi.compress_size if dst.tell() == 0 else 0)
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
            _unlink_quiet(tmp_target or target)

def _raise_no_zip_member_match():
    raise RuntimeError(
        "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")

def extract_zip_with_codec(job, path, dest, codec, members=None, overwrite=True,
                            auto_rename=False, size_confirmed=False):
    """用 Python 解压旧式编码的 ZIP，并修复成员名称。"""
    zinfos, _need, wanted = _zip_extract_plan(
        path, dest, members, codec, job, size_confirmed)
    count = 0
    skipped = 0
    limit_state = {"plain": 0, "packed": 0, "size_confirmed": size_confirmed}
    with zip_open(path) as zf:
        infos = zf.infolist()
        total = len(infos) or 1
        for idx, zi in enumerate(infos):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            name = fix_name(zi.filename, codec)
            if wanted is not None:
                if zi.filename not in wanted and name not in wanted:
                    continue
            target = safe_join(dest, name)
            if zi.is_dir():
                os.makedirs(target, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if auto_rename and os.path.exists(target):
                    # 自动重命名：另存「名字_1」，已有同名文件不动。
                    target = unique_target(target)
                    job["log"].append("已改名写入 %s" % os.path.relpath(target, dest))
                elif not overwrite and os.path.exists(target):
                    skipped += 1
                    job["log"].append("跳过已存在 %s" % name)
                    continue
                _write_plain_zip_member(
                    zf, zi, target, overwrite, limit_state, name,
                    zlib_corrupt_msg="解压失败：ZIP 数据已损坏或与目录记录不一致（%s）")
                # 只把真实文件计入数量，目录条目不算解压出来的文件。
                count += 1
            job["progress"] = min(99, int(idx * 100 / total))
            job["log"].append("解出 %s" % name)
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

_OPENSSL_CACHE = [None]

def _find_openssl():
    if _OPENSSL_CACHE[0] is None:
        _OPENSSL_CACHE[0] = shutil.which("openssl") or ""
    return _OPENSSL_CACHE[0] or None

class _EvpAes:
    """用 ctypes 调 libcrypto 的 EVP 做 AES-ECB，支持 128/192/256，优先用进程内已加载符号。"""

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
    global _EVP_AES, _EVP_AES_FAILED
    if _EVP_AES is not None or _EVP_AES_FAILED:
        return _EVP_AES
    for name in _EvpAes._LIB_NAMES:
        try:
            lib = ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL) if name else ctypes.CDLL(None)
            _EVP_AES = _EvpAes(lib)
            return _EVP_AES
        except Exception:
            continue
    _EVP_AES_FAILED = True
    return None

def _aes_ecb_encrypt(key, data):
    """AES-ECB 加密（长度须为 16 的倍数）；pycryptodome → EVP → openssl → 纯 Python 逐级降级。"""
    bits = len(key) * 8
    if bits not in (128, 192, 256):
        raise ValueError("不支持的 AES 密钥长度 %d 字节" % len(key))
    if _PyCryptoAES is not None:
        with _CACHE_LOCK:
            cipher = _AES_ECB_CACHE.get(key)
            if cipher is None:
                cipher = _PyCryptoAES.new(key, _PyCryptoAES.MODE_ECB)
                if len(_AES_ECB_CACHE) >= _AES_ECB_CACHE_MAX:
                    _AES_ECB_CACHE.clear()
                _AES_ECB_CACHE[key] = cipher
        return cipher.encrypt(data)
    evp = _load_evp_aes()
    if evp is not None:
        try:
            return evp.encrypt(key, data)
        except Exception:
            # EVP 可能不兼容，标记失败并永久回退。
            global _EVP_AES_FAILED
            _EVP_AES_FAILED = True
    openssl = _find_openssl()
    if openssl:
        try:
            r = subprocess.run([openssl, "enc", "-aes-%d-ecb" % bits, "-K", key.hex(), "-nopad"],
                               input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=120)
            if r.returncode == 0 and len(r.stdout) == len(data):
                return r.stdout
        except Exception:
            pass
    w, nr = _aes_expand_key(key)
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        out[off:off + 16] = _aes_encrypt_block(w, data[off:off + 16], nr)
    return bytes(out)

class _AES_CTR:
    """WinZip AES 的 CTR：16 字节小端计数器，从 1 开始逐块递增。"""

    CHUNK_BLOCKS = 16384  # 每次生成 256 KiB 密钥流：有 AES-NI 时够快，软回退时保留上一块即可续解

    def __init__(self, key):
        self.key = key
        self.block = 0
        self.buf = b""

    def decrypt(self, data):
        out = bytearray(len(data))
        pos = 0
        while pos < len(data):
            if not self.buf:
                n = self.CHUNK_BLOCKS
                counters = b"".join(
                    (self.block + i + 1).to_bytes(16, "little") for i in range(n))
                self.buf = _aes_ecb_encrypt(self.key, counters)
                self.block += n
            take = min(len(self.buf), len(data) - pos)
            chunk = data[pos:pos + take]
            # 大整数整块异或，比逐字节快一个数量级，结果一致。
            xored = int.from_bytes(chunk, "big") ^ int.from_bytes(self.buf[:take], "big")
            out[pos:pos + take] = xored.to_bytes(take, "big")
            self.buf = self.buf[take:]
            pos += take
        return bytes(out)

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

def extract_zip_aes(job, path, dest, password, encoding, members=None, overwrite=True,
                    codec="", auto_rename=False, size_confirmed=False):
    """自行实现 WinZip AES 解密：7-Zip 的 -p 只按 UTF-8 处理密码。"""
    try:
        pwbytes = password.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        raise ValueError("密码编码 %s 无效或无法表示输入的密码" % encoding)
    name_codec = codec or encoding
    zinfos, _need, wanted = _zip_extract_plan(
        path, dest, members, name_codec, job, size_confirmed)
    count, skipped = 0, 0
    chunk = 1024 * 1024
    limit_state = {"plain": 0, "packed": 0, "size_confirmed": size_confirmed}
    with zip_open_stream(path) as (zf, f):
        infos = zf.infolist()
        total = len(infos) or 1
        for idx, zi in enumerate(infos):
            if job.get("cancelled"):
                raise RuntimeError("任务已取消")
            f.seek(zi.header_offset)
            hdr = f.read(30)
            if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
                raise RuntimeError("成员 %s 的局部头损坏" % zi.filename)
            _, _, flag, method, _, _, crc, csize, usize, nl, el = struct.unpack(
                "<4s5H3L2H", hdr)
            nb = f.read(nl)
            extra = f.read(el)
            # 名称可能是 UTF-8（未置 0x800）或旧式代码页。
            if flag & 0x800:
                name = nb.decode("utf-8", "replace")
            else:
                try:
                    name = nb.decode("utf-8")
                except UnicodeDecodeError:
                    try:
                        name = nb.decode(name_codec)
                    except (UnicodeDecodeError, LookupError):
                        name = nb.decode("latin-1")
            if wanted and not (zi.filename in wanted or name in wanted
                               or name.replace("\\", "/") in wanted):
                continue
            target = safe_join(dest, name)
            if zi.is_dir():
                # 目录条目不属于解出来的文件，不计数。
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if auto_rename and os.path.exists(target):
                # 自动重命名：另存「名字_1」，已有文件不动。
                target = unique_target(target)
                job["log"].append("已改名写入 %s" % os.path.relpath(target, dest))
            elif not overwrite and os.path.exists(target):
                skipped += 1
                job["log"].append("跳过已存在 %s" % name)
                continue
            aes = _parse_aes_extra(extra) if (flag & 1) and method == 99 else None
            if aes is None:
                if flag & 1:
                    raise RuntimeError(
                        "成员 %s 使用非 AES 加密，请改用默认编码解密" % name)
                # 与代码页路径共用写出逻辑：覆盖走临时名、CRC 通过再原子替换。
                _write_plain_zip_member(zf, zi, target, overwrite, limit_state,
                                        name, chunk=chunk)
                count += 1
            else:
                vendor, strength, actual_method = aes
                # WinZip AES：strength 1/2/3 = AES-128/192/256，salt 8/12/16 字节。
                if strength not in (1, 2, 3):
                    raise RuntimeError(
                        "成员 %s 的 AES 强度不受支持（strength=%d）" % (name, strength))
                if actual_method != 8:
                    raise RuntimeError(
                        "成员 %s 的压缩方式不受支持（method=%d）" % (name, actual_method))
                keylen = 8 * (strength + 1)   # 1/2/3 → 16/24/32 字节
                salt_len = 4 * (strength + 1) # 1/2/3 → 8/12/16 字节
                # 长度以中央目录为准，兼容 data descriptor（本地头 csize 为 0）。
                data_len = zi.compress_size - (12 + salt_len)
                if zi.compress_size < 12 + salt_len or data_len < 0:
                    raise RuntimeError("成员 %s 的加密数据过短" % name)
                salt = f.read(salt_len)
                verifier = f.read(2)
                derived = hashlib.pbkdf2_hmac("sha1", pwbytes, salt, 1000,
                                              2 * keylen + 2)
                if not hmac.compare_digest(derived[2 * keylen:], verifier):
                    raise PasswordRequired(
                        "密码错误（按 %s 编码派生），请确认密码和编码" % encoding)
                key, mac = derived[:keylen], derived[keylen:2 * keylen]
                ctr = _AES_CTR(key)
                hm = hmac.new(mac, digestmod=hashlib.sha1)
                dec = zlib.decompressobj(-15)
                crc_calc, written = 0, 0
                remaining = data_len
                # 小成员（≤4 MiB）在内存里解完、校验通过再一次性写目标文件：
                # 全程不落地中转文件。大成员仍写同目录临时文件，校验全通过再原子
                # 替换，否则失败会留下部分明文并毁掉原文件。
                in_memory = usize <= AES_MEMORY_LIMIT
                buf = bytearray() if in_memory else None
                target_dir = os.path.dirname(target) or "."
                fd = tmp_target = None
                if not in_memory:
                    fd, tmp_target = tempfile.mkstemp(prefix=".YuZip-aes-", dir=target_dir)
                    job.setdefault("tempfiles", []).append(tmp_target)
                    _temp_journal_add(tmp_target)
                try:
                    dst = _io.BytesIO() if in_memory else os.fdopen(fd, "wb")
                    with dst:
                        while remaining > 0:
                            n = min(chunk, remaining)
                            block = f.read(n)
                            if len(block) != n:
                                raise RuntimeError("成员 %s 数据不完整" % name)
                            # WinZip AES 规定 HMAC 覆盖密文。
                            hm.update(block)
                            plain_ct = ctr.decrypt(block)
                            out = dec.decompress(plain_ct)
                            if out:
                                _extract_guard(limit_state, len(out), n)
                                dst.write(out)
                                crc_calc = zlib.crc32(out, crc_calc)
                                written += len(out)
                            remaining -= n
                        tail = dec.flush()
                        if tail:
                            _extract_guard(limit_state, len(tail), 0)
                            dst.write(tail)
                            crc_calc = zlib.crc32(tail, crc_calc)
                            written += len(tail)
                        auth = f.read(10)
                        if len(auth) != 10 or not hmac.compare_digest(hm.digest()[:10], auth):
                            raise RuntimeError("成员 %s 的 HMAC 校验失败（数据可能损坏）" % name)
                        # AE-2 规范说头部 CRC 固定为 0，但 WinZip/部分国产工具实际会写真实
                        # CRC，只认规范会让这类包一律报「CRC 校验失败」。因此 AE-2 只在
                        # 头部 CRC 非 0 时才比对；完整性仍以 HMAC 为准，不放松校验强度。
                        if vendor >= 2:
                            crc_ok = (crc == 0) or ((crc_calc & 0xffffffff) == crc)
                        else:
                            crc_ok = (crc_calc & 0xffffffff) == crc
                        if written != usize or not crc_ok:
                            raise RuntimeError("成员 %s 的大小或 CRC 校验失败" % name)
                        if in_memory:
                            buf = dst.getvalue()
                    if in_memory:
                        with open(target, "wb") as out_fh:
                            out_fh.write(buf)
                    else:
                        os.replace(tmp_target, target)
                        _temp_journal_remove(tmp_target)
                except Exception:
                    # 校验失败或中断：丢临时文件，目标文件不动。
                    if tmp_target is not None:
                        _unlink_quiet(tmp_target)
                    raise
                count += 1
            job["progress"] = min(99, int((idx + 1) * 100 / total))
            job["log"].append("解出 %s" % name)
    if members and not count and not skipped:
        _raise_no_zip_member_match()
    return count, skipped

def zip_needs_codepage(path, password=""):
    """ZIP 里有未置 UTF-8 标志、按 UTF-8 解不开的名称时为 True。

    判定按 (realpath, 大小, mtime_ns) 短时缓存：同一次解压的多处探测共用一次
    中央目录扫描，大 ZIP 不必反复全量列出。
    """
    if password or not is_zip(path):
        return False
    try:
        st = os.stat(path)
        key = (os.path.realpath(path), st.st_size, st.st_mtime_ns)
    except OSError:
        key = None
    if key:
        with _CACHE_LOCK:
            found, hit = _lru_get(_CODEPAGE_CACHE, key)
            if found:
                return hit
    verdict = _zip_needs_codepage_uncached(path)
    if key:
        with _CACHE_LOCK:
            _lru_put(_CODEPAGE_CACHE, key, verdict, _CODEPAGE_CACHE_MAX)
    return verdict

def _zip_needs_codepage_uncached(path):
    try:
        with zip_open(path) as zf:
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

def list_tar_stream(job, path):
    """通过把外层流展开为 tar 来列出 foo.tar.gz 的成员。"""
    p1 = subprocess.Popen([SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen([SEVENZ, "l", "-slt", "-ttar", "-si"], stdin=p1.stdout,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="surrogateescape")
    p1.stdout.close()
    job["procs"] = [p1, p2]
    job["proc"] = p2
    out = _pump_pipeline(job, [p1, p2], stream=p2.stdout, collect=True)
    if job.get("cancelled"):
        raise RuntimeError("任务已取消")
    if p1.returncode not in (0, 1, None):
        raise RuntimeError("无法读取压缩包：数据流校验未通过（退出码 %d），文件可能已损坏或被截断"
                           % p1.returncode)
    return out

def extract_tar_stream(job, path, dest, members, overwrite, threads, password, codec="",
                       existing=None, auto_rename=False, size_confirmed=False, split=False):
    """解压 tar.gz 等单流归档；选中成员时用 7-Zip 的 include filter 直接解出，不落中间包。

    7-Zip 对 -si 的 tar 流支持 -- 之后的成员过滤器（文件、目录递归、原始字节名均验证有效），
    故一次管道直解、不落中间包。注意 7-Zip 的 "Files: N" 对 tar 流报的是全包数，
    不可作产出依据，仍以磁盘快照核对实际写出。
    """
    # 按成员解压时不复制/落地中间文件，也不该因会话里残留密码就误拒绝。
    if password and members:
        raise ValueError("%s 不支持带密码按成员解压，请先解压整个流或改用 7z/zip" % os.path.basename(path))
    # 解压前按 tar 成员估算总体积并检查链接/危险路径；与 7z 主路径守卫保持一致。
    # 同时拿到成员列表，用于识别选中的名字是否匹配到归档成员。
    _tar_total, tar_entries = _tar_stream_size_guard(path, job=job, size_confirmed=size_confirmed,
                                                     members=members, split=split)
    _check_free_space(dest, _tar_total, job=job)
    tar_files = sum(1 for e in tar_entries if not e.get("Folder")) if tar_entries else None
    if members:
        tar_files = len(members)
    # 磁盘快照：覆盖/跳过/自动重命名都靠它核对真实产出（7z 的 Files:N 对 tar 流不可信）。
    tar_before = _snapshot_entries(dest)
    already = _already_present(dest, members, codec) if members else 0
    # 外层进程：7z x -so 把 gzip/bz2/xz 流解成 tar 字节流，管道喂给第二段。
    p1 = subprocess.Popen([SEVENZ, "x", "-y", "-so", path], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    # 第二段：从 stdin 读 tar 流直接解到 dest。-snl -snh 让链接成员原样记录而不解成
    # 真实文件，防止逃逸；-bsp1 输出百分比，_pump_pipeline 按字节块解析进度。
    # 缓冲区用二进制（不给 text=True）：进度用 \x08 覆盖刷新，text 逐行读会积压到退出。
    args = ["x", "-si", "-ttar", "-y", "-snl", "-snh", "-bsp1", "-o%s" % dest,
            "-mmt=%d" % threads if threads else "-mmt=on"]
    if auto_rename:
        args.append("-aou")   # 同名文件另存成「名字_1」，原文件不动
    elif not overwrite:
        args.append("-aos")   # 同名文件跳过，磁盘状态不变
    if members:
        # 前端 selected 存的是 7z 的 Path（可能含 PUA/代理转义的原始字节名），
        # member_filters 与 7z 主路径 do_extract 同款口径还原成归档内的原始字节。
        args += ["--"] + member_filters(members, codec)
    p2 = subprocess.Popen([SEVENZ] + args, stdin=p1.stdout, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0)
    p1.stdout.close()
    job["procs"] = [p1, p2]
    job["proc"] = p2
    job["stage"] = "正在解压"
    job["progress"] = 0
    out = _pump_pipeline(job, [p1, p2], stream=p2.stdout, log=job["log"],
                         collect=True, parse_percent=True)
    if job.get("cancelled"):
        raise RuntimeError("任务已取消")
    if p2.returncode != 0:
        tar_err = _inspect_7z_errors(out)
        # 与 7z 主路径同口径：数据损坏优先于密码错，避免组合话术误弹密码框。
        if tar_err["data_error"]:
            raise RuntimeError("解压失败：数据校验未通过，压缩包可能已损坏或被截断")
        if tar_err["wrong_password"]:
            raise PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
        raise RuntimeError("解压失败（退出码 %d）" % p2.returncode)
    # 外层 7z 的退出码必须单独检查：gzip/bz2/xz 的尾部 CRC/长度损坏时，第二段往往
    # 已收完所有 tar 块并成功退出，只看 p2 会把「截断/校验和错误」当成解压成功。
    if p1.returncode not in (0, 1, None):
        raise RuntimeError(
            "解压失败：外层数据流校验未通过（退出码 %d），压缩包可能已损坏或被截断" % p1.returncode)

    if members:
        # 选中的名字是否匹配到归档成员：用与前端同源的 Path/FixedPath 列表判断，
        # 避免依赖磁盘快照（重复解压相同内容时 mtime 不变会误判为 0）。
        matched = 0
        if tar_entries:
            have = set()
            for e in tar_entries:
                for key in ("Path", "FixedPath"):
                    v = e.get(key)
                    if v:
                        have.add(_normalize_member_path(v))
                        have.add(_normalize_member_path(pua_escape(v)))
            for m in members:
                if (_normalize_member_path(m) in have
                        or _normalize_member_path(pua_escape(m)) in have):
                    matched += 1
        files_after, _dirs_after = _snapshot_entries(dest)
        written = sum(1 for p, s in files_after.items() if tar_before[0].get(p) != s)
        if not matched:
            raise RuntimeError(
                "没有匹配到选中的文件（文件名编码可能不对）。请在「文件名编码」里选择正确的编码后重新打开，再勾选解压。")
        result = {"dest": dest, "method": "7zzs-tar-stream", "files": written}
        notes = []
        if not written:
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
        renamed, used = repair_extracted_names(dest, codec, existing)
        if renamed:
            result["renamed"] = renamed
            result["filenameEncoding"] = used
            notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % (used.upper(), renamed))
        if notes:
            result["note"] = "；".join(notes)
        return result

    # 整包解压：管道 -aos 对 tar 流无效，只按实际写出来核对。
    # 解压管道已在上面统一执行完毕（out/p2/tar_before 均可复用）。
    files_written, note = _written_stats(out, dest, tar_before, overwrite,
                                         archive_files=tar_files)
    renamed, used = repair_extracted_names(dest, codec, existing)
    result = {"dest": dest, "files": files_written, "method": "7zzs-tar-stream", "output": out[-4000:]}
    notes = []
    if note:
        notes.append(note)
    if auto_rename:
        auto_note = _auto_rename_note(tar_before, dest)
        if auto_note:
            notes.append(auto_note)
    if renamed:
        result["renamed"] = renamed
        result["filenameEncoding"] = used
        notes.append("文件名非 UTF-8，已按 %s 还原 %d 个名称" % (used.upper(), renamed))
    if notes:
        result["note"] = "；".join(notes)
    return result

def _extract_result_notes(result, *, note=None, before=None, dest=None,
                          auto_rename=False, skipped=0, count=0,
                          auto_cp=False, renamed=0, used=None):
    """统一装配解压结果的 note 字段，消除三处结果分支的重复拼装。

    notes 之间用「；」连接；顺序固定：前置 note → 自动编码提示 → 自动改名 →
    跳过提示 → 名称修复。各调用方只传自己有的素材。
    """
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

def _auto_rename_note(before, dest):
    """统计因同名冲突被自动改名的文件数。

    形如「名字_1」解压前不存在、又对应一个原本就存在的同名文件，据此识别。
    """
    files_before = set(before[0])
    files_after = _snapshot_entries(dest)[0]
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

def _snapshot_entries(root):
    """记录目录树条目状态：文件记 (大小, mtime)，目录单独成集。

    以字节路径为键，避免非 UTF-8 成员名在比对时丢精度。
    """
    files, dirs = {}, set()
    if not os.path.isdir(root):
        return files, dirs
    for dirpath, dirnames, filenames in os.walk(root.encode()):
        for name in dirnames:
            dirs.add(os.path.join(dirpath, name))
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                info = os.stat(full)
            except OSError:
                continue
            files[full] = (info.st_size, info.st_mtime_ns)
    return files, dirs

def _drop_new_outputs(dest, before_files, before_dirs, dest_existed, job=None):
    """失败/取消时只删除本次新增的文件与空目录，解压前已有的一切原样保留。

    覆盖模式下被写坏的原文件无法还原（解压前没有备份），这里只负责清走残留；
    仅失败路径调用，正常成功不会触发，避免误删用户文件。
    """
    if not os.path.isdir(dest):
        return 0
    root = os.fsencode(dest)
    removed = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for name in filenames:
            p = os.path.join(dirpath, name)
            if p in before_files:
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
            job["log"].append("解压失败，已清理本次新增的 %d 个未完成文件" % removed)
        except Exception:
            pass
    return removed


def _run_partial_cleanup(job):
    """任务失败时按登记的快照清理未完成产物；成功后登记会被丢弃。"""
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
    """解析 7-Zip 错误输出，区分数据损坏与密码错误。

    加密文件解密后 CRC 不过时，7-Zip 固定打印
    "Data Error in encrypted file. Wrong password?"，同一句里同时有
    data error 与 wrong password 两个关键词。此时头文件已用密码解开、
    其余成员也已正常解出，是数据坏而非密码错，必须按损坏处理，不能弹密码框。
    返回各标志、失败成员名与 7-Zip 自报的坏文件数。
    """
    text = out or ""
    lowered = text.lower()
    # 只有明确的数据错误文案才算损坏；"sub items errors"/"archives with errors"
    # 是汇总行，密码错与损坏都会出现，不能据此判定，否则真密码错会被误当损坏。
    data_error = ("data error" in lowered or "crc failed" in lowered)
    has_pw_hint = ("wrong password" in lowered or "enter password" in lowered)
    # "Data Error in encrypted file. Wrong password?" 是「密码已解开但解密后 CRC 失败」，
    # 属数据坏；只有没有数据错误文案时的密码提示，才是真正的密码错。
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


def _count_new_files(dest, before):
    """统计相对快照 before 本次实际写出/变化的文件数。"""
    files_before = before[0]
    files_after = _snapshot_entries(dest)[0]
    return sum(1 for path, state in files_after.items()
               if files_before.get(path) != state)


def _already_present(dest, members, codec=""):
    """统计选中成员中解压前已存在的数量。

    「-aos 跳过」与「成员名对不上」都只输出 No files to process，靠它区分；
    成员名可能是修复名或原始字节，几种写法都试。
    """
    hit = 0
    base_real = os.path.realpath(dest)  # 所有成员共用，避免逐候选重复 realpath(dest)
    for name in members or []:
        candidates = [name, pua_escape(name), fix_name(name, codec)]
        found = False
        seen = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            try:
                target = safe_join(dest, cand, base_real)
            except (ValueError, OSError):
                continue
            if os.path.exists(target):
                found = True
                break
        if found:
            hit += 1
    return hit

def _written_stats(out, dest, before, overwrite, members=None, already=0, archive_files=None):
    """核对是否真的写出内容，返回 (文件数, 提示语)。

    没写出时 7-Zip 也返回 0（名字不匹配／空包／-aos 全跳过），故按目录变化核对。
    archive_files 为归档内文件总数（不含目录），传入后可精确算出被跳过的同名冲突数。
    """
    files_before, dirs_before = before
    files_after, dirs_after = _snapshot_entries(dest)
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
    # 跳过时只有 Files: 0，无匹配项则是 No files to process，
    # 据此区分「跳过」与「根本没解出东西」。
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
                yield dirpath, name, name_to_bytes(text)  # PUA 转义（旧版本）

def repair_extracted_names(dest, codec="", existing=None):
    """把 7-Zip 写出的原始字节名解码后重命名；只处理本次解压新增的文件。"""
    found = list(_raw_name_entries(dest, existing))
    if not found:
        return 0, ""

    if not codec or codec.lower() in ("utf-8", "utf8", "auto"):
        best, _ = score_codepages([name for _d, _disk, name in found])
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
        if has_raw_bytes(m):
            raw = name_to_bytes(m)
        elif codec and codec.lower() not in ("utf-8", "utf8", "auto"):
            try:
                raw = m.encode(codec)
            except (UnicodeEncodeError, LookupError):
                raw = None
        if raw is None:
            out.append(m)
        else:
            out.append(raw)
    return out

def _retry_aou_if_skipped(args, job, path, before_state, dest, archive_files,
                          overwrite, auto_rename, members, out):
    """-aos 把带前缀伪装 ZIP 的成员误判为已存在而全跳过时，自动改用 -aou 重试。

    返回 (可能更新的 7z 输出, 是否走了自动重命名)。只在满足全部条件时触发：
    未开覆盖/自动重命名、整包解压（非按成员）、归档列表确认有文件、磁盘一个都没解出，
    且目标目录原本为空或归档是带前缀 SFX。避免改变常规归档「跳过同名」的语义。
    """
    if (overwrite or auto_rename or members or not archive_files
            or "-aos" not in args
            or (before_state[0] and zip_prefix_offset(path) <= 0)):
        return out, auto_rename
    files_after, _dirs_after = _snapshot_entries(dest)
    wrote = sum(1 for p, s in files_after.items() if before_state[0].get(p) != s)
    if wrote:
        return out, auto_rename
    retry_args = ["-aou" if a == "-aos" else a for a in args]
    job["log"].append("归档内有文件但常规解压未解出，已自动改用重命名方式重试")
    try:
        rc2, out2 = run7z(retry_args, job=job)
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


def _unique_folder(path):
    """同名时生成 X_N。

    与 unique_target 不同：这里只给最后一段加序号，不按扩展名插位置，
    因为目标是文件夹（名字里的点不是扩展名）。
    """
    if not os.path.exists(path):
        return path
    parent, name = os.path.split(path)
    number = 1
    while True:
        candidate = os.path.join(parent, "%s_%d" % (name, number))
        if not os.path.exists(candidate):
            return candidate
        number += 1


def _entry_is_folder(entry):
    value = entry.get("Folder")
    if isinstance(value, str):
        return value.strip().lower() in ("+", "true", "yes", "1")
    return bool(value)


def _top_folders(entries):
    """判断归档顶层布局。返回 (root, True) 表示只有一个顶层文件夹。"""
    roots = {}
    for entry in entries or []:
        norm = _normalize_member_path(entry.get("Path") or "")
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


def _occupied_target_plan(target):
    """目标名被文件占着时：找已存在的 X_N 文件夹复用，否则用 X_1 暂存落位。

    返回 (目录, 是否需要暂存)：暂存=True 时目标目录还不存在，不能直接往里写。
    """
    parent, name = os.path.split(target)
    number = 1
    while True:
        candidate = os.path.join(parent, "%s_%d" % (name, number))
        if os.path.isdir(candidate):
            return candidate, False
        if not os.path.exists(candidate):
            return candidate, True
        number += 1


def _smart_layout(path, params, container, entries):
    """算解压布局：写入目录、最终结果目录、是否需要暂存后整文件夹改名。

    单顶层文件夹：直接用归档里的文件夹名，不套包名。
    松散/多根：放进包名去复合后缀的文件夹。
    自动重命名只针对文件夹（整套换名 X_N），不逐文件改名。
    """
    stem = _archive_stem(path)
    auto_rename = bool(params.get("autoRename"))
    root, single = _top_folders(entries)
    # 原始字节名无法可靠地在磁盘上比对存在性，退回包名文件夹更稳妥。
    single = single and not has_raw_bytes(root)
    note = ""
    staging = False
    if single:
        target = os.path.join(container, root)
        if os.path.isdir(target):
            if auto_rename:
                final = _unique_folder(target)
                note = "目标文件夹已存在，整套内容已另存为「%s」" % os.path.basename(final)
                staging = True
                write_dir = ""
            else:
                final = target
                write_dir = container
        elif os.path.exists(target):
            final, staging = _occupied_target_plan(target)
            note = "目标位置被同名文件占用，整套内容已另存为「%s」" % os.path.basename(final)
            write_dir = "" if staging else final
        else:
            final = target
            write_dir = container
    else:
        final = os.path.join(container, stem)
        if os.path.isdir(final) and auto_rename:
            final = _unique_folder(final)
            note = "目标文件夹已存在，整套内容已另存为「%s」" % os.path.basename(final)
        elif os.path.exists(final) and not os.path.isdir(final):
            final, _ = _occupied_target_plan(final)
            note = "目标位置被同名文件占用，整套内容已另存为「%s」" % os.path.basename(final)
        write_dir = final
    return {
        "container": container,
        "root": root if single else stem,
        "single": single,
        "final": final,
        "staging": staging,
        "staging_dir": "",
        "write_dir": write_dir,
        "note": note,
    }


def _smart_entries(path, params, job):
    """取顶层布局需要的成员表；分卷先确定能否直读，必要时提前合并并复用。

    返回 (entries, zpath)：zpath 可能与 path 不同（提前合并的临时归档），
    调用方沿用它解压，避免二次合并几 GB 的分卷。
    """
    zpath = path
    if split_volume_parts(path) and not is_zip(path):
        if _split_direct_ok(path, job, params.get("password") or ""):
            zpath = path
        else:
            job["stage"] = "正在合并分卷"
            zpath = materialize_split_archive(path, job, preferred_dir=None)
            job["_smart_merged_path"] = zpath
    try:
        listing = do_list(job, {
            "path": zpath,
            "password": params.get("password") or "",
            "codepage": params.get("codepage") or "",
            "uid": params.get("uid"),
        })
    except PasswordRequired:
        # 密码不对/缺密码时布局未知：交给后面的解压阶段报出准确错误，避免
        # 把「列目录失败」的错误文案泄漏给用户。
        return None, zpath
    except SizeConfirmRequired:
        raise
    except Exception:
        # 列不出（损坏/暂时不支持等）时不阻断：按旧布局走，真正解压时再报错。
        return None, zpath
    return listing.get("entries") or [], zpath


def _smart_finish(layout, job=None):
    """单顶层文件夹需要整套换名时，把暂存目录里的顶层文件夹搬到最终名字。"""
    staging = layout.get("staging_dir")
    if not staging:
        return
    final = layout["final"]
    source = os.path.join(staging, layout["root"])
    try:
        if os.path.isdir(source):
            if os.path.exists(final):
                raise ValueError("目标位置已被占用：%s" % final)
            os.rename(source, final)
        else:
            # 空包等没解出顶层目录的情况：暂存目录本身作为结果。
            os.rename(staging, final)
    finally:
        if os.path.isdir(staging):
            shutil.rmtree(staging, ignore_errors=True)
    if job is not None and layout.get("note"):
        job["_smart_note"] = layout["note"]


def do_extract(job, params):
    """解压入口：失败时按登记的快照清走本次新增的残留文件。"""
    try:
        result = _do_extract_impl(job, params)
    except (PasswordRequired, SizeConfirmRequired):
        # 还没写盘就需要用户补密码/确认，目录无需扫描。
        job.pop("_partial_cleanup", None)
        raise
    except BaseException:
        _run_partial_cleanup(job)
        raise
    # 智能布局的说明（如「整套另存为 X_1」）并入结果说明。
    note = job.pop("_smart_note", "")
    if note:
        result["note"] = note if not result.get("note") else note + "；" + result["note"]
    return result


def _do_extract_impl(job, params):
    path = safe_path(params.get("path"), must_exist=True)
    uid = params.get("uid")
    if acl_denied(path, uid):
        raise ValueError("当前用户没有读取该压缩包的权限")
    from_suffix = assert_archive(path)
    mismatch = detect_mislabeled(path)
    if mismatch:
        raise ValueError(mismatch)
    # 长前缀自解压包 7-Zip 认不出，改对切出的副本操作。
    zpath, forced_type = sfx_archive_path(path, job)
    # 后缀兜底时强制按该类型解压，失败明确报错。
    if not forced_type and from_suffix:
        forced_type = sevenz_type_for(detect_with_fallback(path)[0])

    dest_arg = (params.get("dest") or "").strip()
    if dest_arg:
        container = safe_path(dest_arg)
    else:
        container = safe_path(os.path.dirname(path) or ".")
    # 容器被同名文件占用时明确报错；智能解压只重命名文件夹，不改输出位置。
    if os.path.exists(container) and not os.path.isdir(container):
        raise ValueError("输出位置被同名文件占用：%s" % container)
    # acl_denied 的 write 模式内部会上溯到最近存在的目录，容器可能尚未创建。
    if acl_denied(container, uid, "write"):
        raise ValueError("当前用户没有写入目标目录的权限")

    # 智能解压：容器只代表「解压到哪一层」，最终文件夹由归档顶层布局决定。
    # 分卷大包：合并前先用首卷列目录做一次体积检查，超限立刻弹确认，
    # 避免把十几 GB 分卷拼完（耗时很久）才提示超限。
    # 已确认的任务跳过（用户点继续后的重跑），避免重复弹框。
    if not bool(params.get("sizeConfirmed")):
        job["stage"] = "正在检查压缩包"
        _premerge_size_check(path, job, password=params.get("password") or "")
    layout_entries, zpath = _smart_entries(path, params, job)
    layout = _smart_layout(path, params, container, layout_entries)
    final_dest = layout["final"]
    if layout.get("note"):
        # 说明先记在任务上：暂存/整文件夹改名只在部分分支发生，
        # 但「另存为 X_1」对用户是结果的一部分，任何分支都要带出去。
        job["_smart_note"] = layout["note"]
    # 真正写入的文件夹若已存在，必须它本身也可写：只校验容器会放过
    # 「容器有权限、目标子文件夹没有单独授权」的解压（文件会绕过网关 ACL
    # 被进程权限写进去）。新建文件夹只需容器可写即可。
    if os.path.isdir(final_dest) and acl_denied(final_dest, uid, "write"):
        raise ValueError("当前用户没有写入目标文件夹的权限：%s" % final_dest)
    if layout["staging"]:
        os.makedirs(container, exist_ok=True)
        dest = tempfile.mkdtemp(prefix=".yuzip-smart-", dir=container)
        layout["staging_dir"] = dest
    else:
        dest = layout["write_dir"]

    codec = params.get("codepage") or ""
    password = params.get("password") or ""
    pwd_encoding = params.get("passwordEncoding") or ""
    size_confirmed = bool(params.get("sizeConfirmed"))
    overwrite = bool(params.get("overwrite"))
    # 自动重命名 = 整套文件夹换名，由 _smart_layout 决定；解压器不做逐文件改名。
    auto_rename = False
    threads = parse_threads(params.get("threads"))
    members = params.get("members") or None
    if members and not isinstance(members, list):
        raise ValueError("members 必须是数组")
    # 最终结果目录的基线：产出统计与乱码改名都以它为准
    # （单顶层文件夹时可能位于容器之下，不能拿容器当基线）。
    target_before = _snapshot_entries(final_dest)
    # 记录目录原有文件：乱码修复只看新增，产出核对也以此为基线。
    # 单顶层文件夹会直接写入容器（容器可能是很大的共享目录），此时只快照最终
    # 文件夹，别为了解压一个包去遍历整个父目录。
    if os.path.realpath(dest) == os.path.realpath(final_dest):
        before_state = _snapshot_entries(dest)
    else:
        before_state = target_before
    if layout["staging"]:
        # 暂存目录是本任务新建的，失败时整棵删除。
        job["_partial_cleanup"] = (dest, {}, set(), False)
    else:
        job["_partial_cleanup"] = (final_dest, target_before[0], target_before[1],
                                   os.path.isdir(final_dest))
    existing_before = set(before_state[0]) | before_state[1]
    existing_target = set(target_before[0]) | target_before[1]
    # 记录哪些目标文件已存在，区分跳过与名称对不上。
    already = _already_present(dest, members, codec) if members else 0
    recheck_path(dest)
    os.makedirs(dest, exist_ok=True)

    # 分卷直读：7-Zip 从首卷定位后续卷时直接用首卷解压，Python 侧经 SplitReader
    # 顺序读各卷（zip_open / zip_open_stream），均不拼 GB 级临时包。
    # 仅当首卷直读探测失败（部分 7-Zip 构建无法定位后续卷）才回退合并，这是唯一兜底。
    # 合并临时归档写进 dest 后要补进 before_state 基线：_written_stats /
    # repair_extracted_names / _auto_rename_note 以快照为准，只统计「解压真正新增」
    # 的文件，避免把几 GiB 的临时归档误报成解出的文件或尝试给它改名。
    merged_for_progress = False
    if split_volume_parts(path):
        early_merged = job.get("_smart_merged_path")
        if early_merged:
            # _smart_entries 为判断布局已经提前合并，直接复用，避免二次拷贝。
            zpath = early_merged
            merged_for_progress = True
        elif not _split_direct_ok(path, job, password):
            job["stage"] = "正在合并分卷"
            merged_for_progress = True
            zpath = materialize_split_archive(path, job, preferred_dir=dest)
        else:
            zpath = path
        if zpath != path:
            try:
                st = os.stat(os.fsencode(zpath))
                before_state[0][os.fsencode(zpath)] = (st.st_size, st.st_mtime_ns)
                existing_before.add(os.fsencode(zpath))
            except OSError:
                pass

    # 非 UTF-8 密码编码自行派生密钥，须在代码页探测前。
    if (password and pwd_encoding
            and pwd_encoding.lower() not in ("utf-8", "utf8", "auto")
            and is_zip(zpath)):
        count, skipped = extract_zip_aes(
            job, zpath, dest, password, pwd_encoding, members, overwrite, codec,
            auto_rename, size_confirmed)
        _smart_finish(layout, job)
        result = {"dest": final_dest, "files": count, "skipped": skipped,
                  "method": "zipfile-aes", "passwordEncoding": pwd_encoding}
        if codec and codec.lower() not in ("utf-8", "utf8", "auto"):
            result["filenameEncoding"] = codec
        return _extract_result_notes(result, before=before_state, dest=dest,
                                     auto_rename=auto_rename, skipped=skipped, count=count)

    # 旧式代码页修复路径：仅限 ZIP，且无密码（zipfile 无法解密）。
    auto_cp = False
    if not codec and not password and zip_needs_codepage(zpath, password):
        # 未选代码页但输出乱码时猜 GBK，并告知用户。
        codec, auto_cp = "gbk", True
    if codec and is_zip(zpath) and not password and codec.lower() not in ("utf-8", "utf8", "auto"):
        count, skipped = extract_zip_with_codec(job, zpath, dest, codec, members, overwrite,
                                                auto_rename, size_confirmed)
        _smart_finish(layout, job)
        result = {"dest": final_dest, "files": count, "skipped": skipped,
                  "method": "zipfile-codepage",
                  "filenameEncoding": codec}
        return _extract_result_notes(result, before=before_state, dest=dest,
                                     auto_rename=auto_rename, skipped=skipped,
                                     count=count, auto_cp=auto_cp)

    # 分卷合并后须对完整归档判断/解压 tar 流，不能用首卷 .001（只是原始字节分片）。
    wrapper = tar_wrapper(zpath)
    if wrapper:
        # 直读分卷首卷时 zpath 就是 .001，其尾部是分片字节、ISIZE 无意义，
        # 传 split=True 让体积守卫跳过 gzip 尾快速否决，改用管道精确估值。
        tar_result = extract_tar_stream(job, zpath, dest, members, overwrite, threads,
                                        password, codec, existing_before, auto_rename,
                                        size_confirmed,
                                        split=bool(split_volume_parts(zpath)))
        _smart_finish(layout, job)
        tar_result["dest"] = final_dest
        return tar_result

    # -snl/-snh：链接成员原样记录而非解成真实文件，配合列表扫描拒绝链接。
    # -bsp1：向管道输出百分比进度（7-Zip 默认管道不输出），run7z 字节流解析后写 job["progress"]。
    args = ["x", "-snl", "-snh", "-bsp1", "-mmt=%d" % threads if threads else "-mmt=on", "-o%s" % dest]
    if password:
        args.append("-p%s" % password)
    if auto_rename:
        args.append("-aou")  # 同名文件另存成「名字_1」，原文件不动
    elif not overwrite:
        args.append("-aos")  # 跳过磁盘上已存在的文件
    if forced_type:
        args.insert(1, "-t%s" % forced_type)  # 剥离前缀后强制指定真实归档类型
# 只用一个 --：其后第一个文件名是归档本身，成员过滤器跟在后面。
    # 解压前先按 -slt 列表估算总体积并检查成员安全性，同时拿到成员列表以统计冲突。
    job["stage"] = "正在检查压缩包"
    _total, entries = _archive_size_guard(zpath, job=job, password=password, forced_type=forced_type,
                                          size_confirmed=size_confirmed, members=members)
    _check_free_space(dest, _total, job=job)
    # 归档内文件总数（不含目录），用于精确计算被跳过的同名文件数。
    archive_files = sum(1 for e in entries if not e.get("Folder")) if entries else None
    if members:
        # 按成员解压时只有选中的成员会被写入，总数应以选中数为准。
        archive_files = len(members)
    args += ["--", zpath]
    if members:
        args += member_filters(members, codec)
    # 进入解压阶段：进度改由 7-Zip 的 -bsp1 百分比驱动，阶段文字提示用户。
    # 合并过的分卷把解压映射到 20→100，直接解压（含直读分卷）用 0→100。
    job["stage"] = "正在解压"
    job["progress"] = 20 if merged_for_progress else 0
    rc, out = run7z(args, job=job,
                    progress_base=20 if merged_for_progress else 0,
                    progress_span=80 if merged_for_progress else 100)
    err = _inspect_7z_errors(out)
    # 加密文件数据损坏时 7-Zip 会同时打印 "Data Error" 与 "Wrong password?"：
    # 头文件已用密码解开、好文件也已解出，属数据坏。但真密码错（头不加密）也会
    # 打出完全相同的话术，只是**一个文件都解不出**。故用「本次是否写出好文件」
    # 区分：写出>0 = 部分损坏，保留好文件；写出==0 = 仍按密码错弹框。
    written_now = _count_new_files(dest, before_state) if (rc and err["data_error"]) else 0
    # 必须同时满足「7-Zip 明确点名了损坏成员」+「本次确实写出了好文件」才算部分损坏。
    # 只有 "CRC Failed"（如 AES HMAC 失败）没有 "Data Error : 成员" 命名行时不算，
    # 避免单文件损坏包把 7-Zip 仍创建的空/坏文件误当「好文件」而静默放过。
    partial_corrupt = bool(rc and err["data_error"] and err["failed"]
                           and written_now > 0 and not err["no_space"])
    # 部分损坏已解出好文件：跳过整个报错分支，按「部分成功」正常收尾，
    # 绝不能落到下面的兜底 raise（否则清理逻辑会删掉已解出的好文件）。
    if rc != 0 and not partial_corrupt:
        if from_suffix and err["not_archive"]:
            raise ValueError("无法识别该文件为压缩包（按文件头和扩展名尝试均未能打开），已中止操作")
        # 真密码错：含密码提示且没有好文件解出（头加密在打开阶段就失败、无写盘；
        # 头不加密则数据错误但 0 写出）——都要弹密码框，不要误报成数据损坏。
        elif err["has_pw_hint"]:
            raise PasswordRequired("密码错误或压缩包已损坏，请检查密码后重试")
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
    # 带前缀的伪装 ZIP（如 .mp4 实为 ZIP）在 -aos（跳过同名）下，7-Zip 可能把全部成员
    # 误判为已存在而一个都不解出（Files: 0），改勾「自动重命名」(-aou) 则正常。
    # 归档列表确认有文件、磁盘却没解出时自动用 -aou 重试一次，免去用户手动勾选。
    out, auto_rename = _retry_aou_if_skipped(
        args, job, zpath, before_state, dest if layout["staging"] else final_dest,
        archive_files, overwrite, auto_rename, members, out)
    # 单顶层文件夹需要整套换名时，把暂存目录里的文件夹搬到最终名字。
    _smart_finish(layout, job)
    # 没写出文件时也返回 0，须按最终结果目录的实际变化核对，
    # 否则会把没解出任何东西的任务报成成功。
    # 部分损坏时坏文件没解出，不能让 _written_stats 把它们误报成「同名跳过」。
    # 传 archive_files=None 只统计实际写出数、不出跳过提示，损坏说明由下面给出。
    files_written, note = _written_stats(out, final_dest, target_before, overwrite, members,
                                         already, None if partial_corrupt else archive_files)
    renamed, used = repair_extracted_names(final_dest, codec, existing_target)
    result = {"dest": final_dest, "files": files_written, "method": "7zzs", "output": out[-4000:]}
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
    return _extract_result_notes(result, note=note, before=before_state, dest=dest,
                                 auto_rename=auto_rename, renamed=renamed, used=used)

def _drop_partial(out, created=None):
    """删掉本任务写了一半的归档与分卷；created 中的用户既有文件绝不删除。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    created = created or set()
    targets = [base]
    try:
        for name in os.listdir(directory):
            if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
                targets.append(name)
    except OSError:
        pass
    for name in targets:
        if name in created:
            continue
        _unlink_quiet(os.path.join(directory, name))

def count_volumes(out):
    """为 `out` 生成的分卷数量（未分卷时为 0）。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    count = 0
    try:
        for name in os.listdir(directory):
            if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
                count += 1
    except OSError:
        return 0
    return count

def _first_volume(out):
    """分卷压缩时 7-Zip 实际写的是 out.001；返回真正会先被创建的那个路径。"""
    first = out + ".001"
    return first if os.path.exists(first) else out

# 进程内已占用的输出名（绝对路径）。所有任务都在本进程执行，内存集合足够。
_CLAIMED_OUTPUTS = set()

def _claim_output(out):
    """占用输出名，成功返回规范路径；已被占用返回 None。"""
    key = os.path.realpath(out)
    with OUTPUT_NAME_LOCK:
        if key in _CLAIMED_OUTPUTS:
            return None
        _CLAIMED_OUTPUTS.add(key)
        return key

def _release_claim(key):
    if key:
        with OUTPUT_NAME_LOCK:
            _CLAIMED_OUTPUTS.discard(key)

def _resolve_out_conflict(out, overwrite, auto_rename, job=None):
    """处理输出文件（含旧分卷）已存在的情况。

    未勾覆盖直接拒绝，绝不悄悄替换用户文件；勾了自动重命名则换名并返回说明。
    同时原子占用输出名，防止并发任务互覆盖。
    """
    if auto_rename:
        # 改名只针对主文件名，分卷后缀由 7-Zip 拼接。
        # 磁盘上已有同名（含分卷）或被并发任务占用都要顺延。
        candidate = out
        number = 0
        while True:
            marker = None
            if not os.path.exists(_first_volume(candidate)):
                marker = _claim_output(candidate)
            if marker is not None:
                if job is not None:
                    job["_claim"] = marker
                if candidate != out:
                    return candidate, "输出文件已存在，本次另存为 %s" % os.path.basename(candidate)
                return candidate, ""
            folder, name = os.path.split(out)
            stem, ext = os.path.splitext(name)
            number += 1
            candidate = os.path.join(folder, "%s_%d%s" % (stem, number, ext))
    if not os.path.exists(_first_volume(out)):
        marker = _claim_output(out)
        if marker is not None and job is not None:
            job["_claim"] = marker
            return out, ""
        # 名字被并发任务占用：当作已存在处理。
        if not overwrite:
            raise ValueError("输出文件正在被另一个任务写入: %s；请稍后重试" % os.path.basename(out))
    if overwrite:
        marker = _claim_output(out)
        # 名字被并发任务占用时 _claim_output 返回 None，不能再静默覆盖写入。
        if marker is None:
            raise ValueError("输出文件正在被另一个任务写入: %s；请稍后重试或开启自动重命名" %
                             os.path.basename(out))
        if job is not None:
            job["_claim"] = marker
        return out, ""
    raise ValueError("输出文件已存在: %s；如需替换请勾选「覆盖已有文件」，"
                     "或勾选「自动重命名」另存一份" % os.path.basename(out))

def archive_format_capabilities(fmt):
    """给前端置灰用的格式能力，与 do_archive 的实际分支保持一致。"""
    base = (fmt or '').strip().lower()
    zip_like = ('zip', 'jar', 'whl', 'apk', 'epub', 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp')
    volume_formats = ('7z', 'tar.gz', 'tgz', 'tar.bz2', 'tbz2', 'tar.xz', 'txz') + zip_like
    # 7-Zip 对 tar/gzip/bzip2/xz 的 -p 静默忽略（压出来仍是明文），
    # 仅 7z（-mhe=on 连名加密）与 ZIP（自研 AES）真加密。
    return {'volume': base in volume_formats,
            'archiveCodepage': base in zip_like,
            'password': base in ('7z', 'zip'),
            'passwordEncoding': base == 'zip'}

def _output_names(out):
    """输出归档本体与它当前的所有分卷名（同一目录下）。"""
    base = os.path.basename(out)
    directory = os.path.dirname(out) or "."
    names = [base]
    try:
        for name in os.listdir(directory):
            if name.startswith(base + ".") and name[len(base) + 1:].isdigit():
                names.append(name)
    except OSError:
        pass
    return directory, names

def _promote_output(temp, final):
    """把临时名归档及分卷换成正式名。

    a 命令只往已有归档追加、旧内容会残留，故先写临时名再整体替换，中途失败旧包完好；
    新包分卷更少时清掉多出的旧分卷。
    """
    directory = os.path.dirname(final) or "."
    tbase = os.path.basename(temp)
    fbase = os.path.basename(final)
    _, tnames = _output_names(temp)
    # 替换前先备份所有旧分卷；任一分卷替换失败就整体回滚，
    # 避免留下半新半旧的包（核对数据一致性比省几次 rename 更重要）。
    _, old_names = _output_names(final)
    backups = {}
    for name in old_names:
        src = os.path.join(directory, name)
        if not os.path.exists(src):
            continue
        fd, bak = tempfile.mkstemp(prefix=".YuZip-bak-", dir=directory)
        os.close(fd)
        os.replace(src, bak)
        backups[name] = bak
    kept = set()
    failed = []
    try:
        for name in tnames:
            rest = name[len(tbase):]
            src = os.path.join(directory, name)
            if not os.path.exists(src):
                continue
            try:
                os.replace(src, os.path.join(directory, fbase + rest))
                kept.add(fbase + rest)
            except OSError as e:
                failed.append("%s: %s" % (name, e))
        if failed:
            raise RuntimeError("归档已生成，但替换正式文件名失败（%s）；旧文件已保留，请检查目录权限后重试" %
                               "；".join(failed[:5]))
    except Exception:
        # 回滚：新文件删掉，旧文件从备份还原；任何失败都必须报错并保留 bak。
        rollback_errors = []
        for name in kept:
            try:
                os.unlink(os.path.join(directory, name))
            except OSError as e:
                rollback_errors.append("清理 %s 失败: %s" % (name, e))
        for name, bak in backups.items():
            try:
                os.replace(bak, os.path.join(directory, name))
            except OSError as e:
                rollback_errors.append("还原 %s 失败（备份仍在 %s）: %s" % (name, bak, e))
        if rollback_errors:
            raise RuntimeError("替换失败且回滚不完整（%s）；备份文件仍在，请人工检查" %
                               "；".join(rollback_errors[:5])) from None
        raise
    else:
        for bak in backups.values():
            _unlink_quiet(bak)
    return final

def archive_default_name(sources, fmt):
    """输出为目录时按首个源名生成的归档名，规则与前端默认名一致。"""
    first = sources[0] if sources else ""
    if first.endswith("/") or first.endswith(os.sep):
        stem = "archive"
    else:
        stem = re.sub(r"\.[^.]+$", "", os.path.basename(first)) or "archive"
    return "%s.%s" % (stem, fmt)

def do_archive(job, params):
    """任务入口：无论成功、失败还是取消，都释放输出名占用。"""
    try:
        return _do_archive_impl(job, params)
    finally:
        _release_claim(job.pop("_claim", None))

def _do_archive_impl(job, params):
    sources = params.get("sources") or []
    if not isinstance(sources, list) or not sources:
        raise ValueError("请至少选择一个文件或目录")
    sources = [safe_path(p, must_exist=True) for p in sources]
    uid = params.get("uid")
    for p in sources:
        if acl_denied(p, uid, "read"):
            raise ValueError("当前用户没有读取源文件的权限: %s" % p)
    fmt = params.get("fmt") or "7z"
    # fmt 会拼进输出文件名，只接受标识符式格式名，拦住路径跳转。
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$", fmt) or ".." in fmt:
        raise ValueError("无效的压缩格式: %s" % fmt)
    raw_out = params.get("output") or ""
    out = safe_path(raw_out)
    # 输出给的是目录时按源名自动补归档名，兼容以 / 结尾的输入。
    if raw_out.rstrip().endswith(("/", os.sep)) or os.path.isdir(out):
        out = safe_path(os.path.join(out, archive_default_name(sources, fmt)))
    if acl_denied(os.path.dirname(out) or out, uid, "write"):
        raise ValueError("当前用户没有写入输出目录的权限")
    # 输出冲突先改名再决定覆盖；须早于 _preexisting 记录，
    # 否则新名字会被当旧文件保护起来。
    auto_rename = bool(params.get("autoRename"))
    overwrite = bool(params.get("overwrite"))
    out, note = _resolve_out_conflict(out, overwrite, auto_rename, job)
    # 覆盖时先写临时名再整体替换，中途失败旧包完好。
    final_out = out
    if overwrite and not auto_rename:
        out = os.path.join(os.path.dirname(out) or ".",
                           ".YuZip-over-%s-%s" % (job["id"], os.path.basename(out)))
        # 记入 tempfiles：失败/取消时 worker 兜底删除；成功路径已被改名替换，清理是空操作。
        job.setdefault("tempfiles", []).append(out)
        _temp_journal_add(out)

    def _finish(result):
        """收尾：覆盖模式把临时归档换成正式名字，并把说明挂上。"""
        if out != final_out:
            _promote_output(out, final_out)
            _temp_journal_remove(out)
            result["output"] = final_out
        if note:
            result["note"] = note
        return result

    # 记录运行前已存在的输出/分卷，失败时不误删旧文件。
    job["_preexisting"] = set()
    try:
        base0 = os.path.basename(out)
        dir0 = os.path.dirname(out) or "."
        for name in os.listdir(dir0):
            if name == base0 or (name.startswith(base0 + ".") and name[len(base0) + 1:].isdigit()):
                job["_preexisting"].add(name)
    except OSError:
        pass
    out_dir = os.path.dirname(final_out)
    for p in sources:
        if p == final_out:
            raise ValueError("输出文件不能与源文件相同: %s" % p)
        if os.path.isdir(p) and (final_out == p or final_out.startswith(p + os.sep)):
            raise ValueError("输出文件不能放在待压缩目录内部，否则归档会包含自身")
    fmt = params.get("fmt") or "7z"
    # 非 zip 的自定义密码编码未实现，提前拦住说明原因。
    pwd_encoding_input = (params.get("passwordEncoding") or "").strip()
    if (pwd_encoding_input and pwd_encoding_input.lower() not in ("utf-8", "utf8", "auto")
            and fmt.strip().lower() != "zip"):
        raise ValueError("密码编码目前仅支持 ZIP 格式，请改用 ZIP 或将密码编码保持为 UTF-8")
    level = params.get("level")
    try:
        level = int(level) if level not in (None, "") else 6
    except (TypeError, ValueError):
        level = 6
    level = max(1, min(9, level))
    threads = parse_threads(params.get("threads"))
    volume = (params.get("volume") or "").strip()
    password = params.get("password") or ""
    # 密码编码仅自研 AES ZIP 写入器支持，-p 固定按 UTF-8。
    pwd_encoding = (params.get("passwordEncoding") or "").strip()
    if pwd_encoding.lower() in ("utf-8", "utf8", "auto"):
        pwd_encoding = ""
    parent = os.path.dirname(out)
    if parent:
        recheck_path(parent)
        os.makedirs(parent, exist_ok=True)

    common = ["-mx=%d" % level, "-mmt=%d" % threads if threads else "-mmt=on"]
    if password:
        common.append("-p%s" % password)
        if fmt == "7z":
            common.append("-mhe=on")
            # Linux CLI 总以 UTF-8 存归档名且无 -mcu 开关；界面用 0 表示不分卷。
    vol_args = ["-v%s" % volume] if volume and volume not in ("0", "0b", "0k", "0m", "0g") else []

    # 旧式代码页文件名：CLI 无可靠开关，ZIP 改用 zipfile 写原始字节。
    wanted_cp = (params.get("archiveCodepage") or params.get("codepage") or "").strip().lower()
    if wanted_cp in ("utf-8", "utf8", "auto"):
        wanted_cp = ""
    tar_map = {
        "tar.gz": "gzip", "tgz": "gzip", "tar.bz2": "bzip2", "tbz2": "bzip2",
        "tar.xz": "xz", "txz": "xz",
    }
    # 7-Zip 能解压但无法创建（没有可用的自由编码器）的格式。
    create_only = {
        "rar", "rar5", "lzh", "lha", "arj",
    }
    base_fmt = fmt.lower()
    # 7-Zip 对 tar/tar.gz/xz/zstd 等的 -p 静默忽略，压出来仍是明文；
    # 指定了密码就明确报错，别让用户误以为已加密。
    if password and base_fmt not in ("7z", "zip"):
        raise ValueError("当前格式（%s）不支持加密：7-Zip 会忽略密码并生成明文归档；"
                         "请改用 7z（连同文件名一起加密）或 zip" % base_fmt)
    if wanted_cp and wanted_cp not in ("auto", "gbk", "gb18030", "big5", "cp936", "cp950", "cp932", "cp949", "cp437", "cp850", "shift-jis", "shift_jis", "euc-kr"):
        raise ValueError("不支持的文件名编码: %s" % wanted_cp)
    zip_like = ("zip", "jar", "whl", "apk", "epub", "docx", "xlsx", "pptx", "odt", "ods", "odp")
    if wanted_cp and base_fmt in zip_like:
        if password:
            raise ValueError("传统编码 ZIP 由内置写入器生成，不支持加密；请改用 UTF-8 编码并设置密码")
        codec = {"cp936": "gbk", "cp950": "big5", "shift-jis": "cp932", "shift_jis": "cp932", "euc-kr": "cp949"}.get(wanted_cp, wanted_cp)
        return _finish(zip_archive_with_codec(job, sources, out, codec, level, volume))
    if wanted_cp and base_fmt != "zip":
        raise ValueError("非 UTF-8 文件名编码目前仅支持 ZIP 格式，请选择 ZIP 或改用 UTF-8")
    # -p 固定按 UTF-8 派生，GBK 密码只能走自研写入器（仅 ZIP）。
    if password and pwd_encoding and base_fmt != "zip":
        raise ValueError("密码编码目前仅支持 ZIP 格式（7-Zip 的密码固定按 UTF-8 处理）；"
                         "请改用 ZIP，或将「密码编码」保持为 UTF-8")
    if password and base_fmt == "zip":
        # ZIP 加密一律走自研 AES 写入器（7-Zip 的 zip+-p 报 E_INVALIDARG），
        # 自研写入器顺带解决密码编码问题。
        if volume and volume not in ("0", "0b", "0k", "0m", "0g"):
            raise ValueError("加密 ZIP 暂不支持分卷；如需分卷请使用 7z 格式")
        return _finish(zip_archive_aes(job, sources, out, password, pwd_encoding or "utf-8", level))
    if base_fmt in create_only:
        raise ValueError("7-Zip 可解压 %s，但没有开源压缩器可创建该格式；请用 7z/zip/tar.* 代替。" % fmt)
    # xz/bz2/gz 是单流单文件格式，7-Zip 对目录或多个源会直接报退出码 2，
    # 界面上的报错读不出原因，这里提前给出可操作的提示。
    if base_fmt in ("xz", "bz2", "gz") and (len(sources) > 1 or os.path.isdir(sources[0])):
        raise ValueError("%s 只能压缩单个文件；目录或多个文件请改用 tar.%s" % (fmt, base_fmt))

    def _tar_stream_pipeline(srcs, p2cmd, out_path, fmt_name, method, label):
        """把 7-Zip 的 tar 流（-so）经管道送进压缩器写出 out_path。

        两段进程都登记在 job["procs"] 上，取消/超时会一起停掉；
        占位符在 finally 里清理，/dev/null 是设备节点、绝不能删。
        """
        stream_dir = tempfile.gettempdir()
        # -so 下首个非开关参数只是「归档名」，内容全部走 stdout，不会落盘；
        # 用 /dev/null 当占位，连一个空文件都不在临时目录里出现。
        dummy = stream_dummy()
        try:
            p1 = subprocess.Popen([SEVENZ, "a", "-ttar", "-so", "-y", "-bb0", dummy] + srcs,
                                  cwd=stream_dir, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            p2 = subprocess.Popen(p2cmd, stdin=p1.stdout, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True,
                                  errors="surrogateescape", bufsize=1)
            p1.stdout.close()
            job["proc"] = p2
            # 保留两端，这样取消操作也会停止 tar 生产者。
            job["procs"] = [p1, p2]
            try:
                # parse_percent：压缩阶段也把 -bsp1 百分比写进 job["progress"]，
                # 同时让停滞超时随输出持续续期。
                all_log = _pump_pipeline(job, [p1, p2], stream=p2.stdout,
                                         log=job["log"], collect=True, parse_percent=True)
            except RuntimeError:
                _drop_partial(out_path, job.get("_preexisting"))
                raise
            if job.get("cancelled"):
                _drop_partial(out_path, job.get("_preexisting"))
                raise RuntimeError("任务已取消")
            if p2.returncode != 0 or p1.returncode != 0:
                _drop_partial(out_path, job.get("_preexisting"))
                raise RuntimeError("压缩失败（%s 管道退出码 %d/%d）"
                                   % (label, p1.returncode, p2.returncode))
            return _finish({"output": out_path, "format": fmt_name, "method": method,
                            "volumes": count_volumes(out_path),
                            "outputLog": "\n".join([l for l in all_log.split("\n")
                                                    if l.strip()][-100:])})
        finally:
            discard_stream_dummy(dummy)

    # 7-Zip CLI 无法创建 .zst（E_NOTIMPL），改走系统 zstd 编码器。
    if base_fmt in ("zst", "zstd", "tar.zst", "tzst"):
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise ValueError("当前系统没有 zstd 编码器，无法创建 %s；请改用 7z/zip/tar.gz" % fmt)
        zlevel = "-%d" % max(1, min(19, level))
        # zstd 用 -T 控制线程：自动跟随或固定 N；-f 允许覆盖。
        zthreads = "-T%d" % threads if threads else "-T0"
        return _tar_stream_pipeline(
            sources, [zstd_bin, "-q", "-f", zlevel, zthreads, "-o", out],
            out, fmt, "tar-zstd-pipe", "tar.zst")
    if base_fmt in tar_map:
        # -mx 属压缩器阶段，放错位置会被静默忽略。
        # -bsp1：-si 流式压缩默认无进度，长任务静默会被停滞超时误杀。
        cmd2 = ([SEVENZ, "a", "-t%s" % tar_map[base_fmt], "-si", "-y", "-bsp1",
                 "-mx=%d" % level] + (["-mmt=%d" % threads] if threads else ["-mmt=on"])
                + vol_args + ["--", out])
        return _tar_stream_pipeline(sources, cmd2, out, fmt, "7zzs-tar-pipe", "tar")

    type_map = {"gz": "gzip", "bz2": "bzip2", "xz": "xz", "7z": "7z", "zip": "zip", "tar": "tar"}
    ztype = type_map.get(base_fmt, base_fmt)
    # -bsp1：非终端 stdout 下 7-Zip 默认不输出进度，长任务会长时间静默而被
    # 停滞超时误判；强制走 stdout 后 run7z 能持续续期并显示进度。
    args = ["a", "-t%s" % ztype, "-bsp1"] + common + vol_args + ["--", out] + sources
    try:
        rc, out_log = run7z(args, job=job)
    except Exception:
        _drop_partial(out, job.get("_preexisting"))
        raise
    if rc != 0:
        _drop_partial(out, job.get("_preexisting"))
        raise RuntimeError("压缩失败（退出码 %d）: %s" % (rc, out_log[-800:]))
    return _finish({"output": out, "format": fmt, "method": "7zzs",
                    "volumes": count_volumes(out), "outputLog": out_log[-4000:]})

# HTTP 处理器

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # UnixStreamServer 用字符串作为 client_address，而
        # address_string() 无法对字符串做索引。
        client = str(self.client_address) if self.client_address else "-"
        log("%s - %s" % (client, fmt % args))

    def _path(self):
        raw = urllib.parse.urlsplit(self.path).path
        if GATEWAY_PREFIX and raw.startswith(GATEWAY_PREFIX + "/"):
            raw = raw[len(GATEWAY_PREFIX):]
        elif GATEWAY_PREFIX and raw == GATEWAY_PREFIX:
            raw = "/"
        return urllib.parse.unquote(raw)

    def _uid(self):
        uid = self.headers.get("X-Trim-Userid", "")
        # 仅本地开发显式关闭 ACL 时补默认 uid，让纯浏览器直连（无网关注入 header）
        # 能走通 full chain；生产开关关闭时必须保留无 uid 请求被 401 拒绝的行为。
        if not uid and os.environ.get("YUZIP_DEV_NO_ACL", "") in ("1", "true", "yes", "on"):
            return "1000"
        return uid

    def do_GET(self):
        path = self._path()
        if path == "/api/ping":
            # 界面探活用，不起子进程，可频繁调用。
            json_response(self, 200, {"ok": True, "app": APP_NAME})
            return
        if path == "/api/config":
            uid = self._uid()
            if not valid_uid(uid):
                error(self, 401, "缺少有效的网关用户身份")
                return
            home = ""
            if valid_uid(uid):
                for vol in range(1, 10):
                    guess = "/vol%d/%d" % (vol, int(uid))
                    if os.path.isdir(guess):
                        home = guess
                        break
            formats = ["7z", "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "gz", "bz2", "xz"]
            json_response(self, 200, {
                "ok": True, "app": APP_NAME,
                "codepages": codepage_choices(),
                "formats": formats,
                "archiveCapabilities": {f: archive_format_capabilities(f) for f in formats},
                "extractOnly": ["rar", "rar5", "arj", "lzh", "iso", "cab", "wim"],
                "home": home,
                "browseRoots": authorized_roots(uid),
            })
            return
        if path in ("/api/jobs", "/api/job", "/api/job/log"):
            uid = self._uid()
            if not valid_uid(uid):
                error(self, 401, "缺少有效的网关用户身份")
                return
        if path == "/api/jobs":
            r = {"ok": True, "jobs": list_jobs(uid)}
            r.update(job_queue_info())
            json_response(self, 200, r)
            return
        if path == "/api/job":
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            jid = q.get("id", [""])[0]
            view = job_view(jid, uid)
            if not view:
                error(self, 404, "任务不存在")
            else:
                json_response(self, 200, {"ok": True, "job": view})
            return
        if path == "/api/job/log":
# 按需取完整日志（轮询只回末尾 60 行）。
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            jid = q.get("id", [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
                    job = None
                lines = list(job["log"]) if job else None
            if lines is None:
                error(self, 404, "任务不存在")
            else:
                json_response(self, 200, {"ok": True, "log": lines})
            return
        if path.startswith("/api/"):
            error(self, 404, "未知接口")
            return
        rel = path.lstrip("/") or "index.html"
        target = os.path.realpath(os.path.join(WWW_DIR, rel))
        if not target.startswith(os.path.realpath(WWW_DIR) + os.sep) and target != os.path.realpath(WWW_DIR):
            error(self, 403, "forbidden")
            return
        if os.path.isdir(target):
            target = os.path.join(target, "index.html")
        if not os.path.isfile(target):
            error(self, 404, "not found")
            return
        ext = os.path.splitext(target)[1].lower()
        mime = {
            ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml",
            ".ico": "image/x-icon", ".json": "application/json; charset=utf-8",
        }.get(ext, "application/octet-stream")
        with open(target, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        path = self._path()
        if not path.startswith("/api/"):
            error(self, 404, "未知接口")
            return
        try:
            data = read_json(self)
        except Exception as exc:
            error(self, 400, "请求格式错误: %s" % exc)
            return
        uid = self._uid()
        if not valid_uid(uid):
            error(self, 401, "缺少有效的网关用户身份")
            return
        data["uid"] = int(uid)

        if path == "/api/jobs/clear":
            with JOBS_LOCK:
                for jid in [j for j, v in JOBS.items()
                            if v.get("done") and str(v.get("uid")) == str(uid)]:
                    JOBS.pop(jid, None)
            json_response(self, 200, {"ok": True})
            return

        if path == "/api/parallel":
            action = data.get("action") or "get"
            if action == "set":
                try:
                    n = set_parallel(data.get("max"))
                except ValueError as exc:
                    # 已回 400 须立刻 return，否则 n 未绑定抛错并重复写响应。
                    error(self, 400, str(exc))
                    return
                pump_jobs()
                json_response(self, 200, {"ok": True, "max": n, **job_queue_info()})
                return
            json_response(self, 200, {"ok": True, **job_queue_info()})
            return

        if path == "/api/cancel":
            jid = data.get("id", "")
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
                    job = None
                procs = list(job.get("procs") or []) if job else []
                proc = job.get("proc") if job else None
            if job:
                job["cancelled"] = True
                # 排队中直接摘除，并同步收尾状态，避免永久留在队列中无法回收。
            with PARALLEL_LOCK:
                for queued in [item for item in _JOB_QUEUE if item[0] == jid]:
                    try:
                        _JOB_QUEUE.remove(queued)
                    except ValueError:
                        pass
                if job and job.get("queued"):
                    with JOBS_LOCK:
                        job["done"] = True
                        job["finished"] = time.time()
                        job["error"] = "任务已取消"
                        job["queued"] = False
            if proc and proc not in procs:
                procs.append(proc)
            alive = [p for p in procs if p and p.poll() is None]
            for p in alive:
                try:
                    p.terminate()
                except Exception:
                    pass
            stopped = False
            for p in alive:
                try:
                    p.wait(timeout=5)
                    stopped = True
                except Exception:
                    try:
                        p.kill()
                        stopped = True
                    except Exception:
                        pass
            json_response(self, 200, {"ok": True, "cancelled": stopped})
            return

        if path == "/api/resolve-confirm":
            # 体积超限任务的用户处置：continue=带 sizeConfirmed 重新提交原任务；
            # cancel=把旧任务标记为已取消。参数取自服务端保存的 job["params"]，
            # 因此前端刷新后（后端仍在）依然可以处理，不依赖前端内存里的 jobParams。
            jid = data.get("id", "")
            action = data.get("action") or "continue"
            with JOBS_LOCK:
                job = JOBS.get(jid)
                if job and job.get("uid") is not None and str(job["uid"]) != str(uid):
                    job = None
                params = _unseal_job_params(job.get("params")) if job else None
                is_pending = bool(job and job.get("needConfirm") and not job.get("confirmResolved"))
            if not job or not is_pending or params is None:
                error(self, 400, "该任务当前不接受确认处理")
                return
            # 兼容两种写法：前端 app.js 发送 "cancelled"，历史接口/测试用 "cancel"。
            # 二者都表示取消；其余值（continue/continued/缺省）才走继续解压分支。
            if action in ("cancel", "cancelled"):
                with JOBS_LOCK:
                    job["confirmResolved"] = "cancelled"
                    job["cancelled"] = True
                    job["error"] = "任务已取消"
                    job["done"] = True
                    job["finished"] = time.time()
                    job["needConfirm"] = False
                json_response(self, 200, {"ok": True, "action": "cancelled"})
                return
            # continue：清掉待确认标记，带 sizeConfirmed 重新入队。
            # job["kind"] 为 "extract"/"archive"，统一去掉 "/"、"api/" 前缀再查路由。
            _kind = job["kind"].lstrip("/")
            if _kind.startswith("api/"):
                _kind = _kind[4:]
            route_fn = {"extract": do_extract, "archive": do_archive}.get(_kind)
            if route_fn is None:
                error(self, 400, "该任务类型不支持继续解压")
                return
            with JOBS_LOCK:
                job["confirmResolved"] = "continued"
                job["needConfirm"] = False
                job["error"] = "用户已确认继续解压，任务已重新提交"
            submit_params = dict(params)
            submit_params["uid"] = uid
            submit_params["sizeConfirmed"] = True
            new_id = new_job(job["kind"], job.get("title", ""), uid, submit_params)
            submit_job(new_id, route_fn, submit_params)
            json_response(self, 200, {"ok": True, "action": "continued", "id": new_id})
            return

        if path == "/api/list":
            # 列目录很快，直接返回结果而非任务 ID。
            job = {"id": "-", "kind": "list", "progress": 0, "log": [],
                   "proc": None, "procs": [], "cancelled": False}
            try:
                result = do_list(job, data)
            except PasswordRequired as exc:
                error(self, 401, str(exc), needPassword=True)
                return
            except Exception as exc:
                error(self, 400, str(exc))
                return
            finally:
                # /api/list 不经过 worker()，临时 SFX 切片在这里清理。
                for tmp in job.pop("tempfiles", []):
                    _unlink_quiet(tmp)
            result["ok"] = True
            json_response(self, 200, result)
            return

        if path == "/api/probe":
            try:
                result = probe_archive(data.get("path"), uid)
            except Exception as exc:
                error(self, 400, str(exc))
                return
            result["ok"] = True
            json_response(self, 200, result)
            return

        if path == "/api/browse":
            try:
                result = browse_dirs(data.get("path") or "", uid)
            except Exception as exc:
                error(self, 400, str(exc))
                return
            result["ok"] = True
            json_response(self, 200, result)
            return

        if path == "/api/stat":
            try:
                items = stat_sources(data.get("paths") or [], uid)
            except Exception as exc:
                error(self, 400, str(exc))
                return
            json_response(self, 200, {"ok": True, "items": items})
            return

        if path == "/api/vault":
            action = data.get("action") or "list"
            try:
                existed = False
                if action == "list":
                    items = vault_list(uid)
                elif action == "save":
                    pwd = data.get("password")
                    # API 边界校验类型：非字符串会让 _vault_enc 原样返回而明文落盘。
                    if not isinstance(pwd, str) or not pwd:
                        error(self, 400, "密码必须是非空字符串")
                        return
                    is_new = vault_remember(uid, pwd, data.get("label"))
                    items = vault_list(uid)
                    existed = not is_new
                elif action == "update":
                    pwd = data.get("password")
                    if not isinstance(pwd, str) or not pwd:
                        error(self, 400, "密码必须是非空字符串")
                        return
                    if not vault_update(uid, data.get("id"), pwd,
                                        data.get("label")):
                        error(self, 400, "没有找到要修改的密码条目")
                        return
                    items = vault_list(uid)
                elif action == "delete":
                    vault_forget(uid, data.get("id"))
                    items = vault_list(uid)
                else:
                    error(self, 400, "未知操作: %s" % action)
                    return
            except Exception as exc:
                error(self, 500, "密码库操作失败: %s" % exc)
                return
            # 密码只会回传给拥有该密码的网关用户。
            safe = [{"id": it.get("id"), "label": it.get("label"),
                     "password": it.get("password")}
                    for it in items]
            json_response(self, 200, {"ok": True, "items": safe,
                                      "existed": existed})
            return

        routes = {"/api/extract": do_extract, "/api/archive": do_archive}
        fn = routes.get(path)
        if not fn:
            error(self, 404, "未知接口")
            return
        jid = new_job(path.rsplit("/", 1)[-1], data.get("title") or "", uid, data)
        submit_job(jid, fn, data)
        json_response(self, 202, {"ok": True, "id": jid})

class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

# 启动时清理上次崩溃遗留的临时文件，只跑一次。
# 只扫系统临时目录的本应用前缀，避免误伤用户目录里的同名文件。
STALE_TEMP_SECONDS = 3600
# 保留 YuZip-tar-/YuZip-sfx-：新版虽不再生成这两类临时文件，但旧版本崩溃遗留的
# 目录仍需清扫，删掉前缀会让这些遗留永远残留。
_STALE_TEMP_PREFIXES = ("YuZip-split-", "YuZip-tar-", "YuZip-sfx-", ".YuZip-stream-",
                        ".YuZip-bak-", ".YuZip-over-", ".YuZip-aes-")

def sweep_stale_tempfiles():
    """删除上次异常退出遗留、且已超过 STALE_TEMP_SECONDS 的临时归档/暂存目录。"""
    import glob as _glob
    cutoff = time.time() - STALE_TEMP_SECONDS
    tmpdir = tempfile.gettempdir()
    for prefix in _STALE_TEMP_PREFIXES:
        for path in _glob.glob(os.path.join(tmpdir, prefix + "*")):
            try:
                if os.stat(path).st_mtime >= cutoff:
                    continue
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    os.unlink(path)
            except OSError:
                pass
    _sweep_journal(cutoff)

def _sweep_journal(cutoff):
    """处理日志里的用户目录临时产物（.YuZip-over-/.YuZip-aes-）。

    .YuZip-bak- 不入日志：回滚失败时备份要留给用户人工检查，不能被清扫自动删掉。
    """
    try:
        with _TEMP_JOURNAL_LOCK, open(TEMP_JOURNAL, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return
    kept = []
    changed = False
    for line in lines:
        path = line.rstrip("\n")
        if not path:
            continue
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            changed = True   # 已不存在：正常清理过但日志未及删除，丢掉该行
            continue
        if mtime >= cutoff:
            kept.append(line)
            continue
        changed = True
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                os.unlink(path)
            except OSError:
                pass
    if changed:
        try:
            with _TEMP_JOURNAL_LOCK, open(TEMP_JOURNAL, "w", encoding="utf-8") as fh:
                fh.writelines(kept)
        except OSError:
            pass

def _terminate_job_procs():
    """停机时终结仍在运行的 7z 子进程，避免遗留孤儿进程继续写盘。"""
    with JOBS_LOCK:
        procs = []
        for job in JOBS.values():
            procs.extend(p for p in (job.get("procs") or []) if p)
            if job.get("proc"):
                procs.append(job["proc"])
    for p in procs:
        try:
            if p.poll() is None:
                p.terminate()
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(timeout=3)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass

def main():
    if not os.path.isfile(SEVENZ):
        log("ERROR: 7zzs not found at %s" % SEVENZ)
        sys.exit(1)
    sweep_stale_tempfiles()
    if os.path.exists(SOCKET_PATH):
        os.unlink(SOCKET_PATH)
    os.makedirs(os.path.dirname(SOCKET_PATH), exist_ok=True)
    server = UnixServer(SOCKET_PATH, Handler)
    os.chmod(SOCKET_PATH, SOCKET_MODE)
    log("serving %s on %s (www=%s, socket mode=%o)" % (GATEWAY_PREFIX, SOCKET_PATH, WWW_DIR, SOCKET_MODE))
    # fnOS 的 stop 发 SIGTERM（cmd-main 等待 5 秒后才 SIGKILL）：转成 KeyboardInterrupt
    # 走既有的优雅退出路径，给运行中任务几秒收尾时间。
    def _on_sigterm(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _terminate_job_procs()
        server.server_close()
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)

if __name__ == "__main__":
    main()
