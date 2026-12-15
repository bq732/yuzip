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

# 下列魔数集中定义，避免散落在各处难以调参。
LOG_CHUNK = 1 << 16            # 子进程输出读取块大小 64 KiB
LOG_TAIL = 8                   # 进度百分比跨块时保留的尾巴长度
LOG_BUFFER_MAX = 65536         # 日志缓冲区上限，超限截断
LOG_KEEP_TAIL = 4096           # 截断后保留的尾部长度
POLL_TICK = 0.5                # 子进程/管道轮询间隔上限（秒）
ZIP_PREFIX_SCAN = 16 * 1024 * 1024  # MP4 头伪装 ZIP 时扫描 PK 魔数的上限
PROGRESS_RE = re.compile(rb"(\d{1,3})\s*%")  # 进度百分比正则（预编译，避免每块重编译）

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

# 职责模块已按职责拆分到 yuzip_server/ 目录；按固定顺序合并进本模块命名空间。
# 使用 exec 合并而非普通 import：网关与回归脚本仍以单一 server 模块取用全部符号，
# 且测试会在模块级重绑 SEVENZ/VAULT_FILE/check_acl 等全局，只有共用同一份
# globals() 才能保证重绑对拆分后的函数同样生效。
_FRAGMENT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "yuzip_server")
_FRAGMENTS = (
    "core.py",
    "http_helpers.py",
    "pathutil.py",
    "codec.py",
    "acl.py",
    "vault.py",
    "runner.py",
    "zipwrite.py",
    "format.py",
    "listing.py",
    "jobs.py",
    "splitstream.py",
    "extract.py",
    "archive.py",
    "http_server.py",
)
for _fragment in _FRAGMENTS:
    _fragment_path = os.path.join(_FRAGMENT_DIR, _fragment)
    with open(_fragment_path, "r", encoding="utf-8") as _fh:
        exec(compile(_fh.read(), _fragment_path, "exec"), globals())

if __name__ == "__main__":
    main()
