#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YuZip 后端：fnOS 网关后的 Unix-socket HTTP 服务，仅用标准库；旧式编码名的 ZIP 走 zipfile 以便按代码页修复乱码。"""

import bisect
import base64
import collections
import contextlib
import ctypes
import ctypes.util
import glob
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

_CACHE_LOCK = threading.RLock()
_EVP_AES = None
_EVP_AES_FAILED = False   # 初始化失败后不再重试，避免每次解密都去 dlopen

# 魔数集中定义，避免散落各难以调参。
LOG_CHUNK = 1 << 16
LOG_TAIL = 8
LOG_BUFFER_MAX = 65536
LOG_KEEP_TAIL = 4096
POLL_TICK = 0.5
ZIP_PREFIX_SCAN = 16 * 1024 * 1024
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

# 拆分到 yuzip_server/ 后按固定顺序 exec 合并（而非 import）：网关与回归脚本仍以单一 server 模块取符号，
# 且测试在模块级重绑 SEVENZ/VAULT_FILE/check_acl，只有共用同一份 globals() 才能让重绑生效。
_FRAGMENT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "yuzip_server")
_FRAGMENTS = (
    "core.py",
    "http_helpers.py",
    "pathutil.py",
    "codec.py",
    "acl.py",
    "vault.py",
    "settings.py",
    "runner.py",
    "zipwrite.py",
    "format.py",
    "listing.py",
    "jobs.py",
    "splitstream.py",
    "commit.py",
    "extract.py",
    "batch.py",
    "nested.py",
    "archive.py",
    "http_server.py",
)
for _fragment in _FRAGMENTS:
    _fragment_path = os.path.join(_FRAGMENT_DIR, _fragment)
    with open(_fragment_path, "r", encoding="utf-8") as _fh:
        exec(compile(_fh.read(), _fragment_path, "exec"), globals())

if __name__ == "__main__":
    main()
