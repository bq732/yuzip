# -*- coding: utf-8 -*-
"""YuZip 后端公共配置：共享常量与进程级可变状态。

放在独立模块里，供各职责模块统一读取；测试可直接改本模块属性，
旧的 ``server`` 门面会把模块级重绑转发到这里。
"""

import os
import re
import threading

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
APPDEST = os.environ.get("TRIM_APPDEST", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WWW_DIR = os.environ.get("YUZIP_WWW", os.path.join(APPDEST, "www"))
SEVENZ = os.environ.get("YUZIP_7Z", os.path.join(APPDEST, "bin", "7zzs"))
GATEWAY_PREFIX = os.environ.get("GATEWAY_PREFIX", "/app/com-yu-yuzip").rstrip("/")
SOCKET_PATH = os.environ.get("SOCKET_PATH", os.path.join(APPDEST, "app.sock"))
# socket 访问模式：默认仅属主可访问，网关以其他用户运行时可用环境变量放宽。
SOCKET_MODE = int(os.environ.get("YUZIP_SOCKET_MODE", "0o600"), 8)
API_SOCKET = "/var/run/trim_open_gateway_apiscope.socket"

VOL_RE = re.compile(r"^/vol\d+(/|$)")
VOL_ROOT_RE = re.compile(r"^/vol\d+$")
