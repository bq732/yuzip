"""飞牛官方 fnos-cli 的只读下载查询。调用方按网关 UID 串行化授权及刷新。"""
import hashlib
import json
import os
import subprocess
from urllib.parse import urlsplit

from . import config, nested, settings

PROVIDERS = {"fnos": "飞牛下载中心", "baidu": "百度网盘"}
CLI_PATH = os.path.join(config.APPDEST, "bin", "fnos-cli")
DOWNLOAD_VAR = os.path.dirname(settings.SETTINGS_FILE) or "."


def fncli(uid, *args):
    # 不继承网关令牌、代理、系统用户的 CLI 配置。服务进程没有桌面密钥环。
    home = os.path.join(DOWNLOAD_VAR, "download-login-%d" % int(uid))
    os.makedirs(home, mode=0o700, exist_ok=True)
    env = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config"),
           "FNOS_CLI_SESSION_STORAGE": "file", "LANG": "C.UTF-8"}
    try:
        proc = subprocess.run([CLI_PATH, "--host", "127.0.0.1", *args],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=env, timeout=18, umask=0o077)
    except FileNotFoundError:
        raise ValueError("安装包缺少 fnos-cli，请重新打包")
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("飞牛接口不可用或超时，请检查本机下载服务") from None
    if proc.returncode:
        raise ValueError("飞牛请求失败，请检查授权、应用状态和本机 5666 端口")
    if args == ("logout",):
        return None
    try:
        return json.loads(proc.stdout)
    except (ValueError, RecursionError):
        raise ValueError("飞牛未返回有效的任务数据") from None


def authorize_url(uid):
    data = fncli(uid, "login", "--authorize-only", "--agent-name", "yuzip")
    url = urlsplit(data.get("authorization_url", ""))
    if not data.get("authorization_pending") or url.path != "/signin" or not url.query:
        raise ValueError("无法生成飞牛授权链接")
    # CLI 在 NAS 上连接本机。浏览器通过当前飞牛站点访问同一授权页。
    return "/signin?" + url.query


def exchange_code(uid, code):
    if (not isinstance(code, str) or not code or len(code) > 2048
            or code.startswith("-") or not code.isprintable() or code.strip() != code):
        raise ValueError("请输入有效的一次性授权码")
    data = fncli(uid, "login", "--code", code)
    if (not data.get("token_persisted") or not data.get("refresh_token_persisted")
            or str(data.get("uid")) != uid):
        disconnect(uid)
        raise ValueError("无法确认当前飞牛账号，请用相同账号重新授权并允许读取用户信息")


def disconnect(uid):
    fncli(uid, "logout")


def _download_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return -1
    return int(value) if str(value).isascii() and str(value).isdigit() and len(str(value)) < 21 else -1


def _task_list(value, keys):
    if isinstance(value, dict):
        if value.get("errors") or value.get("errno") or value.get("code", 0) not in (0, 200):
            raise ValueError("下载器报告错误，未更新记录")
        if "data" in value:
            value = value["data"]
    if isinstance(value, dict):
        value = next((value[k] for k in keys if k in value), None)
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError("无法识别下载器返回的任务列表")
    return value


def _baidu_tasks(uid, task_id=None):
    for page in range(1, 52):
        op = ("info", task_id) if task_id else ("list", "--transfer", "download")
        data = fncli(uid, "baidu-netdisk", "task", *op,
                     "--state", "completed", "--page", str(page), "--page-size", "200")
        rows = _task_list(data, ("list", "tasks", "items", "records", "files", "children"))
        yield from rows
        if len(rows) < 200 or (isinstance(data, dict) and
                               0 < _download_number(data.get("total")) <= page * 200):
            return
    raise ValueError("百度网盘历史任务过多，请先清理已完成记录")


def completed_tasks(uid, provider):
    """只接受成功终态。返回稳定的任务指纹，绝不将链接或账号资料写入历史。"""
    if provider == "baidu":
        rows = _baidu_tasks(uid)
    elif provider == "fnos":
        rows = _task_list(fncli(uid, "download", "ls"), ("tasks",))
    else:
        raise ValueError("未知下载器")
    result = {}
    for row in rows:
        tid = row.get("id")
        if not tid or not isinstance(tid, (int, str)) or str(row.get("uid", uid)) != uid:
            continue
        if not str(tid).isprintable() or str(tid).startswith("-"):
            continue
        if provider == "baidu":
            if str(row.get("status")) != "5" or str(row.get("failCode") or 0) != "0":
                continue
            if row.get("currentSize") is not None and _download_number(row["currentSize"]) != _download_number(row.get("size")):
                continue
            created = row.get("createdAt", "")
        else:
            # 飞牛直链及 BT。pausedUP 表示做种暂停，绝不接受 pausedDL。
            state = str(row.get("state", "")).lower()
            if str(row.get("error_code") or 0) != "0" or row.get("error_message"):
                continue
            if state not in ("complete", "completed", "finished", "uploading",
                             "stalledup", "pausedup", "forcedup", "stoppedup", "seeding"):
                if not state.isdigit() or _download_number(row.get("completion_date")) <= 0:
                    continue
            created = row.get("addition_time", "")
        key = hashlib.sha256(json.dumps([provider, str(tid), str(created)]).encode()).hexdigest()[:32]
        result[key] = row
    return result


def _download_file(folder, name, size):
    if (not isinstance(folder, str) or not os.path.isabs(folder) or not isinstance(name, str)
            or not name or "\0" in name or "\\" in name or ".." in name.split("/")):
        return None
    if "\0" in folder or ".." in folder.split("/") or any(ord(c) < 32 for c in folder + name):
        return None
    path = os.path.normpath(os.path.join(folder, name))
    if not path.startswith(os.path.normpath(folder).rstrip("/") + "/"):
        return None
    length = _download_number(size)
    ext = nested._nested_extension(path)
    if length > 0 and ext in nested.NESTED_ARCHIVE_EXTS and ext != "001":
        return path, length


def completed_files(uid, provider, row):
    """只使用接口列出的文件。目录任务没有逐文件明细时不遍历 NAS 目录。"""
    if provider == "baidu":
        if _download_number(row.get("count", 1)) > 1 or str(row.get("isDir")).lower() in ("1", "true"):
            tid = str(row["id"])
            if not tid.startswith("-") and len(tid) <= 128 and tid.isprintable():
                for child in _baidu_tasks(uid, tid):
                    if (str(child.get("status")) == "5" and str(child.get("failCode") or 0) == "0"
                            and str(child.get("uid", uid)) == uid and not child.get("isDir")):
                        yield from _baidu_file(child)
            return
        yield from _baidu_file(row)
        return
    yield from _fnos_files(uid, row)


def _baidu_file(row):
    name, folder = row.get("name"), row.get("savePath")
    if not isinstance(folder, str) or not isinstance(name, str) or "/" in name:
        return
    if row.get("currentSize") is not None and _download_number(row["currentSize"]) != _download_number(row.get("size")):
        return
    if os.path.basename(folder) == name:
        folder = os.path.dirname(folder)
    item = _download_file(folder, name, row.get("size"))
    if item:
        yield item


def _fnos_files(uid, row):
    folder = row.get("save_dir") or row.get("save_path")
    if str(row.get("type", "")).lower() in ("aria2", "aria2c", "http", "https", "ftp"):
        item = _download_file(folder, row.get("name"), row.get("total_size") or row.get("size"))
        if item:
            yield item
        return
    if _download_number(row["id"]) <= 0:
        return
    files = _task_list(fncli(uid, "download", "files", str(row["id"])), ("files", "body"))
    for file in files:
        if str(file.get("priority", 1)) == "0" or str(file.get("progress")) not in ("1", "1.0"):
            continue
        item = _download_file(folder, file.get("name"), file.get("size"))
        if item:
            yield item
