"""飞牛官方 fnos-cli 的只读下载查询。调用方按网关 UID 串行化授权及刷新。"""
import hashlib
import json
import os
import re
import subprocess
from urllib.parse import parse_qsl, quote, urlsplit

from . import config, nested, settings

PROVIDERS = {"fnos": "飞牛下载中心", "baidu": "百度网盘"}
DOWNLOAD_SCOPES = ("trim.download.all", "trim.baidu_netdisk.all")
CLI_PATH = os.path.join(config.APPDEST, "bin", "fnos-cli")
DOWNLOAD_VAR = os.path.dirname(settings.SETTINGS_FILE) or "."
BAIDU_LOGIN = "百度账号授权失效，请在飞牛的百度网盘应用中重新登录，再检查连接"
BAIDU_ROUTE = ("飞牛网关拒绝百度网盘任务查询（403）。若已勾选百度网盘，请点「检测百度网盘」"
               "核对账号状态和任务接口，无需授予其他权限")


def _cli_failure(command, stderr):
    # CLI 原文可能带有授权参数和远端响应，只允许返回固定文案。
    msg = stderr.decode("utf-8", "replace").lower()
    if "saved session is required" in msg or "invalid_grant" in msg or "refresh token expired" in msg:
        return "飞牛会话缺失或授权失效，请在下载联动中重新授权"
    if "refresh failed" in msg or "/oauthapi/refresh" in msg:
        if re.search(r"\b(400|401|403)\b", msg):
            return "飞牛授权失效，无法刷新会话，请在下载联动中重新授权"
        return "飞牛会话刷新失败，请检查网络和本机服务后重试"
    if command == "login":
        return "飞牛授权失败，请检查本机 5666 端口，重新打开授权页并使用最新的一次性授权码"
    if re.search(r"\b502\b", msg):
        return "下载服务不可用（502），请检查对应应用是否已安装并运行"
    if command == "baidu-netdisk":
        if "gateway denied" in msg or re.search(r"\b403\b", msg):
            return BAIDU_ROUTE
        if "not authorized" in msg or re.search(r"\b401\b", msg):
            return BAIDU_LOGIN
    if re.search(r"\b403\b", msg):
        return "飞牛拒绝访问（403），请重新授权并勾选下载中心权限"
    if re.search(r"\b401\b", msg):
        return "飞牛授权失效（401），请在下载联动中重新授权"
    return "飞牛请求失败，请检查授权、应用状态和本机 5666 端口"


def fncli(uid, *args):
    # 不继承网关令牌、代理、系统用户的 CLI 配置。服务进程没有桌面密钥环。
    home = os.path.join(DOWNLOAD_VAR, "download-login-%d" % int(uid))
    os.makedirs(home, mode=0o700, exist_ok=True)
    env = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config"),
           "FNOS_CLI_SESSION_STORAGE": "file", "LANG": "C.UTF-8"}
    try:
        proc = subprocess.run([CLI_PATH, "--host", "127.0.0.1", *args],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env, timeout=18, umask=0o077)
    except FileNotFoundError:
        raise ValueError("安装包缺少 fnos-cli，请重新打包")
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("飞牛接口不可用或超时，请检查本机下载服务") from None
    if proc.returncode:
        raise ValueError(_cli_failure(args[0], proc.stderr))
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
    # CLI 0.8 固定请求多项权限。只缩小 scope，原样保留 PKCE、设备和客户端参数。
    # 遇到未知格式时拒绝打开，不能回退到包含额外权限的原链接。
    scopes = [value.split() for key, value in parse_qsl(url.query, keep_blank_values=True)
              if key.lower() == "scope"]
    parts = url.query.split("&")
    if (len(scopes) != 1 or not set(DOWNLOAD_SCOPES).issubset(scopes[0])
            or not any(part.startswith("scope=") for part in parts)):
        raise ValueError("无法限定飞牛下载器授权范围，请检查 CLI 版本")
    scope = "scope=" + quote(" ".join(DOWNLOAD_SCOPES))
    return "/signin?" + "&".join(scope if part.startswith("scope=") else part for part in parts)


def exchange_code(uid, code):
    if (not isinstance(code, str) or not code or len(code) > 2048
            or code.startswith("-") or not code.isprintable() or code.strip() != code):
        raise ValueError("请输入有效的一次性授权码")
    data = fncli(uid, "login", "--code", code)
    try:
        if (not isinstance(data, dict) or data.get("token_persisted") is not True
                or data.get("refresh_token_persisted") is not True):
            raise ValueError("飞牛会话保存失败，请重新授权")
        if data.get("uid") is not None and str(data["uid"]) != uid:
            raise ValueError("飞牛账号不一致，请使用当前登录雨压缩的账号重新授权")
        # 无需 user.info。两个任务接口各自验证，一个被拒绝不影响另一个。
        errors = {}
        for provider in PROVIDERS:
            try:
                if provider == "baidu":
                    next(_baidu_tasks(uid), None)
                else:
                    _fnos_tasks(uid)
            except ValueError as exc:
                errors[provider] = str(exc)
        # 换码已成功，任务接口故障不能丢弃会话。允许分别重试。
        return errors
    except ValueError:
        disconnect(uid)
        raise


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


def _baidu_error(data):
    if isinstance(data, dict):
        if str(data.get("code")) in ("401", "2000") or str(data.get("errno")) == "-6":
            raise ValueError(BAIDU_LOGIN)
        if str(data.get("code")) == "403":
            raise ValueError(BAIDU_ROUTE)


def _baidu_status(uid):
    status = fncli(uid, "baidu-netdisk", "status")
    _baidu_error(status)
    if not isinstance(status, dict) or status.get("authorized") is not True:
        raise ValueError(BAIDU_LOGIN)


def probe(uid, provider):
    """分别验证百度任务列表和登录状态。仅手动检测时额外查询账号状态。"""
    if provider != "baidu":
        return len(completed_tasks(uid, provider))
    try:
        count = len(completed_tasks(uid, provider))
    except ValueError as exc:
        if str(exc) != BAIDU_ROUTE:
            raise
        try:
            _baidu_status(uid)
        except ValueError as status_error:
            if str(status_error) == BAIDU_ROUTE:
                raise ValueError("百度网盘任务和账号状态接口均返回 403。请核对雨压缩的 Agent 授权中是否"
                                 "已启用百度网盘。若已启用，请向飞牛反馈网关对 /app-baidu-netdisk "
                                 "的访问被拒绝，无需增加其他权限") from None
            raise ValueError("百度网盘任务接口返回 403，账号状态检测失败。%s" % status_error) from None
        raise ValueError("百度账号状态正常，但飞牛网关拒绝任务列表（403）。请向飞牛反馈 "
                         "/app-baidu-netdisk/api/v1/fileTask/list 被拒绝") from None
    try:
        _baidu_status(uid)
    except ValueError as exc:
        if str(exc) != BAIDU_ROUTE:
            raise
        # 账号信息查询被拒绝不影响已验证可读的任务接口。
    return count


def _baidu_tasks(uid, task_id=None):
    for page in range(1, 52):
        op = ("info", task_id) if task_id else ("list", "--transfer", "download")
        data = fncli(uid, "baidu-netdisk", "task", *op,
                     "--state", "completed", "--page", str(page), "--page-size", "200")
        _baidu_error(data)
        rows = _task_list(data, ("list", "tasks", "items", "records", "files", "children", "taskList", "rows"))
        yield from rows
        if len(rows) < 200 or (isinstance(data, dict) and
                               0 < _download_number(data.get("total")) <= page * 200):
            return
    raise ValueError("百度网盘历史任务过多，请先清理已完成记录")


def _fnos_payload(value):
    """兼容 CLI 已解包的响应和下载中心的多层业务封装。只解析已知字段。"""
    for _ in range(8):
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (ValueError, RecursionError):
                raise ValueError("下载中心返回的任务数据不是完整的 JSON") from None
            continue
        if not isinstance(value, dict):
            return value
        if (value.get("errors") or value.get("errs") or value.get("error") or value.get("success") is False
                or str(value.get("error_code", 0)) != "0"
                or value.get("result", "succ") != "succ"
                or str(value.get("code", 0)) not in ("0", "200")
                or str(value.get("errno", 0)) != "0"):
            raise ValueError("下载中心报告错误，未更新记录")
        if "tasks" in value or "files" in value:
            return value
        if "block" in value:
            block = value["block"]
            if not isinstance(block, dict) or not isinstance(block.get("data"), str):
                raise ValueError("无法识别下载中心数据块")
            if (_download_number(block.get("offset", 0)) != 0 or
                    ("total_size" in block and _download_number(block["total_size"]) != len(block["data"].encode()))):
                raise ValueError("下载中心返回的数据块不完整，未更新记录")
            value = block["data"]
            continue
        key = next((k for k in ("body", "rsp", "data") if k in value), None)
        if not key:
            return value
        value = value[key]
    raise ValueError("下载中心任务数据嵌套过深")


def _fnos_tasks(uid):
    value = _fnos_payload(fncli(uid, "download", "ls"))
    if isinstance(value, dict):
        # task.query 的 tasks 是可选字段。空队列可能只返回 stats 或空对象。
        if value.get("tasks") is None and (not value or "tasks" in value or isinstance(value.get("stats"), dict)):
            return []
        rows = value.get("tasks")
        # 兼容按任务 ID 索引的快照，不能把任意对象当成任务。
        if isinstance(rows, dict) and all(isinstance(row, dict) and row.get("id") is not None
                                          and str(row["id"]) == key for key, row in rows.items()):
            rows = list(rows.values())
    else:
        rows = value
    if isinstance(rows, list) and all(isinstance(row, dict) and "id" in row for row in rows):
        return rows
    # 仅返回类型和数量，避免在报错中回显文件名、账号或链接。
    shape = ("对象含 %d 个字段，缺少 tasks" % len(value) if isinstance(value, dict) and "tasks" not in value
             else "tasks 类型 %s" % type(rows).__name__)
    raise ValueError("下载中心已响应，但任务列表格式无法识别（%s）。未更新监控记录" % shape)


def completed_tasks(uid, provider):
    """只接受成功终态。返回稳定的任务指纹，绝不将链接或账号资料写入历史。"""
    if provider == "baidu":
        rows = _baidu_tasks(uid)
    elif provider == "fnos":
        rows = _fnos_tasks(uid)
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
    if not folder and isinstance(row.get("targetPath"), str) and re.match(r"^/vol[0-9]+/", row["targetPath"]):
        folder = row["targetPath"]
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
    files = _task_list(_fnos_payload(fncli(uid, "download", "files", str(row["id"]))), ("files",))
    for file in files:
        if str(file.get("priority", 1)) == "0" or str(file.get("progress")) not in ("1", "1.0"):
            continue
        item = _download_file(folder, file.get("name"), file.get("size"))
        if item:
            yield item
