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


def probe(uid, provider, stats=None):
    """分别验证百度任务列表和登录状态。仅手动检测时额外查询账号状态。"""
    if provider != "baidu":
        return len(completed_tasks(uid, provider))
    try:
        count = len(completed_tasks(uid, provider, stats))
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
    fetched = 0
    expected = -1
    previous = None
    page_size = 50
    for page in range(1, 206):
        op = ("info", task_id) if task_id else ("list", "--transfer", "download")
        data = fncli(uid, "baidu-netdisk", "task", *op,
                     "--state", "completed", "--page", str(page), "--page-size", str(page_size))
        _baidu_error(data)
        payload = data.get("data", data) if isinstance(data, dict) else data
        _baidu_error(payload)
        rows = _task_list(data, ("list", "tasks", "items", "records", "files", "children", "taskList", "rows"))
        total = _download_number(payload.get("total")) if isinstance(payload, dict) else -1
        if total < 0 and isinstance(data, dict):
            total = _download_number(data.get("total"))
        if total > 0:
            expected = max(total, expected)
        if not rows and expected > fetched:
            raise ValueError("百度网盘报告共 %d 条记录，但只返回 %d 条，未更新监控记录" % (expected, fetched))
        if rows and previous == rows:
            raise ValueError("百度网盘重复返回同一页任务，未更新监控记录")
        previous = rows
        fetched += len(rows)
        if fetched > 10200:
            break
        for row in rows:
            # 任务列表与逐文件详情可能使用不同字段名。保留原字段，不推断完成状态。
            normalized = row.copy()
            for key, alias in (("id", "taskId"), ("id", "fileTaskId"), ("currentSize", "current_size"),
                               ("failCode", "fail_code"), ("createdAt", "created_at"),
                               ("savePath", "save_path"), ("targetPath", "target_path"), ("isDir", "is_dir")):
                if key not in normalized and alias in row:
                    normalized[key] = row[alias]
            yield normalized
        if not rows or (fetched >= expected if expected > 0 else len(rows) < page_size):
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


def _baidu_folder(row):
    return _download_number(row.get("count", 1)) > 1 or str(row.get("isDir")).lower() in ("1", "true")


def _baidu_skip(uid, row):
    # 百度任务的 uid 没有被定义为飞牛网关 UID，不能跨账号体系直接比较。
    # 文件访问始终由 verify_download 按当前网关 UID 重新检查授权和 ACL。
    if any(str(row[k]) != uid for k in ("nasUid", "fnosUid", "nas_uid", "fnos_uid") if row.get(k) is not None):
        return "NAS 用户不符"
    if str(row.get("status")) != "5":
        return "缺少状态" if row.get("status") is None else "非完成状态"
    if str(row.get("failCode") or 0) != "0":
        return "任务报告错误"
    # completed 组中 status=5 才是完成状态。currentSize 是进度快照，完成后仍可能
    # 为 0 或滞后。入队时必须另用 size 核对 NAS 实际文件，再校验归档内容。
    return ""


def baidu_summary(stats):
    if not stats:
        return ""
    if not stats["received"]:
        return "百度接口返回 0 条下载到 NAS 的已完成任务（未按目录筛选）"
    text = "百度下载完成列表返回 %d 条，去重后可跟踪 %d 条" % (stats["received"], stats["accepted"])
    if stats["skipped"]:
        text += "。已跳过 " + "、".join("%s %d 条" % item for item in stats["skipped"].items())
    return text


def completed_tasks(uid, provider, stats=None):
    """只接受成功终态。返回稳定的任务指纹，绝不将链接或账号资料写入历史。"""
    if provider == "baidu":
        rows = _baidu_tasks(uid)
        if stats is not None:
            stats.update(received=0, accepted=0, skipped={})
    elif provider == "fnos":
        rows = _fnos_tasks(uid)
    else:
        raise ValueError("未知下载器")
    result = {}
    for row in rows:
        tid = row.get("id")
        valid_id = (isinstance(tid, (int, str)) and not isinstance(tid, bool)
                    and bool(str(tid).strip()) and str(tid).isprintable() and not str(tid).startswith("-"))
        if provider == "baidu":
            reason = _baidu_skip(uid, row) if valid_id else "缺少有效任务 ID"
            if stats is not None:
                stats["received"] += 1
                if reason:
                    skipped = stats["skipped"]
                    skipped[reason] = skipped.get(reason, 0) + 1
            if reason:
                continue
            created = row.get("createdAt", "")
        else:
            if not valid_id or not tid or str(row.get("uid", uid)) != uid:
                continue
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
        if provider == "baidu" and stats is not None and key in result:
            skipped = stats["skipped"]
            skipped["重复任务"] = skipped.get("重复任务", 0) + 1
        result[key] = row
    if provider == "baidu" and stats is not None:
        stats["accepted"] = len(result)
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
        if _baidu_folder(row):
            tid = str(row["id"])
            if not tid.startswith("-") and len(tid) <= 128 and tid.isprintable():
                children = list(_baidu_tasks(uid, tid))
                if not children:
                    raise ValueError("百度网盘尚未返回目录内文件明细")
                problem = ""
                for child in children:
                    if _baidu_folder(child) or _baidu_skip(uid, child):
                        continue
                    try:
                        yield from _baidu_file(child)
                    except ValueError as exc:
                        problem = str(exc)
                if problem:
                    raise ValueError(problem)
            else:
                raise ValueError("百度网盘目录任务 ID 无效")
            return
        try:
            yield from _baidu_file(row)
        except ValueError:
            # 单文件列表可能缺少路径或大小，只用同一任务已完成的同名文件明细补齐。
            tid = str(row["id"])
            if len(tid) > 128:
                raise
            details = [item for item in _baidu_tasks(uid, tid)
                       if item.get("name") == row.get("name") and not _baidu_folder(item)
                       and not _baidu_skip(uid, item)]
            if len(details) != 1:
                raise
            yield from _baidu_file(details[0])
        return
    yield from _fnos_files(uid, row)


def _baidu_file(row):
    name, folder = row.get("name"), row.get("savePath")
    if (not (isinstance(folder, str) and re.match(r"^/vol[0-9]+/", folder))
            and isinstance(row.get("targetPath"), str) and re.match(r"^/vol[0-9]+/", row["targetPath"])):
        folder = row["targetPath"]
    if not isinstance(name, str) or "/" in name:
        return
    if nested._nested_extension(name) not in nested.NESTED_ARCHIVE_EXTS:
        return
    if not isinstance(folder, str) or not os.path.isabs(folder) or _download_number(row.get("size")) <= 0:
        raise ValueError("百度网盘未返回有效的本地路径或文件大小")
    folder = folder.rstrip("/")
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
    if not files:
        raise ValueError("下载中心尚未返回逐文件明细")
    pending = False
    for file in files:
        if str(file.get("priority", 1)) == "0":
            continue
        if str(file.get("progress")) not in ("1", "1.0"):
            pending = True
            continue
        item = _download_file(folder, file.get("name"), file.get("size"))
        if item:
            yield item
    if pending:
        raise ValueError("下载中心还有文件未确认完成")
