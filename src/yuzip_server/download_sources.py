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
# 下载中心任务列表直接给出的终态；仍需 completion_time>0、无错误且文件实盘大小一致才入队。
_FNOS_COMPLETE_STATES = ("complete", "seeding", "uploading", "pausedUP", "stalledUP", "queuedUP", "forcedUP")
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
                    _probe_baidu(uid, first_only=True)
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
        if any(key in data and str(data[key]) != "0" for key in ("code", "errno")):
            raise ValueError("百度网盘返回非零业务错误码，未更新记录")


def _baidu_status(uid):
    status = fncli(uid, "baidu-netdisk", "status")
    _baidu_error(status)
    if not isinstance(status, dict) or not isinstance(status.get("authorized"), bool):
        raise ValueError("百度网盘状态接口没有返回明确的授权状态")
    if not status["authorized"]:
        raise ValueError(BAIDU_LOGIN)


def _probe_baidu(uid, stats=None, *, first_only=False):
    # 先检查百度状态。状态接口被拒绝不代表任务列表同样被拒绝。
    denied = False
    try:
        _baidu_status(uid)
    except ValueError as exc:
        if str(exc) != BAIDU_ROUTE:
            raise
        denied = True
    try:
        if first_only:
            next(_baidu_tasks(uid), None)
            return
        return len(completed_tasks(uid, "baidu", stats))
    except ValueError as exc:
        if str(exc) != BAIDU_ROUTE:
            raise
        if denied:
            raise ValueError("百度网盘任务和账号状态接口均返回 403。请核对百度网盘权限及飞牛网关。") from None
        raise ValueError("百度账号状态正常，但飞牛网关拒绝任务列表（403）。请向飞牛反馈 "
                         "/app-baidu-netdisk/api/v1/fileTask/list 被拒绝") from None


def probe(uid, provider, stats=None):
    if provider == "baidu":
        return _probe_baidu(uid, stats)
    return len(completed_tasks(uid, provider, stats))


def _task_key(provider, tid, created):
    return hashlib.sha256(json.dumps([provider, str(tid), str(created)]).encode()).hexdigest()[:32]


def _baidu_tasks(uid, task_id=None, known=()):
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
        rows = _task_list(data, ("list",))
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
        # 列表按新到旧返回；整页任务都已登记时无需继续翻旧记录（补查历史和探测不传 known，仍取完整列表）。
        if not task_id and known and rows and len(rows) >= page_size and all(
                _task_key("baidu", row.get("id"), row.get("createdAt", "")) in known for row in rows):
            yield from rows
            return
        if fetched > 10200:
            break
        yield from rows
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


def _fnos_tasks(uid, stats=None):
    value = _fnos_payload(fncli(uid, "download", "ls"))
    if isinstance(value, dict):
        # tasks 是可选字段。统计响应能确认请求成功，不能据此断言下载器没有任务。
        if "tasks" not in value and isinstance(value.get("stats"), dict):
            if stats is not None:
                stats["statsOnly"] = True
            return []
        rows = value.get("tasks")
    else:
        rows = value
    if isinstance(rows, list) and all(isinstance(row, dict) and "id" in row for row in rows):
        return rows
    # 仅返回类型和数量，避免在报错中回显文件名、账号或链接。
    shape = ("对象含 %d 个字段，缺少 tasks" % len(value) if isinstance(value, dict) and "tasks" not in value
             else "tasks 类型 %s" % type(rows).__name__)
    raise ValueError("下载中心已响应，但任务列表格式无法识别（%s）。未更新监控记录" % shape)


def _baidu_skip(uid, row):
    # 百度任务的 uid 没有被定义为飞牛网关 UID，不能跨账号体系直接比较。
    # 文件访问始终由 verify_download 按当前网关 UID 重新检查授权和 ACL。
    if any(str(row[k]) != uid for k in ("nasUid", "fnosUid", "nas_uid", "fnos_uid") if row.get(k) is not None):
        return "NAS 用户不符"
    if str(row.get("status")) != "5":
        return "缺少状态" if row.get("status") is None else "非完成状态"
    if str(row.get("failCode") or 0) != "0":
        return "任务报告错误"
    # completed 组的 status=5 表示已完成。currentSize 不参与完成或文件大小判定。
    return ""


def task_summary(stats):
    if not stats:
        return ""
    if stats.get("statsOnly"):
        return "下载中心仅返回统计信息，未提供任务列表"
    if "fnos" in stats:
        return "下载中心列表 %d 条，本次确认完成 %d 条，历史已登记 %d 条，未确认 %d 条" % (
            stats["fnos"], stats["accepted"] - stats["known"], stats["known"], stats["fnos"] - stats["accepted"])
    if not stats["received"]:
        return "百度接口返回 0 条下载到 NAS 的已完成任务（未按目录筛选）"
    text = "百度下载完成列表返回 %d 条，去重后确认完成 %d 条（尚未核对路径和文件）" % (stats["received"], stats["accepted"])
    if stats["skipped"]:
        text += "。已跳过 " + "、".join("%s %d 条" % item for item in stats["skipped"].items())
    return text


def _valid_id(tid):
    return (isinstance(tid, (int, str)) and not isinstance(tid, bool)
            and bool(str(tid).strip()) and str(tid).isprintable()
            and len(str(tid)) <= 128 and not str(tid).startswith("-"))


def completed_tasks(uid, provider, stats=None, *, known=()):
    """只接受成功终态。返回稳定的任务指纹，绝不将链接或账号资料写入历史。"""
    if provider == "baidu":
        rows = _baidu_tasks(uid, known=known)
        if stats is not None:
            stats.update(received=0, accepted=0, skipped={})
    elif provider == "fnos":
        rows = _fnos_tasks(uid, stats)
    else:
        raise ValueError("未知下载器")
    result = {}
    for row in rows:
        tid = row.get("id")
        valid_id = _valid_id(tid)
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
            if not valid_id or _download_number(tid) <= 0 or str(row.get("uid", uid)) != uid:
                continue
            if str(row.get("error_code") or 0) != "0" or row.get("error_message"):
                continue
            # 列表直接提供完成时间与保存目录；要求明确完成终态和正整数完成时间，
            # 实际文件路径、大小、格式和权限仍由执行前校验（含不扫描目录）。
            if str(row.get("state")) not in _FNOS_COMPLETE_STATES:
                continue
            if _download_number(row.get("completion_time")) <= 0:
                continue
            created = row.get("addition_time", "")
        key = _task_key(provider, tid, created)
        if provider == "baidu" and stats is not None and key in result:
            skipped = stats["skipped"]
            skipped["重复任务"] = skipped.get("重复任务", 0) + 1
        result[key] = row
    if provider == "fnos" and stats is not None:
        stats.update(fnos=len(rows), accepted=len(result), known=sum(k in known for k in result))
    if provider == "baidu" and stats is not None:
        stats["accepted"] = len(result)
    return result


def _nas_path(value):
    return (isinstance(value, str) and bool(config.VOL_RE.match(value))
            and os.path.normpath(value) == value and "\\" not in value and value.isprintable())


def _file_path(name, *values):
    # 只接受下载器直接给出的完整路径，不能按字段顺序二选一或用目录拼出文件名。
    if not isinstance(name, str) or not name or name in (".", "..") or "\\" in name:
        return None
    if len({p for p in values if _nas_path(p)}) > 1:
        return None
    if os.path.isabs(name):
        if not _nas_path(name):
            return None
        if any(_nas_path(p) and p != name and not name.startswith(p.rstrip("/") + "/") for p in values):
            return None
        values = (name,)
    elif ".." in name.split("/") or os.path.normpath(name) != name:
        return None
    paths = {path for path in values if _nas_path(path) and path.endswith("/" + name.lstrip("/"))}
    if len(paths) != 1:
        return None
    return paths.pop()


def _archive_name(name):
    if not isinstance(name, str) or not name:
        return False
    ext = nested._nested_extension(name)
    return ext in nested.NESTED_ARCHIVE_EXTS and ext != "001"


def _baidu_file(row):
    name = row.get("name")
    if not _archive_name(name):
        return None
    if "/" in name:
        raise ValueError("百度文件名无法与完整 NAS 路径核对")
    path = _file_path(name, row.get("savePath"), row.get("targetPath"))
    if not path:
        raise ValueError("百度网盘未提供唯一、与文件名一致的完整 NAS 文件路径")
    size = _download_number(row.get("size"))
    if size <= 0:
        raise ValueError("百度网盘未提供有效的文件大小")
    return path, size


def _baidu_files(uid, row):
    tid = str(row["id"])
    if len(tid) > 128 or tid.startswith("-") or not tid.isprintable():
        raise ValueError("百度网盘任务 ID 无效")
    try:
        direct = _baidu_file(row)
    except ValueError:
        direct = None
    if direct:
        yield direct
        return
    # 不根据 count、isDir 判断目录。只处理接口实际给出的已完成条目。
    details = list(_baidu_tasks(uid, tid))
    if not details:
        raise ValueError("百度网盘没有提供可核对的文件明细")
    problem = ""
    for child in details:
        if _baidu_skip(uid, child):
            continue
        try:
            item = _baidu_file(child)
            if item:
                yield item
        except ValueError as exc:
            problem = str(exc)
    if problem:
        raise ValueError(problem)


def _fnos_file(row):
    """按下载中心任务列表给出的保存目录、文件名和大小核对唯一文件，不扫描目录。"""
    name = row.get("name")
    if not isinstance(name, str) or not name or "\0" in name or "\\" in name or name in (".", ".."):
        raise ValueError("下载中心未提供有效的文件名")
    if os.path.isabs(name):
        if not _nas_path(name):
            raise ValueError("下载中心文件名不是规范的 NAS 路径")
        path = name
        save_dir = row.get("save_dir")
        if isinstance(save_dir, str) and save_dir.strip():
            base = save_dir.strip().rstrip("/")
            if _nas_path(base) and not path.startswith(base + "/"):
                raise ValueError("下载中心保存目录与文件名不一致")
    else:
        if any(part in ("", ".", "..") for part in name.split("/")):
            raise ValueError("下载中心文件名包含无效路径段")
        base = row.get("save_dir")
        if not isinstance(base, str) or not base.strip():
            raise ValueError("下载中心未提供保存目录")
        base = base.strip().rstrip("/")
        if not _nas_path(base):
            raise ValueError("下载中心保存目录不是完整 NAS 路径")
        path = base + "/" + name
        if not _nas_path(path):
            raise ValueError("下载中心保存路径无效")
    size = _download_number(row.get("size"))
    if size <= 0:
        size = _download_number(row.get("total_size"))
    if size <= 0:
        raise ValueError("下载中心未提供有效的文件大小")
    return path, size


def completed_files(uid, provider, row):
    """只使用下载器明确给出的完成记录。无完整路径时禁止扫描目录、匹配同名文件或猜测路径。"""
    if provider == "baidu":
        yield from _baidu_files(uid, row)
        return
    if provider != "fnos":
        raise ValueError("未知下载器")
    if (str(row.get("state")) not in _FNOS_COMPLETE_STATES
            or _download_number(row.get("completion_time")) <= 0
            or str(row.get("error_code") or 0) != "0" or row.get("error_message")):
        raise ValueError("下载中心任务未确认完成")
    if not _archive_name(row.get("name")):
        return
    yield _fnos_file(row)


def _diagnostic_path(value, name):
    if value is None:
        return "缺失"
    if not _nas_path(value):
        return "不是规范的 NAS 路径"
    return "末段与 name 一致" if os.path.basename(value) == name else "末段与 name 不同"


def _describe_rows(rows, provider):
    """只输出预定义字段的统计和路径关系。禁止回显原始键值、任务标识和文件路径。"""
    if not rows:
        return "0 条"
    file = next((r for r in rows if _archive_name(r.get("name"))), rows[0])
    name = file.get("name")
    parts = ["共 %d 条，以下为首条压缩包记录或首条记录" % len(rows)]
    fields = (("id", "name", "status", "size", "currentSize", "savePath", "targetPath", "failCode")
              if provider == "baidu" else ("name", "size", "priority", "progress"))
    parts.append("样本包含 " + ("、".join(k for k in fields if k in file) or "未找到标准字段"))
    if provider == "baidu":
        parts.append("status=5 %d 条" % sum(str(r.get("status")) == "5" for r in rows))
        parts.extend(k + " " + _diagnostic_path(file.get(k), name) for k in ("savePath", "targetPath"))
        if _download_number(file.get("currentSize")) >= 0 and _download_number(file.get("size")) > 0:
            parts.append("currentSize 与 size " + ("相同" if _download_number(file["currentSize"]) ==
                                                  _download_number(file["size"]) else "不同"))
    else:
        parts.append("priority " + ("已选" if str(file.get("priority")) in ("1", "7") else "未确认选中"))
    parts.append("name " + ("完整 NAS 路径" if _nas_path(name) else
                           "非绝对路径" if isinstance(name, str) and name and not name.startswith("/") else "无法确认"))
    parts.append("size " + ("正整数" if _download_number(file.get("size")) > 0 else "缺失或无效"))
    return "，".join(parts)


def diagnose(uid, provider):
    """手动只读采样。独立于轮询与历史补查，不调用文件系统、任务队列和去重存储。"""
    if provider not in PROVIDERS:
        raise ValueError("请选择下载器")
    lines = [PROVIDERS[provider] + " · 只读诊断"]
    try:
        if provider == "baidu":
            try:
                _baidu_status(uid)
                lines.append("账号状态接口返回已授权")
            except ValueError as exc:
                lines.append(str(exc))
            rows = list(_baidu_tasks(uid))
            lines.append("完成列表 · " + _describe_rows(rows, provider))
            rows = [r for r in rows if not _baidu_skip(uid, r)]
            if rows:
                sample = next((r for r in rows if _archive_name(r.get("name"))), rows[0])
                tid = sample.get("id")
                if not _valid_id(tid):
                    lines.append("样本缺少有效 id，未查详情")
                else:
                    detail = list(_baidu_tasks(uid, str(tid)))
                    lines.append("该任务明细 · " + _describe_rows(detail, provider))
        else:
            stats = {}
            rows = _fnos_tasks(uid, stats)
            lines.append(task_summary(stats) if stats else "任务列表共 %d 条" % len(rows))
            rows = [r for r in rows if _download_number(r.get("id")) > 0 and str(r.get("uid", uid)) == uid]
            if rows:
                sample = next((r for r in rows if _archive_name(r.get("name"))), rows[0])
                lines.append("样本 state " + ("complete" if str(sample.get("state")) == "complete" else "非完成或未知"))
                lines.append("样本 completion_time " + ("为正整数" if _download_number(
                    sample.get("completion_time")) > 0 else "缺失或非正整数"))
                save_dir = sample.get("save_dir")
                lines.append("save_dir " + ("规范 NAS 目录" if isinstance(save_dir, str)
                                            and _nas_path(save_dir.strip().rstrip("/")) else "缺失或不规范"))
                name = sample.get("name")
                lines.append("name " + ("完整 NAS 路径" if _nas_path(name) else
                                        "规范文件名" if isinstance(name, str) and name and "/" not in name and "\\" not in name
                                        else "无法确认"))
                lines.append("size " + ("正整数" if _download_number(sample.get("size")) > 0 else "缺失或无效"))
    except ValueError as exc:
        lines.append(str(exc))
    return "\n".join(lines)
