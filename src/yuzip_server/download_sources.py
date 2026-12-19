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
# 下载中心任务列表直接给出的完成终态；仍需 completion_time>0、无错误且文件实盘大小一致才入队。
# qBittorrent 的做种状态由下载中心直接返回，单独标记供做种策略使用。
_FNOS_SEEDING_STATES = ("seeding", "uploading", "stalledUP", "pausedUP", "queuedUP", "forcedUP")
_FNOS_COMPLETE_STATES = ("complete",) + _FNOS_SEEDING_STATES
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


def _probe_baidu(uid, stats=None, *, first_only=False, report=None):
    # 直接调用任务列表验证可用性。账号状态接口每次都会向百度查询（实测约 0.5 秒），
    # 只在任务列表被网关拒绝（403）时补查，用于区分网关路由与账号授权问题。
    try:
        if first_only:
            next(_baidu_tasks(uid, first_page=True), None)
            return 0
        return len(scan(uid, "baidu", stats, report))
    except ValueError as exc:
        if str(exc) != BAIDU_ROUTE:
            raise
        try:
            _baidu_status(uid)
        except ValueError as status_exc:
            if str(status_exc) != BAIDU_ROUTE:
                raise
            raise ValueError("百度网盘任务和账号状态接口均返回 403。请核对百度网盘权限及飞牛网关。") from None
        raise ValueError("百度账号状态正常，但飞牛网关拒绝任务列表（403）。请向飞牛反馈 "
                         "/app-baidu-netdisk/api/v1/fileTask/list 被拒绝") from None


def scan(uid, provider, stats=None, report=None):
    """完整读取完成列表并返回筛选后的任务；report 收集检测核对结果。只读。"""
    if provider == "baidu":
        rows = list(_baidu_tasks(uid))
        if stats is not None:
            stats.update(received=0, accepted=0, skipped={})
        result = _filter_tasks("baidu", uid, rows, stats, ())
        if report is not None:
            report.extend(_baidu_report(rows))
            report.append(_audit_line(uid, "baidu", result))
        return result
    if provider != "fnos":
        raise ValueError("未知下载器")
    stats = {} if stats is None else stats
    raw = _fnos_tasks(uid, stats)
    if stats.get("statsOnly"):
        if report is not None:
            report.append(task_summary(stats))
        return {}
    filtered = [r for r in raw if _download_number(r.get("id")) > 0 and str(r.get("uid", uid)) == uid]
    result = _filter_tasks("fnos", uid, raw, stats, ())
    if report is not None:
        report.extend(_fnos_report(filtered))
        report.append(_audit_line(uid, "fnos", result))
    return result


def probe(uid, provider, stats=None, report=None, *, first_only=False):
    if provider == "baidu":
        return _probe_baidu(uid, stats, first_only=first_only, report=report)
    if provider != "fnos":
        raise ValueError("未知下载器")
    if first_only:
        _fnos_tasks(uid)
        return 0
    return len(scan(uid, "fnos", stats, report))


def _task_key(provider, tid, created):
    return hashlib.sha256(json.dumps([provider, str(tid), str(created)]).encode()).hexdigest()[:32]


def _baidu_tasks(uid, *, known=(), first_page=False):
    fetched = 0
    expected = -1
    previous = None
    page_size = 50
    for page in range(1, 206):
        data = fncli(uid, "baidu-netdisk", "task", "list", "--transfer", "download",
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
        # 列表按新到旧返回；整页任务都已登记时无需继续翻旧记录（补查历史不传 known，仍取完整列表）。
        if known and rows and len(rows) >= page_size and all(
                _task_key("baidu", row.get("id"), row.get("createdAt", "")) in known for row in rows):
            yield from rows
            return
        if fetched > 10200:
            break
        yield from rows
        if first_page or not rows or (fetched >= expected if expected > 0 else len(rows) < page_size):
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


def is_seeding(provider, row):
    """下载中心 BT 完成任务处于做种状态时返回 True。"""
    return provider == "fnos" and str(row.get("state")) in _FNOS_SEEDING_STATES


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
        return "任务列表 %d 条，确认完成 %d 条，历史已登记 %d 条，未确认 %d 条" % (
            stats["fnos"], stats["accepted"] - stats["known"], stats["known"], stats["fnos"] - stats["accepted"])
    if not stats["received"]:
        return "百度接口返回 0 条下载到 NAS 的已完成任务（未按目录筛选）"
    text = "完成列表返回 %d 条，去重后确认完成 %d 条" % (stats["received"], stats["accepted"])
    if stats["skipped"]:
        text += "。已跳过 " + "、".join("%s %d 条" % item for item in stats["skipped"].items())
    return text


def _valid_id(tid):
    return (isinstance(tid, (int, str)) and not isinstance(tid, bool)
            and bool(str(tid).strip()) and str(tid).isprintable()
            and len(str(tid)) <= 128 and not str(tid).startswith("-"))


def _filter_tasks(provider, uid, rows, stats, known):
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


def completed_tasks(uid, provider, stats=None, *, known=(), first_page=False):
    """只接受成功终态。返回稳定的任务指纹，绝不将链接或账号资料写入历史。"""
    if provider == "baidu":
        if stats is not None:
            stats.update(received=0, accepted=0, skipped={})
        rows = list(_baidu_tasks(uid, known=known, first_page=first_page))
    elif provider == "fnos":
        rows = _fnos_tasks(uid, stats)
    else:
        raise ValueError("未知下载器")
    return _filter_tasks(provider, uid, rows, stats, known)


def _nas_path(value):
    return (isinstance(value, str) and bool(config.VOL_RE.match(value))
            and os.path.normpath(value) == value and "\\" not in value and value.isprintable())


def _archive_name(name):
    if not isinstance(name, str) or not name:
        return False
    ext = nested._nested_extension(name)
    return ext in nested.NESTED_ARCHIVE_EXTS and ext != "001"


def _baidu_path(value, name):
    """百度列表的 targetPath 通常是保存目录，savePath 有时为完整文件路径。"""
    if not isinstance(value, str) or not value.strip():
        return None
    base = value.strip().rstrip("/")
    if not _nas_path(base):
        raise ValueError("百度网盘保存路径不是规范的 NAS 路径")
    if base.rsplit("/", 1)[-1] == name:
        return base
    candidate = base + "/" + name
    if not _nas_path(candidate):
        raise ValueError("百度网盘保存路径无效")
    return candidate


def _baidu_file(row):
    name = row.get("name")
    if not _archive_name(name):
        return None
    if "/" in name:
        raise ValueError("百度文件名无法与完整 NAS 路径核对")
    paths = {p for p in (_baidu_path(row.get("savePath"), name),
                         _baidu_path(row.get("targetPath"), name)) if p}
    if len(paths) != 1:
        raise ValueError("百度网盘未提供唯一、与文件名一致的完整 NAS 文件路径")
    size = _download_number(row.get("size"))
    if size <= 0:
        raise ValueError("百度网盘未提供有效的文件大小")
    return paths.pop(), size


def _baidu_files(uid, row):
    # 完成列表行已给出 name、targetPath/savePath 和 size，直接核对唯一文件。
    # 真机 task info 的 list 恒为空，不再额外请求任务明细。
    item = _baidu_file(row)
    if item:
        yield item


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


def _within_roots(path, roots):
    if roots is None:
        return True
    real = os.path.realpath(path)
    for root in roots:
        base = root.rstrip("/") or "/"
        if real == base or real.startswith((base if base == "/" else base + "/")):
            return True
    return False


def _audit_line(uid, provider, result):
    """手动检测时核对文件是否存在及读取权限，仅统计分类，不修改文件或入队。"""
    from . import acl
    readable = denied = missing = invalid = 0
    roots = None
    roots_loaded = False
    for row in result.values():
        try:
            items = list(completed_files(uid, provider, row))
        except (ValueError, OSError):
            invalid += 1
            continue
        for path, _size in items:
            try:
                if not os.path.lexists(path):
                    missing += 1
                    continue
                if not roots_loaded:
                    roots = acl.directory_roots(uid, fresh=True)
                    roots_loaded = True
                if (not _within_roots(path, roots) or acl.acl_denied(path, uid, "read")
                        or not os.access(path, os.R_OK)):
                    denied += 1
                else:
                    readable += 1
            except (OSError, ValueError):
                denied += 1
    return "文件核对：可读取压缩包 %d 个；无读取权限 %d 个；文件已不存在 %d 个；无法处理 %d 个" % (
        readable, denied, missing, invalid)


def _safe_state(value):
    text = str(value)
    return text if re.fullmatch(r"[A-Za-z_]{1,24}", text) else "未知"


def _fnos_row_problem(row):
    problems = []
    if str(row.get("state")) not in _FNOS_COMPLETE_STATES:
        problems.append("state 非完成终态")
    if _download_number(row.get("completion_time")) <= 0:
        problems.append("completion_time 非正整数")
    if str(row.get("error_code") or 0) != "0" or row.get("error_message"):
        problems.append("任务报告错误")
    try:
        _fnos_file(row)
    except ValueError as exc:
        problems.append(str(exc))
    return problems


def _baidu_report(rows):
    """按百度列表真实格式报告样本可用性，不把 name/savePath/currentSize 等正常形态当作异常。"""
    if not rows:
        return ["完成列表 · 0 条"]
    done = sum(str(r.get("status")) == "5" for r in rows)
    ok = sum(str(r.get("status")) == "5" and str(r.get("failCode") or 0) == "0" for r in rows)
    lines = ["完成列表 · 共 %d 条（status=5 已完成 %d 条，failCode=0 %d 条）" % (len(rows), done, ok)]
    file = next((r for r in rows if _archive_name(r.get("name"))), rows[0])
    name = file.get("name")
    parts = ["name 为文件名"
             if isinstance(name, str) and name and "/" not in name and "\\" not in name
             else "name 无法确认"]
    target, save = file.get("targetPath"), file.get("savePath")
    if isinstance(target, str) and target.strip():
        try:
            _baidu_path(target, name)
            parts.append("targetPath 为保存目录，与 name 拼出唯一文件路径")
        except ValueError:
            parts.append("targetPath 不是规范 NAS 目录")
    elif isinstance(save, str) and save.strip():
        try:
            _baidu_path(save, name)
            parts.append("savePath 可与 name 核对完整文件路径")
        except ValueError:
            parts.append("savePath 不是规范 NAS 路径")
    else:
        parts.append("缺少保存路径字段")
    parts.append("size 为正整数" if _download_number(file.get("size")) > 0 else "size 缺失或无效")
    lines.append("样本记录（优先压缩包）：" + "，".join(parts))
    problems = []
    if str(file.get("status")) != "5":
        problems.append("status 非 5")
    if str(file.get("failCode") or 0) != "0":
        problems.append("failCode 非 0")
    try:
        if _baidu_file(file) is None:
            problems.append("文件名不是独立压缩包")
    except ValueError as exc:
        problems.append(str(exc))
    lines.append("处理条件：" + ("满足，可进入监控匹配" if not problems else "不满足（%s）" % "；".join(problems)))
    return lines


def _fnos_report(rows):
    """按下载中心列表真实字段报告状态分布和样本处理条件。"""
    if not rows:
        return ["任务列表共 0 条"]
    counts = {}
    for row in rows:
        state = _safe_state(row.get("state"))
        counts[state] = counts.get(state, 0) + 1
    lines = ["任务列表共 %d 条（%s）" % (
        len(rows), "、".join("state=%s %d 条" % item for item in sorted(counts.items())))]
    archive_rows = [r for r in rows if _archive_name(r.get("name"))]
    sample = next((r for r in archive_rows if not _fnos_row_problem(r)), None)
    if sample is None:
        sample = archive_rows[0] if archive_rows else rows[0]
    state = _safe_state(sample.get("state"))
    error_code = str(sample.get("error_code") or 0)
    save_dir = sample.get("save_dir")
    name = sample.get("name")
    detail = [
        "state=%s%s" % (state, "（BT 做种）" if state in _FNOS_SEEDING_STATES else ""),
        "error_code=" + (error_code if error_code.isdigit() and len(error_code) < 12 else "无法确认"),
        "completion_time " + ("为正整数" if _download_number(sample.get("completion_time")) > 0 else "未记录"),
        "save_dir " + ("规范 NAS 目录" if isinstance(save_dir, str)
                       and _nas_path(save_dir.strip().rstrip("/")) else "缺失或不规范"),
        "name " + ("规范文件名" if isinstance(name, str) and name and "/" not in name and "\\" not in name
                   else ("完整 NAS 路径" if _nas_path(name) else "无法确认")),
        "size " + ("为正整数" if _download_number(sample.get("size")) > 0 else "缺失或无效"),
    ]
    lines.append("样本记录（优先可处理压缩包）：" + "，".join(detail))
    if state not in _FNOS_COMPLETE_STATES:
        lines.append("处理条件：不满足（state 非完成终态，不会触发任务）")
        return lines
    problems = _fnos_row_problem(sample)
    if problems:
        lines.append("处理条件：未满足（%s）" % "；".join(problems))
    elif state in _FNOS_SEEDING_STATES:
        lines.append("处理条件：满足；BT 做种任务按监控的「BT 做种任务」策略处理")
    else:
        lines.append("处理条件：满足，可进入监控匹配")
    return lines
