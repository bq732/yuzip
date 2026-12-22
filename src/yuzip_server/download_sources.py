"""飞牛官方 fnos-cli 的只读下载查询。调用方按网关 UID 串行化授权及刷新。"""
import hashlib
import json
import os
import re
import subprocess
from urllib.parse import parse_qsl, quote, urlsplit

from . import config, format as formats, nested, settings, splitstream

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


def _baidu_tasks(uid, *, known=(), unresolved=(), first_page=False):
    fetched = 0
    expected = -1
    previous = None
    page_size = 50
    remaining = set(unresolved)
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
        for row in rows:
            if remaining:
                remaining.discard(_task_key("baidu", row.get("id"), row.get("createdAt", "")))
        # 列表按新到旧返回；整页任务都已登记且未处理的已登记任务均在本页或更早已找到时，
        # 无需继续翻旧记录（补查历史不传 known，仍取完整列表）。
        if (known and rows and len(rows) >= page_size and not remaining
                and all(_task_key("baidu", row.get("id"), row.get("createdAt", "")) in known
                        for row in rows)):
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
        return "百度接口返回 0 条下载到 NAS 的已完成任务"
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


def completed_tasks(uid, provider, stats=None, *, known=(), unresolved=(), first_page=False):
    """只接受成功终态。返回稳定的任务指纹，绝不将链接或账号资料写入历史。"""
    if provider == "baidu":
        if stats is not None:
            stats.update(received=0, accepted=0, skipped={})
        rows = list(_baidu_tasks(uid, known=known, unresolved=unresolved, first_page=first_page))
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
    low = os.path.basename(name).lower()
    if re.search(r"\.part[0-9]+\.rar$", low) and not re.search(r"\.part1\.rar$", low):
        return False
    ext = nested._nested_extension(name)
    if re.fullmatch(r"[rz][0-9]{2,}|[0-9]{3}", ext):
        return False
    return ext in nested.NESTED_ARCHIVE_EXTS


def _content_candidate_name(name):
    """非归档后缀（错后缀、无后缀或隐写载体）是否值得按内容检测。"""
    if not isinstance(name, str) or not name:
        return False
    low = os.path.basename(name).lower()
    ext = nested._nested_extension(name)
    if ext in nested.NESTED_SKIP_EXTS:
        return False
    if re.fullmatch(r"[rz][0-9]{2,}|[0-9]{3}", ext):
        return False
    if re.search(r"\.part[0-9]+\.rar$", low) and not re.search(r"\.part1\.rar$", low):
        return False
    return True


def _content_archive(path, name):
    """按文件内容识别压缩包（含带前缀的隐写包、错后缀、无后缀）；无法读取或非压缩返回 False。"""
    if not _content_candidate_name(name):
        return False
    try:
        fmt = formats.detect_format(path)
    except OSError:
        return False
    if not fmt:
        return False
    # 隐写识别与嵌套解压保持一致：隐藏的 ISO 不当作压缩包候选。
    if fmt == "iso" and nested._nested_extension(name) not in nested.NESTED_ARCHIVE_EXTS:
        return False
    return True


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


_DETAIL_PAGE_SIZE = 200
_DETAIL_LIMIT = 50000


def _hidden_relative(name):
    return any(part.startswith(".") for part in name.strip("/").split("/") if part)


_VOLUME_PART_RE = re.compile(r"^(.+)\.(\d{3})$")


def _volume_part(path, name):
    match = _VOLUME_PART_RE.match(os.path.basename(name))
    if not match:
        return None
    number = int(match.group(2))
    if number <= 0:
        return None
    return (os.path.dirname(path), match.group(1)), number


def _volume_candidates(entries):
    """从同任务的已完成文件明细中组装完整的数字分卷组，只返回首卷 .001。"""
    groups = {}
    for path, size, name in entries:
        part = _volume_part(path, name)
        if not part:
            continue
        key, number = part
        groups.setdefault(key, {})[number] = (path, size)
    out = []
    for parts in groups.values():
        numbers = sorted(parts)
        if len(numbers) < 2 or numbers != list(range(1, len(numbers) + 1)):
            continue
        first_path, first_size = parts[1]
        try:
            fmt = formats.detect_format(first_path)
        except OSError:
            continue
        if not fmt or fmt == "iso":
            continue
        out.append((first_path, first_size))
    return out


def _single_volume_entry(uid, provider, row):
    name = row.get("name")
    if not isinstance(name, str) or not name:
        return None
    if provider == "baidu":
        if "/" in name or "\\" in name:
            return None
        match = _VOLUME_PART_RE.match(name)
        if not match:
            return None
        if row.get("isDir") in (True, 1) or _baidu_skip(uid, row):
            return None
        try:
            target = _baidu_row_path(row)
        except ValueError:
            return None
        if not target:
            return None
        path, _name, formal = target
        if formal:
            return None
        size = _download_number(row.get("size"))
        if size <= 0:
            return None
    elif provider == "fnos":
        match = _VOLUME_PART_RE.match(os.path.basename(name))
        if not match:
            return None
        if (str(row.get("state")) not in _FNOS_COMPLETE_STATES
                or _download_number(row.get("completion_time")) <= 0
                or str(row.get("error_code") or 0) != "0" or row.get("error_message")):
            return None
        try:
            if str(row.get("type") or "") == "qbt":
                path = _fnos_bt_path(row, name)
                if not os.path.isfile(path):
                    return None
            else:
                path = _fnos_task_path(row, name)
        except (ValueError, OSError):
            return None
        size = _download_number(row.get("size"))
        if size <= 0:
            size = _download_number(row.get("total_size"))
        if size <= 0:
            return None
    else:
        return None
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            return None
    except OSError:
        pass
    return path, size, match.group(1), int(match.group(2))


def single_volume_groups(uid, provider, rows):
    groups = {}
    for key, row in rows.items():
        entry = _single_volume_entry(uid, provider, row)
        if not entry:
            continue
        path, size, base, number = entry
        groups.setdefault((os.path.dirname(path), base), []).append((number, key, path, size))
    ready = {}
    waiting = set()
    for parts in groups.values():
        parts.sort()
        numbers = [part[0] for part in parts]
        first = next((part for part in parts if part[0] == 1), None)
        if len(parts) < 2 or numbers != list(range(1, len(parts) + 1)):
            if first:
                waiting.add(first[1])
            continue
        first = parts[0]
        try:
            local_parts = splitstream.split_volume_parts(first[2])
        except (ValueError, OSError):
            local_parts = None
        if not local_parts or local_parts != [part[2] for part in parts]:
            if first:
                waiting.add(first[1])
            continue
        try:
            fmt = formats.detect_format(first[2])
        except OSError:
            fmt = ""
        if not fmt or fmt == "iso":
            if first:
                waiting.add(first[1])
            continue
        if fmt in ("zip", "7z") and not splitstream.verified_volume_span(local_parts):
            waiting.add(first[1])
            continue
        ready[first[1]] = (first[2], first[3])
    return ready, waiting


def _baidu_row_path(row):
    """从完成列表行拼出唯一本地路径；格式异常的非归档记录静默忽略。"""
    name = row.get("name")
    if not isinstance(name, str) or not name:
        return None
    formal = _archive_name(name)
    if "/" in name:
        if formal:
            raise ValueError("百度文件名无法与完整 NAS 路径核对")
        return None
    try:
        paths = {p for p in (_baidu_path(row.get("savePath"), name),
                             _baidu_path(row.get("targetPath"), name)) if p}
    except ValueError:
        if formal:
            raise
        return None
    if len(paths) != 1:
        if formal:
            raise ValueError("百度网盘未提供唯一、与文件名一致的完整 NAS 文件路径")
        return None
    return paths.pop(), name, formal


def _baidu_file(row):
    target = _baidu_row_path(row)
    if not target:
        return None
    path, name, formal = target
    if not formal and not _content_candidate_name(name):
        return None
    if not formal and not _content_archive(path, name):
        return None
    size = _download_number(row.get("size"))
    if size <= 0:
        raise ValueError("百度网盘未提供有效的文件大小")
    return path, size


def _baidu_detail_rows(uid, row):
    """读取百度文件夹任务 completed 组的逐文件结果（分页）。"""
    tid = row.get("id")
    if not _valid_id(tid):
        raise ValueError("百度网盘任务缺少有效任务 ID")
    collected = []
    total = -1
    previous = None
    max_pages = _DETAIL_LIMIT // _DETAIL_PAGE_SIZE + 2
    for page in range(1, max_pages):
        data = fncli(uid, "baidu-netdisk", "task", "info", str(tid),
                     "--state", "completed", "--page", str(page),
                     "--page-size", str(_DETAIL_PAGE_SIZE))
        _baidu_error(data)
        payload = data.get("data", data) if isinstance(data, dict) else data
        _baidu_error(payload)
        rows = _task_list(data, ("list",))
        if not rows:
            break
        if previous == rows:
            raise ValueError("百度网盘重复返回同一页任务明细，未更新监控记录")
        previous = rows
        collected.extend(rows)
        if len(collected) > _DETAIL_LIMIT:
            raise ValueError("百度网盘任务文件过多，请缩小监控范围或手动处理")
        page_total = _download_number(data.get("total")) if isinstance(data, dict) else -1
        if page_total > 0:
            total = max(total, page_total)
        if total > 0 and len(collected) >= total:
            break
        if total < 0 and len(rows) < _DETAIL_PAGE_SIZE:
            break
    if total > 0 and len(collected) < total:
        raise ValueError("百度网盘任务明细不完整，未更新监控记录")
    return collected


def _baidu_folder_files(uid, row):
    """文件夹完成记录只提交任务明细中逐个状态完成的压缩包，不扫描本地目录。"""
    target = _baidu_row_path(row)
    if not target:
        return
    folder, _name, _formal = target
    prefix = folder.rstrip("/") + "/"
    rows = _baidu_detail_rows(uid, row)
    pending = False
    out = []
    volume_entries = []
    for detail in rows:
        if not isinstance(detail, dict):
            raise ValueError("百度网盘任务明细格式无法识别")
        if detail.get("isDir") in (True, 1):
            continue
        fail = detail.get("failCode")
        if str(detail.get("status")) != "5" or (fail is not None and str(fail) != "0"):
            pending = True
            continue
        name = detail.get("name")
        if not isinstance(name, str) or not name or "\0" in name or "\\" in name or "/" in name or name in (".", ".."):
            raise ValueError("百度网盘任务明细未提供有效的文件名")
        if name.startswith("."):
            continue
        formal = _archive_name(name)
        volume = _volume_part("", name) is not None
        if not formal and not volume and not _content_candidate_name(name):
            continue
        path = detail.get("savePath")
        if not isinstance(path, str) or not _nas_path(path):
            if formal or volume:
                raise ValueError("百度网盘任务明细未提供规范的文件路径")
            continue
        if not path.startswith(prefix) or os.path.basename(path) != name:
            if formal or volume:
                raise ValueError("百度网盘任务明细路径与目标文件夹不一致")
            continue
        size = _download_number(detail.get("size"))
        if size <= 0:
            if formal or volume:
                raise ValueError("百度网盘未提供有效的文件大小")
            continue
        if volume:
            volume_entries.append((path, size, name))
            continue
        if not formal and not _content_archive(path, name):
            continue
        out.append((path, size))
    if pending:
        raise ValueError("百度网盘文件夹任务仍有文件未完成，稍后重试")
    if volume_entries and not baidu_folder_active(uid, row):
        out.extend(_volume_candidates(volume_entries))
    yield from out


def _baidu_files(uid, row):
    # 完成列表行给出 name、targetPath/savePath；单文件直接核对唯一文件，
    # 文件夹记录使用 task info 的逐文件结果，不扫描目录。
    target = _baidu_row_path(row)
    if not target:
        return
    path, _name, _formal = target
    try:
        is_dir = os.path.isdir(path) and not os.path.islink(path)
    except OSError:
        is_dir = False
    if row.get("isDir") in (True, 1) or is_dir:
        yield from _baidu_folder_files(uid, row)
        return
    item = _baidu_file(row)
    if item:
        yield item


def baidu_folder_active(uid, row):
    """文件夹任务是否仍在百度未完成组中（完成组会提前列出已完成的子文件）。"""
    tid = row.get("id")
    if not _valid_id(tid):
        raise ValueError("百度网盘任务缺少有效任务 ID")
    data = fncli(uid, "baidu-netdisk", "task", "info", str(tid),
                 "--state", "running", "--page", "1", "--page-size", "200")
    _baidu_error(data)
    payload = data.get("data", data) if isinstance(data, dict) else data
    _baidu_error(payload)
    return bool(_task_list(data, ("list",)))


def _fnos_task_path(row, name):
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
        return path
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
    return path


def _fnos_file(row):
    """按下载中心任务列表给出的保存目录、文件名和大小核对唯一文件。"""
    name = row.get("name")
    formal = _archive_name(name)
    if not formal and (not isinstance(name, str) or not name or "\0" in name or "\\" in name
                       or name in (".", "..") or not _content_candidate_name(name)):
        return None
    try:
        path = _fnos_task_path(row, name)
    except ValueError:
        if formal:
            raise
        return None
    if not formal and not _content_archive(path, name):
        return None
    size = _download_number(row.get("size"))
    if size <= 0:
        size = _download_number(row.get("total_size"))
    if size <= 0:
        raise ValueError("下载中心未提供有效的文件大小")
    return path, size


def _fnos_bt_path(row, name):
    """按 qBittorrent 文件明细名称拼出保存路径：多文件位于任务名目录下，单文件直接位于保存目录。"""
    if not isinstance(name, str) or not name or "\0" in name or "\\" in name:
        raise ValueError("下载中心未提供有效的文件名")
    rel = name[1:] if name.startswith("/") else name
    parts = rel.split("/")
    if not rel or any(part in ("", ".", "..") for part in parts):
        raise ValueError("下载中心文件名包含无效路径段")
    base = row.get("save_dir")
    if not isinstance(base, str) or not base.strip():
        raise ValueError("下载中心未提供保存目录")
    base = base.strip().rstrip("/")
    if not _nas_path(base):
        raise ValueError("下载中心保存目录不是完整 NAS 路径")
    task_name = row.get("name")
    if (not isinstance(task_name, str) or not task_name or "\0" in task_name
            or "\\" in task_name or "/" in task_name or task_name in (".", "..")):
        raise ValueError("下载中心未提供有效的任务名称")
    root = base + "/" + task_name
    try:
        root_is_dir = os.path.isdir(root) and not os.path.islink(root)
    except OSError:
        root_is_dir = False
    if len(parts) == 1 and parts[0] == task_name and not root_is_dir:
        path = base + "/" + parts[0]
    else:
        path = root + "/" + "/".join(parts)
    if not _nas_path(path):
        raise ValueError("下载中心保存路径无效")
    return path


def _fnos_bt_files(uid, row):
    """BT 任务使用 download files 的逐文件结果，仅提交 progress 已完成的压缩包。"""
    details = fncli(uid, "download", "files", str(row.get("id")))
    if isinstance(details, dict):
        details = _fnos_payload(details)
    if not isinstance(details, list):
        raise ValueError("下载中心未返回任务文件明细")
    pending = False
    out = []
    volume_entries = []
    for item in details:
        if not isinstance(item, dict):
            raise ValueError("下载中心任务文件明细格式无法识别")
        priority = _download_number(item.get("priority"))
        if priority == 0:
            continue
        progress = item.get("progress")
        if isinstance(progress, bool) or not isinstance(progress, (int, float)):
            raise ValueError("下载中心任务文件明细缺少有效进度")
        if progress < 1:
            pending = True
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("下载中心未提供有效的文件名")
        if _hidden_relative(name):
            continue
        formal = _archive_name(name)
        volume = _volume_part("", name) is not None
        if not formal and not volume and not _content_candidate_name(name):
            continue
        size = _download_number(item.get("size"))
        if size <= 0:
            if formal or volume:
                raise ValueError("下载中心未提供有效的文件大小")
            continue
        path = _fnos_bt_path(row, name)
        if volume:
            volume_entries.append((path, size, name))
            continue
        if not formal and not _content_archive(path, name):
            continue
        out.append((path, size))
    if pending:
        raise ValueError("下载中心任务文件尚未完成，稍后重试")
    if volume_entries:
        out.extend(_volume_candidates(volume_entries))
    yield from out


def _fnos_files(uid, row):
    """下载中心任务只使用自身给出的文件结果：BT 任务读逐文件进度，普通任务核对唯一文件，不扫描目录。"""
    if str(row.get("type") or "") == "qbt":
        yield from _fnos_bt_files(uid, row)
        return
    name = row.get("name")
    path = None
    if isinstance(name, str) and name and "\0" not in name and "\\" not in name and name not in (".", ".."):
        try:
            path = _fnos_task_path(row, name)
        except ValueError:
            path = None
    if path:
        try:
            is_dir = os.path.isdir(path) and not os.path.islink(path)
        except OSError:
            is_dir = False
        if is_dir:
            raise ValueError("该下载任务未提供逐文件状态，已保留等待或请手动处理")
    item = _fnos_file(row)
    if item:
        yield item


def completed_files(uid, provider, row):
    """只使用下载器明确给出的完成记录与逐文件结果；无完整路径或逐文件状态时禁止猜测或扫描目录。"""
    if provider == "baidu":
        yield from _baidu_files(uid, row)
        return
    if provider != "fnos":
        raise ValueError("未知下载器")
    if (str(row.get("state")) not in _FNOS_COMPLETE_STATES
            or _download_number(row.get("completion_time")) <= 0
            or str(row.get("error_code") or 0) != "0" or row.get("error_message")):
        raise ValueError("下载中心任务未确认完成")
    yield from _fnos_files(uid, row)


def within_roots(path, roots):
    """路径 realpath 后是否落在任一监控根目录内；roots 为 None 表示不限。"""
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
    volume_ready, _volume_waiting = single_volume_groups(uid, provider, result)
    for key, row in result.items():
        try:
            items = [volume_ready[key]] if key in volume_ready else list(completed_files(uid, provider, row))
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
                if (not within_roots(path, roots) or acl.acl_denied(path, uid, "read")
                        or not os.access(path, os.R_OK)):
                    denied += 1
                else:
                    readable += 1
            except (OSError, ValueError):
                denied += 1
    return "文件核对：可读取压缩包 %d 个；无读取权限 %d 个；文件已不存在 %d 个；无法处理 %d 个" % (
        readable, denied, missing, invalid)


_FNOS_STATE_LABELS = {
    "complete": "已完成",
    "seeding": "做种中", "uploading": "做种中", "stalledUP": "做种等待中",
    "pausedUP": "做种已暂停", "queuedUP": "排队做种", "forcedUP": "强制做种中",
    "downloading": "下载中", "stalledDL": "下载等待中", "pausedDL": "下载已暂停",
    "queuedDL": "排队下载", "forcedDL": "强制下载中",
    "checkingUP": "校验中", "checkingDL": "校验中", "checkingResumeData": "校验中",
    "moving": "移动中", "allocating": "分配空间", "missingFiles": "文件缺失",
    "error": "出错",
}
_FNOS_STATE_ORDER = (
    "已完成", "做种中", "做种等待中", "做种已暂停", "排队做种", "强制做种中",
    "下载中", "下载等待中", "下载已暂停", "排队下载", "强制下载中", "校验中",
    "移动中", "分配空间", "文件缺失", "出错", "其他状态",
)


def _fnos_state_label(value):
    return _FNOS_STATE_LABELS.get(str(value), "其他状态")


def _baidu_report(rows):
    """只展示用户可读的完成列表状态数量。"""
    if not rows:
        return ["完成列表：0 条"]
    total = len(rows)
    done = sum(str(r.get("status")) == "5" for r in rows)
    abnormal = sum(str(r.get("status")) == "5" and str(r.get("failCode") or 0) != "0" for r in rows)
    other = total - done
    parts = ["已完成 %d 条" % done]
    if abnormal:
        parts.append("其中异常 %d 条" % abnormal)
    if other:
        parts.append("其他状态 %d 条" % other)
    return ["完成列表：共 %d 条（%s）" % (total, "、".join(parts))]


def _fnos_report(rows):
    """只展示用户可读的任务状态数量。"""
    if not rows:
        return ["任务列表：共 0 条"]
    counts = {}
    for row in rows:
        label = _fnos_state_label(row.get("state"))
        counts[label] = counts.get(label, 0) + 1
    order = {label: index for index, label in enumerate(_FNOS_STATE_ORDER)}
    items = sorted(counts.items(), key=lambda item: (order.get(item[0], len(order)), item[0]))
    return ["任务列表：共 %d 条（%s）" % (len(rows), "、".join("%s %d 条" % item for item in items))]
