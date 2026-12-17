# —— 职责：可选功能配置、密码候选（仅 UTF-8）与自动尝试、内层包密码跳过信号 ——

import collections
import json
import os
import re
import tempfile
import threading
import time

from . import config as _yz_config

# 设置文件放在运行数据目录（fnOS 注入的 TRIM_PKGVAR），卸载时随「删除数据」清除。
SETTINGS_FILE = os.environ.get("YUZIP_SETTINGS_FILE") or os.path.join(
    os.environ.get("TRIM_PKGVAR") or _yz_config.APPDEST, "settings.json")
SETTINGS_LOCK = threading.RLock()

# 默认值：可选功能开关全部默认关闭，保持与上游行为一致；recursiveDepth 为开启递归时的默认层数。
FEATURE_DEFAULTS = {
    "autoPassword": False,       # 自动尝试密码：当前输入 + 密码库（统一 UTF-8）
    "autoStartFromOpen": False,  # 从文件管理器打开后自动开始解压
    "recursiveExtract": False,   # 自动解压内层压缩包
    "detectHiddenArchives": False,  # 递归时按内容识别伪装或无后缀的内层压缩包
    "recursiveDepth": 3,         # 最大嵌套层数（1-8）
    "recursiveLimit": 200,       # 单任务各层合计最多尝试的内层压缩包数
    "cleanupNested": False,      # 内层包及其子层都成功后清理中间包
    "keepHiddenCarriers": False,  # 清理中间包时保留隐写载体
    "deleteOriginal": False,     # 顶层与全部内层都成功后删除原始压缩包
}
_BOOL_KEYS = ("autoPassword", "autoStartFromOpen",
              "recursiveExtract", "detectHiddenArchives", "cleanupNested",
              "keepHiddenCarriers", "deleteOriginal")
INT_MINMAX = {"recursiveDepth": (1, 8), "recursiveLimit": (1, 10000)}


class NestedPasswordSkipped(RuntimeError):
    """内层包等待用户输入密码时用户选择跳过（保留该包）。"""


def _coerce_setting(key, value):
    if key in _BOOL_KEYS:
        if isinstance(value, bool):
            return value
        raise ValueError("%s 必须是布尔值" % key)
    if key in INT_MINMAX:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("%s 必须是整数" % key)
        lo, hi = INT_MINMAX[key]
        if value < lo or value > hi:
            raise ValueError("%s 必须在 %d-%d 之间" % (key, lo, hi))
        return value
    raise ValueError("未知设置项: %s" % key)


def _settings_path(uid):
    if uid is None:
        return SETTINGS_FILE
    if not _yz_core.valid_uid(uid):
        raise ValueError("无效用户")
    stem, ext = os.path.splitext(SETTINGS_FILE)
    return "%s-%s%s" % (stem, int(uid), ext)


def get_settings(uid=None):
    """按网关用户隔离。旧版共用配置只作初始值，删除原包须由本人开启。"""
    data = dict(FEATURE_DEFAULTS)
    try:
        with open(_settings_path(uid), "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        if uid is not None:
            data.update(get_settings())
            data["deleteOriginal"] = False
        return data
    except Exception as exc:
        _yz_http_helpers.log("读取设置失败，使用默认值: %s" % exc)
        return data
    if not isinstance(raw, dict):
        return data
    for key in FEATURE_DEFAULTS:
        if key not in raw:
            continue
        try:
            data[key] = _coerce_setting(key, raw[key])
        except (ValueError, TypeError):
            continue
    return data


def update_settings(patch, uid=None):
    """校验并保存设置；返回保存后的完整设置。"""
    if not isinstance(patch, dict):
        raise ValueError("设置必须是 JSON 对象")
    with SETTINGS_LOCK:
        path = _settings_path(uid)
        current = get_settings(uid)
        updated = dict(current)
        for key, value in patch.items():
            if key not in FEATURE_DEFAULTS:
                raise ValueError("未知设置项: %s" % key)
            updated[key] = _coerce_setting(key, value)
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".YuZip-settings-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(updated, fh, ensure_ascii=False, indent=2)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return updated


# ---------- 密码候选（仅当前输入 + 密码库，统一 UTF-8） ----------
MAX_PASSWORD_CANDIDATES = 240

_AUTO_PWD_CACHE = collections.OrderedDict()
_AUTO_PWD_CACHE_LOCK = threading.Lock()
_AUTO_PWD_CACHE_MAX = 128
_AUTO_PWD_CACHE_TTL = 3600.0


def password_bytes(password, encoding=""):
    """把逻辑密码按指定编码转成原始字节（默认 UTF-8）。"""
    enc = (encoding or "").strip()
    if not enc or enc.lower() in ("auto", "utf8", "utf-8"):
        enc = "utf-8"
    return password.encode(enc)


def sevenz_password_arg(password, encoding=""):
    """7-Zip 命令行 `-p` 的值：用 surrogateescape 作为原始字节的载体。

    Linux/POSIX 下 subprocess 会按 os.fsencode 还原为原始字节，实现非 UTF-8
    密码字节穿透；默认 UTF-8 时与原文一致。仅用于用户手动选择密码编码的场景；
    自动尝试密码统一按 UTF-8。
    """
    if not password:
        return ""
    try:
        raw = password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        raw = password.encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "surrogateescape")


def sevenz_password_stdin(password, encoding=""):
    """把密码转成通过 stdin 回答 7-Zip 提示的字节（含换行）；含换行/回车无法走 stdin 时返回 None。"""
    if not password:
        return b""
    try:
        raw = password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        raw = password.encode("utf-8", "surrogateescape")
    if b"\n" in raw or b"\r" in raw:
        return None
    return raw + b"\n"


def candidate_raw(cand):
    """候选密码对应的真实字节；无法编码返回 None。"""
    try:
        return password_bytes(cand.get("password") or "", cand.get("encoding") or "")
    except (UnicodeEncodeError, LookupError):
        return None


def _password_sources(uid, password, settings):
    """密码来源：当前输入 +（开启自动尝试密码时）密码库条目。"""
    sources = []
    if isinstance(password, str) and password:
        sources.append((password, "input"))
    if settings.get("autoPassword") and _yz_core.valid_uid(uid):
        try:
            for item in _yz_vault.vault_list(uid):
                pwd = item.get("password") if isinstance(item, dict) else ""
                if isinstance(pwd, str) and pwd and all(pwd != existing for existing, _ in sources):
                    sources.append((pwd, "vault"))
        except Exception as exc:
            _yz_http_helpers.log("读取密码库失败: %s" % exc)
    return sources


def password_candidates(uid, password="", settings=None):
    """生成自动尝试的候选密码（统一 UTF-8，按真实字节去重）。

    顺序：当前输入密码 → 密码库条目（按保存顺序）；最多 MAX_PASSWORD_CANDIDATES 个。
    关闭「自动尝试密码」或没有任何来源时返回空列表（此时仅尝试用户本次输入的密码）。
    密码库条目很多时逐个试解压会变慢，由前端提示用户精简密码库。
    """
    settings = settings if isinstance(settings, dict) else get_settings(uid)
    if not settings.get("autoPassword"):
        return []
    sources = _password_sources(uid, password, settings)
    if not sources:
        return []
    out, seen_raw = [], set()
    for text, src in sources:
        try:
            raw = text.encode("utf-8")
        except UnicodeEncodeError:
            continue
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        out.append({"password": text, "encoding": "utf-8", "source": src})
        if len(out) >= MAX_PASSWORD_CANDIDATES:
            break
    return out


def auto_password_enabled(settings=None):
    settings = settings if isinstance(settings, dict) else get_settings()
    return bool(settings.get("autoPassword"))


def auto_password_source_label(source):
    src = str(source or "")
    if src == "manual":
        return "手动输入"
    if src.startswith("vault"):
        return "密码库"
    return "当前输入"


def _auto_pwd_cache_key(uid, path):
    st = os.stat(path)
    return (str(uid or ""), os.path.realpath(path), st.st_dev, st.st_ino,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def auto_password_cache_get(uid, path):
    try:
        key = _auto_pwd_cache_key(uid, path)
    except OSError:
        return None
    now = time.monotonic()
    with _AUTO_PWD_CACHE_LOCK:
        item = _AUTO_PWD_CACHE.get(key)
        if not item:
            return None
        if now - item[0] > _AUTO_PWD_CACHE_TTL:
            _AUTO_PWD_CACHE.pop(key, None)
            return None
        _AUTO_PWD_CACHE.move_to_end(key)
        return dict(item[1])


def auto_password_cache_put(uid, path, cand):
    try:
        key = _auto_pwd_cache_key(uid, path)
    except OSError:
        return
    with _AUTO_PWD_CACHE_LOCK:
        _AUTO_PWD_CACHE[key] = (time.monotonic(), dict(cand))
        _AUTO_PWD_CACHE.move_to_end(key)
        while len(_AUTO_PWD_CACHE) > _AUTO_PWD_CACHE_MAX:
            _AUTO_PWD_CACHE.popitem(last=False)


def _retry_passwords(uid, path, params, settings):
    """已试过的密码不重试。优先复用本用户刚验证过的密码，再按密码库顺序尝试。"""
    if not auto_password_enabled(settings):
        return []
    password = params.get("password") or ""
    encoding = params.get("passwordEncoding") or ""
    seen = set()
    if password:
        raw = sevenz_password_arg(password, encoding).encode("utf-8", "surrogateescape")
        seen.add(raw)
    cached = auto_password_cache_get(uid, path)
    candidates = password_candidates(uid, password, settings)
    if cached:
        candidates.insert(0, cached)
    out = []
    for cand in candidates:
        raw = candidate_raw(cand)
        if raw is None or raw in seen:
            continue
        seen.add(raw)
        out.append(cand)
        if len(out) >= MAX_PASSWORD_CANDIDATES:
            break
    return out


def _candidate_params(params, cand):
    out = dict(params)
    out["password"] = cand["password"]
    out["passwordEncoding"] = "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand["encoding"]
    return out


def _encrypted_7z_member(listing):
    """优先测试第一个有数据的加密成员，避免固实包为后续文件解码整个块。"""
    if (listing.get("format") or _yz_format.format_from_suffix(listing["path"])) != "7z":
        return None
    return next((e["Path"] for e in listing["entries"]
                 if not e.get("Folder") and e.get("Encrypted") == "+"
                 and str(e.get("Size")) != "0"), None)


def _list_with_verified_password(job, params):
    """7z 的文件名可见不代表密码正确。用 t 测试加密成员，不向目标目录写文件。"""
    listing = _yz_extract.do_list(job, params)
    if _yz_format.is_zip(listing["path"]):
        # ZIP 列目录不校验密码：有加密成员时必须实测密码，避免预检把错密码/缺密码包判为正常。
        password = params.get("password") or ""
        try:
            with _yz_splitstream.zip_open(listing["path"]) as zf:
                encrypted_zip = any((zi.flag_bits & 1) and not zi.is_dir() for zi in zf.infolist())
        except Exception:
            encrypted_zip = False
        if encrypted_zip:
            if not password:
                raise _yz_http_helpers.PasswordRequired("该压缩包已加密，需要密码才能继续")
            verdict = candidate_password_ok(
                job, listing["path"],
                {"password": password, "encoding": params.get("passwordEncoding") or "utf-8"},
                params.get("uid"))
            if verdict is False:
                raise _yz_http_helpers.PasswordRequired("密码错误，请检查密码后重试")
    member = _encrypted_7z_member(listing)
    if not member:
        return listing
    password = params.get("password") or ""
    if not password:
        raise _yz_http_helpers.PasswordRequired("该压缩包的文件内容已加密，请输入密码")
    path = listing["path"]
    pwd_encoding = params.get("passwordEncoding") or ""
    pwd_arg = sevenz_password_arg(password, pwd_encoding)
    pwd_stdin = sevenz_password_stdin(password, pwd_encoding)
    zpath, forced_type = _yz_splitstream.sfx_archive_path(path, job)
    if listing.get("fromSuffix"):
        forced_type = "7z"
    args = ["t", "-spd"]
    if pwd_stdin is None:
        raise ValueError("密码不支持包含换行符或回车，请修改密码后重试")
    if forced_type:
        args.append("-t" + forced_type)
    rc, out = _yz_runner.run7z(args + ["--", zpath, member], job=job,
                               capture_log=False, stdin_data=pwd_stdin)
    if rc and _yz_extract._inspect_7z_errors(out)["has_pw_hint"]:
        raise _yz_http_helpers.PasswordRequired("密码错误或加密文件已损坏，请检查密码后重试")
    if rc or re.search(r"^No files to process\s*$", out, re.I | re.M) or _yz_extract._reported_files(out) == 0:
        raise RuntimeError("无法校验加密成员，请检查压缩包和分卷是否完整")
    return listing


def candidate_password_ok(job, path, cand, uid=None):
    """返回 True/False/None，无法预判的格式由实际解压确认。"""
    text, enc = cand["password"], cand.get("encoding") or "utf-8"
    if _yz_format.is_zip(path):
        verdict = _yz_extract.verify_aes_zip_password(job, path, text, enc)
        if verdict is True:
            return True
        if verdict is False:
            return False
        try:
            with _yz_splitstream.zip_open(path) as zf:
                infos = [zi for zi in zf.infolist() if (zi.flag_bits & 1) and not zi.is_dir()]
                if not infos:
                    return True
                zi = next((x for x in infos if x.compress_type != 99), None)
                if zi is None:
                    return None
                zf.setpassword(password_bytes(text, enc))
                with zf.open(zi) as fh:
                    fh.read(1)
                return True
        except RuntimeError as exc:
            msg = str(exc).lower()
            if "password" in msg or "密码" in msg:
                return False
            return None
        except Exception:
            return None
    if _yz_format.detect_with_fallback(path)[0] != "7z":
        return None
    # 列表阶段已经对相同文件验证过时，直接进入正式解压，避免重复读取大成员。
    if cand == auto_password_cache_get(uid, path):
        return True
    try:
        _list_with_verified_password(job, _candidate_params({"path": path, "uid": uid}, cand))
    except _yz_http_helpers.PasswordRequired:
        return False
    return True


def auto_list_with_password(job, params):
    """do_list 包装：列目录失败且疑似密码问题时自动尝试候选密码。

    返回 (list_result, auto_source_label)。全部失败时抛出原始异常。
    成功后会在结果中附加 autoPassword 信息（不含密码明文）。
    """
    try:
        return _list_with_verified_password(job, params), ""
    except _yz_http_helpers.PasswordRequired as first_exc:
        settings = get_settings(params.get("uid"))
        if not auto_password_enabled(settings):
            raise
        try:
            path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
        except Exception:
            raise first_exc from None
        uid = params.get("uid")
        for cand in _retry_passwords(uid, path, params, settings):
            if job is not None and job.get("cancelled"):
                raise RuntimeError("任务已取消")
            if _yz_format.is_zip(path) and candidate_password_ok(job, path, cand, uid) is False:
                continue
            trial = _candidate_params(params, cand)
            try:
                result = _list_with_verified_password(job, trial)
            except _yz_http_helpers.PasswordRequired:
                continue
            auto_password_cache_put(uid, path, cand)
            label = auto_password_source_label(cand["source"])
            result = dict(result)
            result["autoPassword"] = {
                "used": True, "source": label,
                "encoding": "" if (cand.get("encoding") or "utf-8") == "utf-8" else cand.get("encoding"),
            }
            if job is not None:
                try:
                    _yz_core._job_log(job, "已自动匹配密码（来源：%s）" % label)
                except Exception:
                    pass
            return result, label
        raise first_exc
