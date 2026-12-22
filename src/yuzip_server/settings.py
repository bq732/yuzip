# —— 职责：可选功能配置、密码候选与自动尝试、内层包密码跳过信号 ——
import base64
import collections
import hashlib
import hmac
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

# 默认值：主功能开关默认关闭；下级行为选项（缓存、成功后清理、层数/数量）默认开启，仅在上层开关开启后生效。
_PREF_CHOICES = {
    "defaultFormat": ("7z", "zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "gz", "bz2", "xz"),
    "defaultLevel": ("6", "1", "3", "9"),
    "defaultPolicy": ("rename", "skip", "overwrite"),
    "defaultThreads": ("0", "1", "2", "4", "8", "16"),
}
FEATURE_DEFAULTS = {
    **{key: values[0] for key, values in _PREF_CHOICES.items()},
    "autoPassword": False,       # 自动尝试密码：当前输入与密码库条目均按各自设置的编码
    "autoPasswordCache": True,   # 记住已验证的密码（仅内存，按压缩包；仅 autoPassword 开启时生效）
    "autoPasswordCacheTtl": 60,  # 缓存有效期（分钟，1-1440）
    "batchPassword": False,      # 同一批解压共用已验证密码
    "passwordOrder": "smart",    # 密码库尝试顺序：默认智能排序
    "foldedSettings": 24,  # 默认折叠清理与嵌套、压缩解压偏好
    "nestedBudgetMiB": 0,       # 0 表示只保留原有的单包限制
    "protectResources": False,
    "pairVolumes": False,
    "autoStartFromOpen": False,  # 从文件管理器打开后自动开始解压
    "recursiveExtract": False,   # 自动解压内层压缩包
    "detectHiddenArchives": False,  # 递归时按内容识别伪装或无后缀的内层压缩包
    "recursiveDepth": 3,         # 最大嵌套层数（1-8）
    "recursiveLimit": 200,       # 单任务各层合计最多尝试的内层压缩包数
    "cleanupNested": True,       # 内层包及其子层都成功后清理中间包（仅 recursiveExtract 开启时生效）
    "keepHiddenCarriers": False,  # 清理中间包时保留隐写载体
    "deleteOriginal": False,     # 顶层与全部内层都成功后删除原始压缩包
}
_BOOL_KEYS = ("batchPassword", "protectResources", "pairVolumes", "autoPassword", "autoPasswordCache", "autoStartFromOpen",
              "recursiveExtract", "detectHiddenArchives", "cleanupNested",
              "keepHiddenCarriers", "deleteOriginal")
INT_MINMAX = {"foldedSettings": (0, 63), "nestedBudgetMiB": (0, 1048576), "autoPasswordCacheTtl": (1, 1440),
              "recursiveDepth": (1, 8), "recursiveLimit": (1, 10000)}


class NestedPasswordSkipped(RuntimeError):
    """内层包等待用户输入密码时用户选择跳过（保留该包）。"""


def _coerce_setting(key, value):
    if key in _PREF_CHOICES and value in _PREF_CHOICES[key]:
        return value
    if key == "passwordOrder" and value in ("saved", "recent", "frequent", "smart"):
        return value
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


_SETTINGS_CACHE = {}
_SETTINGS_CACHE_LOCK = threading.Lock()
_SETTINGS_CACHE_MAX = 64

def _settings_parsed(path):
    """按文件签名缓存解析后的有效键值；返回新 dict，避免调用方改到缓存。"""
    try:
        st = os.stat(path)
        sig = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    except OSError:
        return False, None
    with _SETTINGS_CACHE_LOCK:
        cached = _SETTINGS_CACHE.get(path)
        if cached and cached[0] == sig:
            return True, dict(cached[1])
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        return False, None
    except Exception as exc:
        _yz_http_helpers.log("读取设置失败，使用默认值: %s" % exc)
        return True, {}
    if not isinstance(raw, dict):
        return True, {}
    parsed = {}
    for key in FEATURE_DEFAULTS:
        if key not in raw:
            continue
        try:
            parsed[key] = _coerce_setting(key, raw[key])
        except (ValueError, TypeError):
            continue
    with _SETTINGS_CACHE_LOCK:
        _SETTINGS_CACHE[path] = (sig, parsed)
        while len(_SETTINGS_CACHE) > _SETTINGS_CACHE_MAX:
            _SETTINGS_CACHE.pop(next(iter(_SETTINGS_CACHE)))
    return True, dict(parsed)


def get_settings(uid=None):
    """按网关用户隔离。旧版共用配置只作初始值，删除原包须由本人开启。"""
    data = dict(FEATURE_DEFAULTS)
    found, parsed = _settings_parsed(_settings_path(uid))
    if not found:
        if uid is not None:
            data.update(get_settings())
            data["deleteOriginal"] = False
        return data
    data.update(parsed)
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
        with _SETTINGS_CACHE_LOCK:
            _SETTINGS_CACHE.pop(path, None)
        if not updated.get("autoPassword") or not updated.get("autoPasswordCache"):
            auto_password_cache_clear(uid)
        if not updated["batchPassword"] or not updated["autoPassword"]:
            with _yz_core.JOBS_LOCK:
                batches = {j["_batch"] for j in _yz_core.JOBS.values()
                           if j.get("_batch") and j["uid"] == str(uid)}
            for batch in batches:
                with batch.lock:
                    batch.share = False
                    batch.passwords.clear()
        return updated


# ---------- 密码候选（当前输入 + 密码库，均按各自编码尝试） ----------
MAX_PASSWORD_CANDIDATES = 240

_AUTO_PWD_CACHE = collections.OrderedDict()
_AUTO_PWD_CACHE_LOCK = threading.Lock()
_AUTO_PWD_CACHE_MAX = 128
# 跨任务缓存里的密码不以明文长期驻留：用进程内随机密钥封装，进程退出即失效。
_AUTO_PWD_SEAL_KEY = os.urandom(32)
_AUTO_PWD_SEAL_DOMAIN = b"yuzip-pwd-cache"


def _auto_pwd_seal(cand):
    entry = dict(cand)
    pwd = entry.get("password")
    if not isinstance(pwd, str) or not pwd:
        return entry
    data = pwd.encode("utf-8")
    nonce = os.urandom(16)
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream += hashlib.blake2b(nonce + counter.to_bytes(8, "big"),
                                  key=_AUTO_PWD_SEAL_KEY, digest_size=32).digest()
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(_AUTO_PWD_SEAL_KEY, _AUTO_PWD_SEAL_DOMAIN + nonce + cipher,
                   hashlib.sha256).digest()
    entry["password"] = None
    entry["_sealedPassword"] = base64.b64encode(nonce + tag + cipher).decode("ascii")
    return entry


def _auto_pwd_open(entry):
    """还原跨任务缓存条目；封装损坏（如密钥已换代）时返回 None 按未命中处理。"""
    entry = dict(entry)
    sealed = entry.pop("_sealedPassword", None)
    if sealed is None:
        return entry
    try:
        raw = base64.b64decode(sealed, validate=True)
        if len(raw) < 16 + 32:
            return None
        nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
        expect = hmac.new(_AUTO_PWD_SEAL_KEY, _AUTO_PWD_SEAL_DOMAIN + nonce + cipher,
                          hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            return None
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream += hashlib.blake2b(nonce + counter.to_bytes(8, "big"),
                                      key=_AUTO_PWD_SEAL_KEY, digest_size=32).digest()
            counter += 1
        entry["password"] = bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")
        return entry
    except Exception:
        return None


def password_bytes(password, encoding=""):
    """把逻辑密码按指定编码转成原始字节（默认 UTF-8）。"""
    enc = (encoding or "").strip()
    if not enc or not _yz_codec.is_legacy_encoding(enc):
        enc = "utf-8"
    return password.encode(enc)


def _normalize_password_encoding(encoding):
    """把界面传来的密码编码归一化：空/auto/UTF-8 变体统一为 utf-8，其余转小写。"""
    enc = str(encoding or "").strip().lower()
    if not enc or enc in ("auto", "utf8", "utf-8"):
        return "utf-8"
    return enc


def sevenz_password_arg(password, encoding=""):
    """用 surrogateescape 保留缓存键和列目录检查所需的密码字节，调用 7-Zip 时走标准输入。"""
    if not password:
        return ""
    try:
        raw = password_bytes(password, encoding)
    except (UnicodeEncodeError, LookupError):
        raw = password.encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "surrogateescape")


def candidate_raw(cand):
    """候选密码对应的真实字节；无法编码返回 None。"""
    try:
        return password_bytes(cand.get("password") or "", cand.get("encoding") or "")
    except (UnicodeEncodeError, LookupError):
        return None


def _vault_has_entry(uid, password, encoding=""):
    """密码库中是否存在同一密码与编码组合。"""
    try:
        enc = _normalize_password_encoding(encoding)
        return any(isinstance(it, dict) and it.get("password") == password
                   and _normalize_password_encoding(it.get("encoding")) == enc
                   for it in _yz_vault.vault_list(uid))
    except Exception:
        return False


def _password_sources(uid, password, settings, password_encoding=""):
    """密码来源：当前输入 +（开启自动尝试密码时）密码库条目；每项带各自编码。"""
    sources = []
    if isinstance(password, str) and password:
        sources.append((password, "input", _normalize_password_encoding(password_encoding)))
    if settings.get("autoPassword") and _yz_core.valid_uid(uid):
        try:
            items = _yz_vault.vault_list(uid)
            order = settings.get("passwordOrder", "smart")
            if order in ("recent", "frequent", "smart"):
                now = time.time()
                def rank(item):
                    hits = int(item.get("hits") or 0)
                    recent = float(item.get("lastHit") or 0)
                    if order == "recent":
                        return (recent, hits)
                    if order == "frequent":
                        return (hits, recent)
                    # 每过一周降低历史次数的权重，未命中项仍按保存顺序。
                    return (hits / (1 + max(0, now - recent) / 604800), recent)
                items.sort(key=rank, reverse=True)
            seen = {(text, enc) for text, _src, enc in sources}
            for item in items:
                pwd = item.get("password") if isinstance(item, dict) else ""
                if not isinstance(pwd, str) or not pwd:
                    continue
                enc = _normalize_password_encoding(item.get("encoding"))
                if (pwd, enc) in seen:
                    continue
                seen.add((pwd, enc))
                sources.append((pwd, "vault", enc))
        except Exception as exc:
            _yz_http_helpers.log("读取密码库失败: %s" % exc)
    return sources


def password_candidates(uid, password="", password_encoding="", settings=None):
    """生成自动尝试的候选密码（当前输入与密码库条目各按设置编码；按真实字节去重）。

    顺序：当前输入密码 → 密码库条目（按尝试顺序设置，默认智能排序）；最多 MAX_PASSWORD_CANDIDATES 个。
    关闭「自动尝试密码」或没有任何来源时返回空列表（此时仅尝试用户本次输入的密码）。
    密码库条目很多时逐个试解压会变慢，由前端提示用户精简密码库。
    """
    settings = settings if isinstance(settings, dict) else get_settings(uid)
    if not settings.get("autoPassword"):
        return []
    sources = _password_sources(uid, password, settings, password_encoding)
    if not sources:
        return []
    out, seen_raw = [], set()
    for text, src, enc in sources:
        try:
            raw = text.encode(enc)
        except (UnicodeEncodeError, LookupError):
            continue
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        out.append({"password": text, "encoding": enc, "source": src})
        if len(out) >= MAX_PASSWORD_CANDIDATES:
            break
    return out


def auto_password_enabled(settings=None):
    settings = settings if isinstance(settings, dict) else get_settings()
    return bool(settings.get("autoPassword"))


def auto_password_source_label(source, uid=None, password=None, encoding=""):
    src = str(source or "")
    if src == "cache":
        # 缓存命中的密码与编码若仍在密码库中，按“密码库”提示；否则明确标注来自缓存。
        if (password is not None and uid is not None and _yz_core.valid_uid(uid)
                and _vault_has_entry(uid, password, encoding)):
            return "密码库"
        return "缓存"
    if src == "batch":
        return "本批次"
    if src == "manual":
        return "手动输入"
    if src.startswith("vault"):
        return "密码库"
    return "当前输入"


def _auto_pwd_cache_key(uid, path):
    st = os.stat(path)
    return (str(uid or ""), os.path.realpath(path), st.st_dev, st.st_ino,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _auto_pwd_cache_enabled(settings):
    """跨任务缓存是否生效：需同时开启自动尝试密码与跨任务缓存。"""
    return bool(isinstance(settings, dict) and settings.get("autoPassword")
                and settings.get("autoPasswordCache"))


def _auto_pwd_cache_ttl_seconds(settings):
    try:
        minutes = int(settings.get("autoPasswordCacheTtl", 60))
    except (TypeError, ValueError):
        minutes = 60
    return max(1, min(1440, minutes)) * 60.0


def _task_pwd_cache_get(job, key):
    """当前任务内的密码缓存（只存在于该任务内存字典，任务结束即丢弃）。"""
    if not isinstance(job, dict) or key is None:
        return None
    cache = job.get("_pwd_cache")
    if not isinstance(cache, dict):
        return None
    item = cache.get(key)
    return dict(item) if isinstance(item, dict) else None


def auto_password_cache_get(uid, path, settings=None, job=None):
    """读取自动匹配密码缓存：当前任务缓存优先，跨任务缓存需显式开启。"""
    try:
        key = _auto_pwd_cache_key(uid, path)
    except OSError:
        return None
    cached = _task_pwd_cache_get(job, key)
    if cached is not None:
        return cached
    if settings is None:
        try:
            settings = get_settings(uid)
        except Exception:
            settings = None
    if not _auto_pwd_cache_enabled(settings):
        return None
    now = time.monotonic()
    with _AUTO_PWD_CACHE_LOCK:
        item = _AUTO_PWD_CACHE.get(key)
        if not item:
            return None
        if now - item[0] > _auto_pwd_cache_ttl_seconds(settings):
            _AUTO_PWD_CACHE.pop(key, None)
            return None
        _AUTO_PWD_CACHE.move_to_end(key)
        opened = _auto_pwd_open(item[1])
        if opened is None:
            _AUTO_PWD_CACHE.pop(key, None)
            return None
        return opened


def auto_password_cache_put(uid, path, cand, settings=None, job=None):
    """写入缓存：传入 job 时始终写入当前任务缓存；跨任务缓存仅在开启设置时写入。"""
    try:
        key = _auto_pwd_cache_key(uid, path)
    except OSError:
        return
    if isinstance(job, dict):
        cache = job.get("_pwd_cache")
        if not isinstance(cache, dict):
            cache = {}
            job["_pwd_cache"] = cache
        cache[key] = dict(cand)
        while len(cache) > _AUTO_PWD_CACHE_MAX:
            cache.pop(next(iter(cache)))
    if settings is not None and not _auto_pwd_cache_enabled(settings):
        return
    # 账号撤销优先于任务快照。和 update_settings 按相同顺序加锁，避免清空后又写回。
    with SETTINGS_LOCK:
        if not _auto_pwd_cache_enabled(get_settings(uid)):
            return
        with _AUTO_PWD_CACHE_LOCK:
            _AUTO_PWD_CACHE[key] = (time.monotonic(), _auto_pwd_seal(cand))
            _AUTO_PWD_CACHE.move_to_end(key)
            while len(_AUTO_PWD_CACHE) > _AUTO_PWD_CACHE_MAX:
                _AUTO_PWD_CACHE.popitem(last=False)


def remember_verified_password(uid, path, password, encoding, settings=None, job=None,
                               source="input"):
    """已验证成功的密码写入缓存：任务缓存始终写，跨任务缓存需同时开启相关设置。"""
    if not password or not path:
        return
    try:
        auto_password_cache_put(uid, path, {
            "password": password,
            "encoding": _normalize_password_encoding(encoding),
            "source": source,
        }, settings=settings, job=job)
    except Exception:
        pass


def auto_password_cache_clear(uid=None):
    """清空自动匹配密码缓存（不动运行中任务自己的 _pwd_cache）。

    仅在关闭「记住已验证的密码」或「自动尝试密码」时由 update_settings 调用；
    密码库条目增删改不影响已缓存密码。
    """
    with _AUTO_PWD_CACHE_LOCK:
        if uid is None:
            _AUTO_PWD_CACHE.clear()
            return
        who = str(uid or "")
        for key in [k for k in _AUTO_PWD_CACHE if k and k[0] == who]:
            _AUTO_PWD_CACHE.pop(key, None)


def _retry_passwords(uid, path, params, settings, extra=None, job=None):
    """按真实字节去重（已试过的密码不重试）给出待试候选。

    顺序：缓存（仅自动尝试开启时；任务缓存优先，跨任务缓存需设置开启）→
    任务当前输入（extra，关闭开关也试一次）→ 当前输入/密码库（仅开关开启时）。
    """
    auto_on = auto_password_enabled(settings)
    password = params.get("password") or ""
    encoding = params.get("passwordEncoding") or ""
    seen = set()
    if password:
        raw = sevenz_password_arg(password, encoding).encode("utf-8", "surrogateescape")
        seen.add(raw)
    candidates = []
    if auto_on:
        cached = auto_password_cache_get(uid, path, settings=settings, job=job)
        if cached:
            cached = dict(cached)
            cached["source"] = "cache"
            candidates.append(cached)
    if extra:
        candidates.append(extra)
    if auto_on:
        candidates.extend(_yz_batch._batch_candidates(job, uid, settings))
        candidates.extend(password_candidates(uid, password, encoding, settings))
    out = []
    for cand in candidates:
        raw = candidate_raw(cand)
        if raw is None or raw in seen:
            continue
        if not supported_candidate(path, cand):
            if job is not None:
                job["_unsupported_pwd"] = True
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
    pwd_stdin = sevenz_password_stdin(password, params.get("passwordEncoding") or "")
    if pwd_stdin is None:
        raise ValueError("密码不能包含换行")
    zpath, forced_type = _yz_splitstream.sfx_archive_path(path, job)
    if listing.get("fromSuffix"):
        forced_type = "7z"
    args = ["t", "-spd"]
    if forced_type:
        args.append("-t" + forced_type)
    rc, out = _yz_runner.run7z(args + ["--", zpath, member], job=job, capture_log=False,
                                stdin_data=pwd_stdin)
    if rc and _yz_extract._inspect_7z_errors(out)["has_pw_hint"]:
        raise _yz_http_helpers.PasswordRequired("密码错误或加密文件已损坏，请检查密码后重试")
    if rc or re.search(r"^No files to process\s*$", out, re.I | re.M) or _yz_extract._reported_files(out) == 0:
        raise RuntimeError("无法校验加密成员，请检查压缩包和分卷是否完整")
    return listing


def _verify_zipcrypto_with_7z(job, path, password, encoding):
    """ZipCrypto ZIP 的候选密码校验交给 7-Zip 实测（不自行解密）。"""
    pwd_stdin = sevenz_password_stdin(password, encoding)
    if pwd_stdin is None:
        return None
    try:
        zpath, forced_type = _yz_splitstream.sfx_archive_path(path, job)
        args = ["t", "-bsp0"]
        if forced_type:
            args.append("-t" + forced_type)
        rc, _out = _yz_runner.run7z(args + ["--", zpath], job=job, capture_log=False,
                                    stdin_data=pwd_stdin)
    except Exception:
        return None
    return rc == 0


def candidate_password_ok(job, path, cand, uid=None, settings=None):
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
                if not any(zi.compress_type != 99 for zi in infos):
                    return None
        except Exception:
            return None
        return _verify_zipcrypto_with_7z(job, path, text, enc)
    if _yz_format.detect_with_fallback(path)[0] != "7z":
        return None
    # 列表阶段已经对相同文件验证过时，直接进入正式解压，避免重复读取大成员。
    cached = auto_password_cache_get(uid, path, settings=settings, job=job)
    if cached:
        cached_raw = candidate_raw(cached)
        if cached_raw is not None and cached_raw == candidate_raw(cand):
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
    手动带密码列目录验证成功时，也会按设置写入缓存（含当前任务缓存）。
    """
    settings = get_settings(params.get("uid"))
    try:
        result = _list_with_verified_password(job, params)
    except _yz_http_helpers.PasswordRequired as first_exc:
        if not auto_password_enabled(settings):
            raise
        try:
            path = _yz_pathutil.safe_path(params.get("path"), must_exist=True)
        except Exception:
            raise first_exc from None
        uid = params.get("uid")
        for cand in _retry_passwords(uid, path, params, settings, job=job):
            if job is not None and job.get("cancelled"):
                raise RuntimeError("任务已取消")
            if _yz_format.is_zip(path) and candidate_password_ok(job, path, cand, uid, settings=settings) is False:
                continue
            trial = _candidate_params(params, cand)
            try:
                result = _list_with_verified_password(job, trial)
            except _yz_http_helpers.PasswordRequired:
                continue
            auto_password_cache_put(uid, path, cand, settings=settings, job=job)
            _yz_vault._record_vault_hit(uid, cand, settings)
            label = auto_password_source_label(cand["source"], uid=uid,
                                               password=cand.get("password"),
                                               encoding=cand.get("encoding"))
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
        if (job or {}).pop("_unsupported_pwd", False):
            raise _yz_http_helpers.PasswordRequired("没有匹配的密码，已跳过当前格式不支持的含换行密码")
        raise first_exc
    pwd = params.get("password") or ""
    if pwd:
        uid = params.get("uid")
        path = result.get("path") or params.get("path")
        cand = {"password": pwd,
                "encoding": _normalize_password_encoding(params.get("passwordEncoding")),
                "source": "input"}
        is_zip = bool(path and _yz_format.is_zip(path))
        ok = bool(path) and not is_zip
        if is_zip:
            try:
                ok = candidate_password_ok(job, path, cand, uid, settings=settings) is True
            except Exception:
                ok = False
        if ok:
            remember_verified_password(uid, path, pwd, params.get("passwordEncoding"),
                                       settings=settings, job=job)
    return result, ""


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


def supported_candidate(path, cand):
    raw = candidate_raw(cand)
    return raw is not None and ((b"\n" not in raw and b"\r" not in raw) or
                                (_yz_format.is_zip(path) and _yz_extract._zip_has_aes_entries(path)))
