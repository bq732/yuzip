# —— 职责：密码库与临时产物：密钥重建、加解密、落盘与日志清理 ——
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
import time
import uuid
from . import config as _yz_config

def mask_secrets(argv):
    """在记录命令行之前隐藏 -p<password> 的值。"""
    out = []
    for arg in argv:
        if isinstance(arg, bytes):
            text = arg.decode("utf-8", "surrogateescape")
            out.append("-p***" if text.startswith("-p") and len(text) > 2 else text)
        elif arg.startswith("-p") and len(arg) > 2:
            out.append("-p***")
        else:
            out.append(arg)
    return " ".join(out)

# 密码库：按网关用户分别存储，权限 0600。

VAULT_FILE = os.environ.get("YUZIP_VAULT", os.path.join(
    os.environ.get("TRIM_PKGVAR") or _yz_config.APPDEST,
    "passwords.json"))
VAULT_KEY_FILE = VAULT_FILE + ".key"
VAULT_LOCK = threading.RLock()  # 可重入：_vault_key_bytes 会在已持锁的 _vault_load/_vault_save 内被调用
VAULT_MAX = 200
_VAULT_KEY = None
_VAULT_LABEL_BASE = time.time()


def vault_time_label(ts=None):
    """未填写备注时的默认名称，与前端保存密码弹窗的时间命名一致。"""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() if ts is None else ts))


_TIME_LABEL_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")


def _vault_normalize_label(label, ts=None):
    text = (label or "").strip()
    return text if text and text != "未命名" else vault_time_label(ts)


def _vault_unique_label(label, items, exclude=None):
    """自动时间名称与现有条目撞名时追加序号；用户自定义备注保持不变。"""
    if not isinstance(label, str) or not _TIME_LABEL_RE.match(label):
        return label
    used = {it.get("label") for it in (items or [])
            if isinstance(it, dict) and it is not exclude}
    if label not in used:
        return label
    n = 2
    while "%s (%d)" % (label, n) in used:
        n += 1
    return "%s (%d)" % (label, n)


def _vault_migrate_labels(data):
    """旧版本保存的无备注条目（未命名/空）按导入时基准时间顺延命名，避免多条同名。"""
    changed = False
    offset = 0
    for items in data.values():
        if not isinstance(items, list):
            continue
        seen = {(it.get("label") or "").strip() for it in items
                if isinstance(it, dict) and (it.get("label") or "").strip()
                and (it.get("label") or "").strip() != "未命名"}
        for it in items:
            if not isinstance(it, dict) or "password" not in it:
                continue
            raw = (it.get("label") or "").strip()
            if raw and raw != "未命名":
                continue
            name = vault_time_label(_VAULT_LABEL_BASE - offset)
            while name in seen:
                offset += 1
                name = vault_time_label(_VAULT_LABEL_BASE - offset)
            offset += 1
            seen.add(name)
            if it.get("label") != name:
                it["label"] = name
                changed = True
    return changed


def vault_normalize_encoding(encoding, password=None):
    """归一化密码库条目的编码；操作密码时同时拒绝无法用该编码表示的字符。"""
    enc = str(encoding or "").strip().lower()
    if not enc or enc in ("auto", "utf8", "utf-8"):
        enc = "utf-8"
    if enc not in ("utf-8",) + tuple(_yz_codec.CODEPAGES):
        raise ValueError("不支持的密码编码: %s" % (encoding,))
    if password:
        try:
            password.encode(enc)
        except (UnicodeEncodeError, LookupError):
            raise ValueError("密码包含该编码无法表示的字符，请更换编码或改用 UTF-8")
    return enc


def vault_entry_encoding(item):
    """条目的有效编码；旧库无 encoding 字段或值损坏时按 UTF-8 兼容读取。"""
    if not isinstance(item, dict):
        return "utf-8"
    try:
        return vault_normalize_encoding(item.get("encoding"))
    except ValueError:
        return "utf-8"

def _vault_has_encrypted_entries():
    """磁盘上是否仍有 enc: 密文条目（只读原始 JSON，不触发解密）。"""
    try:
        with open(VAULT_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    for items in data.values():
        if not isinstance(items, list):
            continue
        for it in items:
            if (isinstance(it, dict) and isinstance(it.get("password"), str)
                    and it["password"].startswith("enc:")):
                return True
    return False


class VaultKeyError(RuntimeError):
    """密码库仍有加密条目，但密钥文件缺失/损坏：拒绝静默重建以免历史条目失效。"""


def _backup_corrupt_key():
    """密钥文件损坏时留一份备份，便于用户找回或排查。"""
    if not os.path.exists(VAULT_KEY_FILE):
        return
    backup = "%s.corrupt-%d" % (VAULT_KEY_FILE, int(time.time()))
    try:
        os.replace(VAULT_KEY_FILE, backup)
        _yz_http_helpers.log("密码库密钥文件已损坏，已备份到 %s" % backup)
    except OSError:
        pass


def _vault_key_bytes():
    """0600 的随机密钥文件；密钥文件损坏（缺失/过短）时重建，避免启动崩溃。
    但密码库里已有 enc: 密文时绝不重建：新密钥解不开旧条目，等于静默丢失全部已存密码。"""
    global _VAULT_KEY
    if _VAULT_KEY is not None:
        return _VAULT_KEY
    with VAULT_LOCK:
        if _VAULT_KEY is not None:   # 双重检查，避免并发重建
            return _VAULT_KEY
        try:
            with open(VAULT_KEY_FILE, "rb") as fh:
                key = fh.read(32)
            if len(key) < 32:
                raise ValueError("短密钥")
        except (OSError, ValueError):
            if _vault_has_encrypted_entries():
                _yz_http_helpers.log("密码库密钥文件缺失或损坏且仍有加密条目，拒绝重建密钥")
                raise VaultKeyError(
                    "密码库密钥文件缺失或损坏，但密码库中仍有加密条目；"
                    "为避免已存密码全部失效，已拒绝重建密钥，请恢复 .key 文件或备份 passwords.json 后重置")
            # 旧 key 文件残留会让 O_EXCL 抛 FileExistsError，须备份/删除再重建。
            _yz_http_helpers.log("vault key 文件缺失或已损坏，正在重建")
            _backup_corrupt_key()
            key = os.urandom(32)
            directory = os.path.dirname(VAULT_KEY_FILE)
            if directory:
                os.makedirs(directory, exist_ok=True)
            try:
                os.unlink(VAULT_KEY_FILE)
            except FileNotFoundError:
                pass
            fd = os.open(VAULT_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
        _VAULT_KEY = key
    return key

# 用户目录临时产物日志：.YuZip-over-/.YuZip-aes- 建在输出/解压目录，/tmp 扫不到；
# 崩溃时 tempfiles 随进程消失，故落日志按 mtime 兜底删除。
TEMP_JOURNAL = os.environ.get("YUZIP_TEMP_JOURNAL", os.path.join(
    os.environ.get("TRIM_PKGVAR") or tempfile.gettempdir(),
    "tempfiles.journal"))
_TEMP_JOURNAL_LOCK = threading.Lock()

def _temp_journal_add(path):
    try:
        with _TEMP_JOURNAL_LOCK, open(TEMP_JOURNAL, "a", encoding="utf-8") as fh:
            fh.write(path + "\n")
    except OSError:
        pass

def _unlink_quiet(path):
    """尽力删除；不存在或无权删除时静默忽略（清理路径不应盖过原始错误）。"""
    try:
        os.unlink(path)
        _temp_journal_remove_many((path,))
        _yz_acl._release_space_path(path)
    except OSError:
        pass

def _vault_ctr_xor(key, iv, data):
    """密码库旧格式 AES-CTR 流异或（大端计数器从 iv+1 起）：由 Rust 内核完成。"""
    return _yz_extract._native_aes_ctr_xor_be(key, iv, data)

def _cleanup_truncated_zip(out, job):
    """写 ZIP 失败时删掉截断包，但绝不删运行前就存在的用户文件。"""
    preexisting = job.get("_preexisting") or set()
    if os.path.basename(out) not in preexisting:
        _unlink_quiet(out)

_VAULT_V2_PREFIX = "enc:v2:"
_VAULT_MAC_DOMAIN = b"yuzip-vault-enc-v2"
_VAULT_MAC_SIZE = 32

def _vault_mac(key, iv, cipher):
    return hmac.new(key, _VAULT_MAC_DOMAIN + iv + cipher, hashlib.sha256).digest()

def _vault_dec(value):
    """v2 密文为 base64(iv+HMAC-SHA256+密文)，篡改即拒；旧 enc: 为 base64(iv+密文)，明文兼容旧库。"""
    if not isinstance(value, str):
        return value
    if not value.startswith("enc:"):
        return value
    v2 = value.startswith(_VAULT_V2_PREFIX)
    try:
        raw = base64.b64decode(value[len(_VAULT_V2_PREFIX):] if v2
                               else value[4:], validate=True)
        key = _vault_key_bytes()
        if v2:
            if len(raw) < 16 + _VAULT_MAC_SIZE + 1:
                raise ValueError("v2 密文过短")
            iv, tag, body = raw[:16], raw[16:16 + _VAULT_MAC_SIZE], raw[16 + _VAULT_MAC_SIZE:]
            if not hmac.compare_digest(tag, _vault_mac(key, iv, body)):
                raise ValueError("v2 密文完整性校验失败（可能被篡改）")
        else:
            if len(raw) <= 16:
                return ""
            iv, body = raw[:16], raw[16:]
        return _vault_ctr_xor(key, iv, body).decode("utf-8")
    except VaultKeyError:
        raise
    except Exception as exc:
        _yz_http_helpers.log("密码库条目解密失败，按空密码处理: %s" % exc)
        return ""

def _vault_enc(text):
    if not isinstance(text, str) or not text:
        return text
    key = _vault_key_bytes()
    iv = os.urandom(16)
    data = text.encode("utf-8")
    cipher = _vault_ctr_xor(key, iv, data)
    tag = _vault_mac(key, iv, cipher)
    return _VAULT_V2_PREFIX + base64.b64encode(iv + tag + cipher).decode("ascii")

_pending_hits = {}
_hit_timer = None


def _flush_vault_hits():
    global _hit_timer
    with VAULT_LOCK:
        _hit_timer = None
        if not _pending_hits:
            return
        try:
            _vault_save(_vault_load())
        except (OSError, ValueError, TypeError, VaultKeyError):
            _yz_http_helpers.log("无法保存密码库使用统计")


_VAULT_CACHE = {"sig": None, "data": None}

def _vault_file_sig():
    try:
        st = os.stat(VAULT_FILE)
        return (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    except OSError:
        return None

def _vault_load():
    """读库并把密码解成明文，兼容旧版未加密的条目。"""
    sig = _vault_file_sig()
    cached = _VAULT_CACHE.get("data") if sig is not None and _VAULT_CACHE.get("sig") == sig else None
    if cached is not None:
        data = copy.deepcopy(cached)
    else:
        try:
            with open(VAULT_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        for items in data.values():
            if not isinstance(items, list):
                continue
            for it in items:
                if isinstance(it, dict) and "password" in it:
                    it["password"] = _vault_dec(it["password"])
                    it["encoding"] = vault_entry_encoding(it)
        _vault_migrate_labels(data)
        if sig is not None:
            _VAULT_CACHE["sig"] = sig
            _VAULT_CACHE["data"] = copy.deepcopy(data)
    for owner, items in data.items():
        if not isinstance(items, list):
            continue
        for item in items:
            pending = _pending_hits.get((owner, item.get("id")))
            if pending:
                item["hits"] = int(item.get("hits") or 0) + pending[0]
                item["lastHit"] = pending[1]
    return data

def _vault_save(data):
    """落盘前把密码加密，磁盘上不保留明文。"""
    directory = os.path.dirname(VAULT_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)
    stored = {}
    for key, items in data.items():
        if not isinstance(items, list):
            stored[key] = items
            continue
        entry_list = []
        for it in items:
            if isinstance(it, dict) and "password" in it:
                clone = dict(it)
                clone["password"] = _vault_enc(it["password"])
                entry_list.append(clone)
            else:
                entry_list.append(it)
        stored[key] = entry_list
    fd, tmp = tempfile.mkstemp(prefix=".YuZip-vault-", dir=directory)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(stored, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, VAULT_FILE)
    _pending_hits.clear()
    _VAULT_CACHE["sig"] = _vault_file_sig()
    _VAULT_CACHE["data"] = copy.deepcopy(data)
    try:
        os.chmod(VAULT_FILE, 0o600)
    except OSError:
        pass

def _vault_key(uid):
    return str(uid or 0)

def vault_list(uid):
    """某个用户已保存的密码条目（包含密码：用户自己拥有这些密码）。"""
    with VAULT_LOCK:
        items = _vault_load().get(_vault_key(uid)) or []
    return [dict(it, encoding=vault_entry_encoding(it))
            for it in items if isinstance(it, dict) and it.get("password")]

def vault_remember(uid, password, label="", encoding="utf-8"):
    """保存一次密码；密码与编码组合已存在则保留原条目及备注，不覆盖用户自定义备注。"""
    password = password if password is not None else ""
    if not password:
        return False
    enc = vault_normalize_encoding(encoding, password)
    with VAULT_LOCK:
        data = _vault_load()
        key = _vault_key(uid)
        items = data.get(key) or []
        entry = None
        for it in items:
            if (isinstance(it, dict) and it.get("password") == password
                    and vault_entry_encoding(it) == enc):
                entry = it
                break
        is_new = entry is None
        if is_new:
            if len(items) >= VAULT_MAX:
                raise ValueError("密码库已满，请先整理已有条目")
            entry = {"id": uuid.uuid4().hex[:10], "password": password,
                     "label": _vault_unique_label(_vault_normalize_label(label), items),
                     "encoding": enc}
            items.append(entry)
        elif entry.get("encoding") != enc:
            entry["encoding"] = enc
        data[key] = items
        _vault_save(data)
    # 返回是否新建，界面据此区分「已存入」与「已存在」。
    return is_new

def vault_update(uid, entry_id, password, label, *, merge=True, encoding=None):
    """按条目 id 修改密码、备注或编码；密码不能为空，且改后不能与别的条目重复。"""
    password = password if password is not None else ""
    if not password:
        return False
    with VAULT_LOCK:
        data = _vault_load()
        key = _vault_key(uid)
        items = data.get(key) or []
        target = None
        for it in items:
            if isinstance(it, dict) and it.get("id") == entry_id:
                target = it
                break
        if target is None:
            return False
        old_enc = vault_entry_encoding(target)
        new_enc = old_enc if encoding is None else vault_normalize_encoding(encoding, password)
        if encoding is None:
            vault_normalize_encoding(new_enc, password)
        if not merge and any(it is not target and it.get("password") == password
                             and vault_entry_encoding(it) == new_enc for it in items):
            raise ValueError("该密码与编码组合已存在，请保留或手动删除重复条目")
        items = [it for it in items if it is target or
                 not (it.get("password") == password and vault_entry_encoding(it) == new_enc)]
        if target.get("password") != password or old_enc != new_enc:
            target.pop("hits", None)
            target.pop("lastHit", None)
        target["password"] = password
        target["encoding"] = new_enc
        if label is not None:
            target["label"] = _vault_unique_label(_vault_normalize_label(label), items, exclude=target)
        data[key] = items
        _vault_save(data)
        return True


def vault_match(uid, password, encoding=""):
    """按密码与编码组合查找条目；返回不含密码明文的摘要，未命中返回 None。"""
    if not isinstance(password, str) or not password:
        return None
    enc = vault_normalize_encoding(encoding)
    with VAULT_LOCK:
        items = _vault_load().get(_vault_key(uid)) or []
    for it in items:
        if (isinstance(it, dict) and it.get("password") == password
                and vault_entry_encoding(it) == enc):
            return {"id": it.get("id"), "label": it.get("label"), "encoding": enc}
    return None

def vault_forget(uid, entry_id):
    with VAULT_LOCK:
        data = _vault_load()
        key = _vault_key(uid)
        items = [it for it in (data.get(key) or [])
                 if not (isinstance(it, dict) and it.get("id") == entry_id)]
        data[key] = items
        _vault_save(data)
    return True


def _record_vault_hit(uid, cand, settings):
    """只为选用排序的用户记录已命中的库条目，不添加密码、不调整保存顺序。"""
    if (not _yz_core.valid_uid(uid) or settings.get("passwordOrder", "smart") == "saved"
            or not settings.get("autoPassword")):
        return
    try:
        with VAULT_LOCK:
            data = _vault_load()
            cand_enc = vault_entry_encoding(cand)
            for item in data.get(_vault_key(uid), []):
                if (item.get("password") == cand.get("password")
                        and vault_entry_encoding(item) == cand_enc):
                    global _hit_timer
                    key = (_vault_key(uid), item["id"])
                    _pending_hits[key] = (_pending_hits.get(key, (0,))[0] + 1, time.time())
                    if _hit_timer is None:
                        _hit_timer = threading.Timer(2, _flush_vault_hits)
                        _hit_timer.daemon = True
                        _hit_timer.start()
                    break
    except (OSError, ValueError, TypeError, VaultKeyError):
        _yz_http_helpers.log("无法保存密码库使用统计")


def _temp_journal_remove_many(paths):
    """成功清理后批量从日志去掉对应行：一次读写整文件，避免批量清理 O(n²)。"""
    targets = {p for p in paths if p}
    if not targets:
        return
    try:
        with _TEMP_JOURNAL_LOCK:
            try:
                with open(TEMP_JOURNAL, "r", encoding="utf-8") as fh:
                    lines = fh.readlines()
            except OSError:
                return
            rest = [ln for ln in lines if ln.rstrip("\n") not in targets]
            if len(rest) == len(lines):
                return
            with open(TEMP_JOURNAL, "w", encoding="utf-8") as fh:
                fh.writelines(rest)
    except OSError:
        pass


def _unlink_many_quiet(paths):
    """批量删除并一次性更新 journal。"""
    removed = []
    for path in paths:
        try:
            os.unlink(path)
            removed.append(path)
            _yz_acl._release_space_path(path)
        except OSError:
            pass
    if removed:
        _temp_journal_remove_many(removed)
