#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fix_fpk_modes.py —— 修正 Windows 版 fnpack 产出的 FPK 权限位并同步 checksum

背景：
  NTFS 不保存 POSIX 权限位，Windows 上的 fnpack 会把文件打成 0666、目录 0777，
  导致安装后 cmd/* 不可执行、应用无法启动。该脚本用于本地未签名调试包
  （fnpack build --nosign，不含 META-INF）：
    1. 重写 app.tgz 内权限：bin/7zzs、bin/fnos-cli 与 runtime/bin/python3.* 为 0755，其余文件 0644，目录 0755；
    2. 重写外层权限：cmd/* 为 0755，其余文件 0644，目录 0755；
    3. 按 fnOS 包格式（USTAR + gzip）重写 .fpk，并更新 manifest 里的 checksum = md5(app.tgz)。

用法：
  python tools/fix_fpk_modes.py dist/com.yu.yuzip-<version>-<arch>.fpk
"""
import hashlib
import io
import os
import re
import struct
import sys
import tarfile
import tempfile
import zlib

MODE_FILE = 0o644
MODE_EXEC = 0o755
MODE_DIR = 0o755

APP_EXEC_NAMES = {"bin/7zzs", "bin/fnos-cli"}
APP_EXEC_PYTHON_RE = re.compile(r"runtime/bin/python3\.\d+")
APP_ARCHIVE = "app.tgz"
MANIFEST = "manifest"

CHECKSUM_RE = re.compile(rb"(checksum\s*=\s*)([0-9a-fA-F]{32})")


def _gzip_bytes(data: bytes) -> bytes:
    """与 fnOS 包一致的 gzip 头：FLG=0, MTIME=0, XFL=0, OS=255。"""
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = co.compress(data) + co.flush()
    header = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"
    trailer = struct.pack("<II", zlib.crc32(data) & 0xFFFFFFFF, len(data) & 0xFFFFFFFF)
    return header + body + trailer


def _read_entries(gz_bytes: bytes):
    entries = []
    with tarfile.open(fileobj=io.BytesIO(gz_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            payload = None
            if member.isfile():
                fh = tf.extractfile(member)
                payload = fh.read() if fh is not None else b""
            entries.append((member, payload))
    return entries


def _mode_for(name: str, kind: str) -> int:
    if kind == "dir":
        return MODE_DIR
    if kind == "app":
        # 只给可执行文件 0755；Python 小版本随依赖升级变化，用正则匹配避免漏设权限。
        return MODE_EXEC if (name in APP_EXEC_NAMES or APP_EXEC_PYTHON_RE.fullmatch(name)) else MODE_FILE
    return MODE_EXEC if name.startswith("cmd/") else MODE_FILE


def _write_tar_gz(entries, kind: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for member, payload in entries:
            info = tarfile.TarInfo(member.name)
            info.mtime = int(member.mtime or 0)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            if member.isdir():
                info.type = tarfile.DIRTYPE
                info.mode = MODE_DIR
                tf.addfile(info)
            elif member.isfile():
                data = payload if payload is not None else b""
                info.type = tarfile.REGTYPE
                info.mode = _mode_for(member.name, kind)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            elif member.issym():
                info.type = tarfile.SYMTYPE
                info.linkname = member.linkname
                info.mode = MODE_FILE
                tf.addfile(info)
            elif member.islnk():
                info.type = tarfile.LNKTYPE
                info.linkname = member.linkname
                info.mode = MODE_FILE
                tf.addfile(info)
    return _gzip_bytes(buf.getvalue())


def fix_fpk(path: str) -> None:
    with open(path, "rb") as f:
        outer_entries = _read_entries(f.read())
    if any(m.name == "META-INF" or m.name.startswith("META-INF/") for m, _ in outer_entries):
        raise RuntimeError("这是已签名包，重写会破坏签名，拒绝处理")

    # 1) 重写 app.tgz（权限位）
    app_md5 = ""
    for i, (member, payload) in enumerate(outer_entries):
        if member.isfile() and member.name == APP_ARCHIVE and payload is not None:
            inner_entries = _read_entries(payload)
            new_app = _write_tar_gz(inner_entries, "app")
            app_md5 = hashlib.md5(new_app).hexdigest()
            outer_entries[i] = (member, new_app)
            break
    if not app_md5:
        raise RuntimeError("包内未找到 app.tgz")

    # 2) 同步 manifest 的 checksum（app.tgz 字节的 MD5）
    patched = False
    for i, (member, payload) in enumerate(outer_entries):
        if member.isfile() and member.name == MANIFEST and payload is not None:
            new_manifest, n = CHECKSUM_RE.subn(lambda m: m.group(1) + app_md5.encode("ascii"), payload, count=1)
            if n != 1:
                raise RuntimeError("manifest 中未找到 checksum 字段，无法同步校验值")
            outer_entries[i] = (member, new_manifest)
            patched = True
            break
    if not patched:
        raise RuntimeError("包内未找到 manifest")

    # 3) 重写外层 .fpk
    out_bytes = _write_tar_gz(outer_entries, "top")
    dirname = os.path.dirname(os.path.abspath(path)) or "."
    mode = os.stat(path).st_mode & 0o777
    fd, tmp = tempfile.mkstemp(prefix=".fpk-fix-", suffix=".fpk", dir=dirname)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(out_bytes)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

    print("权限位已修正: %s" % os.path.basename(path))
    print("  app.tgz md5: %s" % app_md5)
    print("  %s: %d 字节" % (os.path.basename(path), len(out_bytes)))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python tools/fix_fpk_modes.py <package.fpk>", file=sys.stderr)
        sys.exit(2)
    try:
        fix_fpk(sys.argv[1])
    except Exception as exc:
        print("修正失败: %s" % exc, file=sys.stderr)
        sys.exit(1)
