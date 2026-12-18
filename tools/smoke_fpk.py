"""在 Linux 隔离目录中验证本次构建的未签名 x86 FPK。"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile


def smoke(package):
    with tempfile.TemporaryDirectory(prefix="yuzip-smoke-") as td:
        root = Path(td)
        with tarfile.open(package) as outer:
            outer.extractall(root, filter="data")
        manifest = (root / "manifest").read_text(encoding="utf-8")
        assert hashlib.md5((root / "app.tgz").read_bytes()).hexdigest() in manifest
        app = root / "app"
        with tarfile.open(root / "app.tgz") as inner:
            inner.extractall(app, filter="data")
        assert (app / "www/app.js").read_bytes() == Path("src/app.js").read_bytes()
        sock = str(root / "service.sock")
        env = dict(os.environ, TRIM_APPDEST=str(app), TRIM_PKGVAR=str(root / "var"),
                   SOCKET_PATH=sock, YUZIP_DEV_NO_ACL="1", TRIM_API_TOKEN="")
        env.pop("YUZIP_7Z", None)
        env.pop("YUZIP_WWW", None)

        def service(action):
            subprocess.run([root / "cmd/main", action], cwd=root, env=env, check=True, timeout=30)

        def get(name):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(10)
                conn.connect(sock)
                conn.sendall(("GET /api/" + name + " HTTP/1.0\r\nHost: localhost\r\n"
                              "X-Trim-Userid: 1000\r\n\r\n").encode())
                res = http.client.HTTPResponse(conn)
                res.begin()
                assert res.status == 200
                return json.loads(res.read())

        subprocess.run([app / "bin/fnos-cli", "--version"], check=True)
        subprocess.run([app / "bin/7zzs", "i"], check=True, stdout=subprocess.DEVNULL)
        try:
            service("start")
        except subprocess.CalledProcessError:
            log = root / "var/info.log"
            if log.exists():
                print(log.read_text(errors="replace")[-1500:], file=sys.stderr)
            raise
        try:
            service("status")
            assert get("ping")["ok"]
            assert get("config")["settings"]["foldedSettings"] == 24
            assert get("recoveries")["items"] == []
            assert get("jobs")["effectiveMax"] >= 1
        finally:
            service("stop")
        print("PASS packaged FPK server, configuration, recovery, queue and shutdown")


if __name__ == "__main__":
    smoke(sys.argv[1])
