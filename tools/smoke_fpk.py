"""在 Linux 隔离目录中验证本次构建的未签名 x86 FPK。"""
import gzip
import hashlib
import re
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
        entries = json.loads((app / "ui/config").read_text(encoding="utf-8"))[".url"]
        for name in ("com.yu.yuzip.Application", "com.yu.yuzip.Open"):
            assert entries[name]["feature"]["app"]["backgroundColor"] == "auto"
        sock = str(root / "service.sock")
        env = dict(os.environ, TRIM_APPDEST=str(app), TRIM_PKGVAR=str(root / "var"),
                   SOCKET_PATH=sock, YUZIP_DEV_NO_ACL="1", TRIM_API_TOKEN="")
        env.pop("YUZIP_7Z", None)
        env.pop("YUZIP_WWW", None)

        def service(action):
            subprocess.run([root / "cmd/main", action], cwd=root, env=env, check=True, timeout=30)

        def request(path, uid="1000", headers=""):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(10)
                conn.connect(sock)
                conn.sendall((f"GET {path} HTTP/1.0\r\nHost: localhost\r\n"
                              f"X-Trim-Userid: {uid}\r\n{headers}\r\n").encode())
                res = http.client.HTTPResponse(conn)
                res.begin()
                return res.status, res.headers, res.read()

        def page(uid="1000", tag=None):
            hdr = f"If-None-Match: {tag}\r\n" if tag else ""
            code, headers, data = request("/app/com-yu-yuzip/", uid, hdr + "Accept-Encoding: gzip\r\n")
            assert code == 200 and headers["Cache-Control"] == "private, max-age=86400"
            assert headers["Content-Encoding"] == "gzip"
            html = gzip.decompress(data).decode()
            assert 'id="startup-config"' not in html and '"settings":' not in html
            version = re.search(r'data-ui-version="([a-f0-9]{64})"', html)[1]
            refs = dict(re.findall(r'(style\.css|app\.js|vendor/trimjs\.js)\?v=([a-f0-9]{64})', html))
            assert len(refs) == 3
            return headers["ETag"], refs, version

        def check_startup():
            tag, refs, version = page()
            cfg = get("config?startup=1")
            assert cfg["uiVersion"] == version and cfg["deferBrowseRoots"] and "browseRoots" not in cfg
            assert cfg["settings"] == get("config")["settings"]
            assert get("browse-roots")["browseRoots"] == get("config")["browseRoots"]
            assert request("/", headers=f"If-None-Match: {tag}\r\n")[0] == 304
            assert page("1001") == (tag, refs, version)
            (root / "var/settings-1000.json").write_text('{"uiStyle":"glass","autoStartFromOpen":true}')
            assert page() == (tag, refs, version)
            cfg = get("config?startup=1")
            assert cfg["settings"]["uiStyle"] == "glass" and cfg["settings"]["autoStartFromOpen"]
            assert not get("config?startup=1", "1001")["settings"]["autoStartFromOpen"]
            assert request("/api/config?startup=1", "invalid")[0] == 401
            assert request("/app/com-yu-yuzip/?path=%2Fvol1%2Ftest.zip")[1]["ETag"] == tag
            for name, digest in refs.items():
                url = "/" + name + "?v=" + digest
                code, hdr, data = request(url, headers="Accept-Encoding: gzip\r\n")
                assert code == 200 and "immutable" in hdr["Cache-Control"]
                raw = gzip.decompress(data) if hdr.get("Content-Encoding") == "gzip" else data
                assert hashlib.sha256(raw).hexdigest() == digest
                if name == "app.js":
                    assert ("./vendor/trimjs.js?v=" + refs["vendor/trimjs.js"]).encode() in raw
                code, _, data = request(url, headers=f'If-None-Match: {hdr["ETag"]}\r\n')
                assert code == 304 and not data
                assert "immutable" not in request("/" + name)[1]["Cache-Control"]
                assert request(url, headers="Accept-Encoding: gzip;q=0\r\n")[2] == raw
            # SDK 内容变化但长度和 mtime 不变时，关联模块也需失效。
            sdk = app / "www/vendor/trimjs.js"
            old = sdk.stat()
            sdk.write_bytes(b" " * old.st_size)
            os.utime(sdk, ns=(old.st_atime_ns, old.st_mtime_ns))
            new, changed, updated = page("1000", tag)
            assert updated != version and get("config?startup=1")["uiVersion"] == updated
            assert refs["style.css"] == changed["style.css"]
            for name in ("vendor/trimjs.js", "app.js"):
                assert refs[name] != changed[name]
                assert "immutable" not in request("/" + name + "?v=" + refs[name])[1]["Cache-Control"]
            template = app / "www/index.html"
            template.write_bytes(template.read_bytes() + b"\n")
            _, same, latest = page("1000", new)
            assert same == changed and latest != updated and get("config?startup=1")["uiVersion"] == latest
            print("PASS static entry, current account settings, versioned assets, gzip and SDK/template updates")

        def get(name, uid="1000"):
            code, headers, data = request("/api/" + name, uid)
            assert code == 200 and headers["Cache-Control"] == "no-store"
            return json.loads(data)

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
            check_startup()
        finally:
            service("stop")
        print("PASS packaged FPK server, configuration, recovery, queue and shutdown")


if __name__ == "__main__":
    smoke(sys.argv[1])
