"""对 /api/resolve-confirm、/api/retry-password 端到端验证（直接调 Handler.do_POST）。"""
import os, sys, json, tempfile
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, os.pardir, "src"))
# 运行数据须在 import server 前隔离，否则写入真实密码库/日志。
_var = tempfile.mkdtemp(prefix="yuzip-test-var-")
os.environ["TRIM_PKGVAR"] = _var
os.environ["YUZIP_TEMP_JOURNAL"] = os.path.join(_var, "tempfiles.journal")
os.environ["YUZIP_VAULT"] = os.path.join(_var, "passwords.json")
os.environ["YUZIP_PARALLEL_FILE"] = os.path.join(_var, "parallel.json")
import server as server

# ACL mock 环境。
os.environ["YUZIP_DEV_NO_ACL"] = "1"
os.environ.setdefault("TRIM_API_TOKEN", "__keep__")

PASS = []
def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print("PASS", name)
    else:
        raise AssertionError("%s: %s" % (name, detail))

class FakeHandler:
    """提供 do_POST 需要的最小接口，捕获响应。"""
    def __init__(self, path, data, uid="1000"):
        self.path = path
        self._data = data
        self._uid_val = uid
        self.code = None
        self.body = None
        self.headers = {"Content-Length": str(len(json.dumps(data).encode()))}
        self.rfile = _FakeRFile(json.dumps(data).encode())
        self.wfile = _FakeWFile()

    def _path(self):
        return self.path

    def _uid(self):
        return self._uid_val

    def send_response(self, code):
        self.code = code

    def send_header(self, k, v):
        pass

    def end_headers(self):
        pass

    def log_message(self, *a):
        pass

    def response_json(self):
        return json.loads(self.wfile.buf.decode("utf-8"))

class _FakeRFile:
    def __init__(self, b):
        self.b = b
        self.pos = 0
    def read(self, n):
        out = self.b[self.pos:self.pos + n]
        self.pos += len(out)
        return out

class _FakeWFile:
    def __init__(self):
        self.buf = b""
    def write(self, b):
        self.buf += b

@contextmanager
def no_worker():
    """拦截 submit_job，避免真的起线程跑解压；记录调用。"""
    calls = []
    orig = server.submit_job
    server.submit_job = lambda jid, fn, params: calls.append((jid, fn, params))
    try:
        yield calls
    finally:
        server.submit_job = orig

def post(path, data, uid="1000"):
    h = FakeHandler(path, data, uid)
    server.Handler.do_POST(h)
    return h

def new_pending_job(params, uid="1000", kind="/api/extract", title="t"):
    jid = server.new_job(kind, title, uid, params)
    with server.JOBS_LOCK:
        j = server.JOBS[jid]
        j["done"] = True
        j["finished"] = __import__("time").time()
        j["queued"] = False
        j["needConfirm"] = True
        j["error"] = "解压后体积超过 64 GiB，是否继续？"
    return jid

def new_waiting_password(params, uid="1000", kind="/api/extract", title="t"):
    jid = server.new_job(kind, title, uid, params)
    with server.JOBS_LOCK:
        j = server.JOBS[jid]
        j["done"] = True
        j["finished"] = __import__("time").time()
        j["queued"] = False
        j["needPassword"] = True
        j["error"] = "密码错误或压缩包已损坏，请检查密码后重试"
    return jid

# 1) cancel：标记终态
jid = new_pending_job({"path": "/vol1/a.zip"})
h = post("/api/resolve-confirm", {"id": jid, "action": "cancel"})
check("cancel returns ok", h.code == 200 and h.response_json().get("action") == "cancelled", h.wfile.buf)
with server.JOBS_LOCK:
    j = server.JOBS[jid]
check("cancel sets confirmResolved", j.get("confirmResolved") == "cancelled")
check("cancel sets cancelled/done/needConfirm", j["cancelled"] and j["done"] and not j["needConfirm"])
v = server.job_view(jid, "1000")
check("job_view exposes confirmResolved", v.get("confirmResolved") == "cancelled")
# 重复处理应被拒。
h2 = post("/api/resolve-confirm", {"id": jid, "action": "continued"})
check("already-resolved rejected", h2.code == 400, h2.response_json())

# 2) continue：带 sizeConfirmed，路由正确
jid2 = new_pending_job({"path": "/vol1/b.zip", "fmt": "zip"}, kind="/api/extract", title="b")
with no_worker() as calls:
    h = post("/api/resolve-confirm", {"id": jid2, "action": "continued"})
    check("continue returns ok", h.code == 200 and h.response_json().get("action") == "continued", h.response_json())
    new_id = h.response_json().get("id")
    check("continue returns new id", new_id and new_id != jid2)
    check("submit_job called once", len(calls) == 1)
    called_jid, called_fn, called_params = calls[0]
    check("new job id matches submit", called_jid == new_id)
    check("route fn is do_extract", called_fn is server.do_extract, called_fn)
    check("sizeConfirmed injected", called_params.get("sizeConfirmed") is True, called_params)
    check("uid injected", str(called_params.get("uid")) == "1000", called_params)
    check("original params preserved", called_params.get("path") == "/vol1/b.zip", called_params)
with server.JOBS_LOCK:
    j2 = server.JOBS[jid2]
check("old job confirmResolved=continued", j2.get("confirmResolved") == "continued")
check("old job needConfirm cleared", not j2["needConfirm"])
check("new job params stored", server.JOBS[new_id].get("params", {}).get("sizeConfirmed") is True)

# 3) continue 路由 archive
jid3 = new_pending_job({"path": "/vol1/c.7z", "fmt": "7z"}, kind="/api/archive", title="c")
with no_worker() as calls:
    h = post("/api/resolve-confirm", {"id": jid3, "action": "continued"})
    check("archive continue ok", h.code == 200)
    check("archive routes to do_archive", calls[0][1] is server.do_archive, calls[0][1])

# 4) 非待确认/不存在 id 被拒
jid4 = server.new_job("/api/extract", "normal", "1000", {"path": "/vol1/n.zip"})
h = post("/api/resolve-confirm", {"id": jid4, "action": "continued"})
check("non-pending job rejected", h.code == 400, h.response_json())
h = post("/api/resolve-confirm", {"id": "nonexistent", "action": "continued"})
check("unknown id rejected", h.code == 400)

# 5) uid 隔离
jid5 = new_pending_job({"path": "/vol1/d.zip"}, uid="2000")
h = post("/api/resolve-confirm", {"id": jid5, "action": "cancel"}, uid="1000")
check("cross-uid rejected", h.code == 400, h.response_json())
with server.JOBS_LOCK:
    check("cross-uid job untouched", not server.JOBS[jid5].get("confirmResolved"))

# 6) 前后端 action 契约
# 抓取 app.js 的 resolveSizeConfirm 实参：曾把 "cancelled" 当继续解压。
import re as _re
_appjs = os.path.join(HERE, os.pardir, "src", "app.js")
with open(_appjs, "r", encoding="utf-8") as _f:
    _app_src = _f.read()
_sent_actions = set(_re.findall(r"resolveSizeConfirm\([^,]+,\s*'([^']+)'\)", _app_src))
check("app.js sends 'continued'", "continued" in _sent_actions, _sent_actions)
check("app.js sends 'cancelled'", "cancelled" in _sent_actions, _sent_actions)

# 前端"取消"字面量须走取消分支，不重新入队。
jid6 = new_pending_job({"path": "/vol1/e.zip"})
with no_worker() as calls6:
    h = post("/api/resolve-confirm", {"id": jid6, "action": "cancelled"})
    check("frontend 'cancelled' returns ok", h.code == 200, h.response_json())
    check("frontend 'cancelled' means cancel (action field)",
          h.response_json().get("action") == "cancelled", h.response_json())
    check("frontend 'cancelled' does NOT resubmit job", len(calls6) == 0, calls6)
with server.JOBS_LOCK:
    j6 = server.JOBS[jid6]
check("frontend 'cancelled' marks cancelled/done",
      j6.get("confirmResolved") == "cancelled" and j6.get("cancelled") and j6.get("done"),
      dict(j6))

# 7) retry-password：按任务 id 取回服务端参数，新密码只交给新任务
jid7 = new_waiting_password(
    {"path": "/vol1/locked.zip", "password": "wrong", "passwordEncoding": "utf-8",
     "sizeConfirmed": True, "paths": ["/vol1/a.zip", "/vol1/b.zip"], "fmt": "zip"},
    kind="/api/extract", title="locked")
view7 = server.job_view(jid7, "1000")
check("job_view exposes path for password prompt", view7.get("path") == "/vol1/locked.zip", view7)
check("job_view hides job password", "password" not in view7 and "params" not in view7, view7)
with no_worker() as calls7:
    h = post("/api/retry-password", {
        "id": jid7, "password": "right-secret", "passwordEncoding": "gbk"})
    check("retry-password returns ok", h.code == 200 and h.response_json().get("ok") is True,
          h.response_json())
    new7 = h.response_json().get("id")
    check("retry-password returns new id/path",
          new7 and new7 != jid7 and h.response_json().get("path") == "/vol1/locked.zip",
          h.response_json())
    check("retry-password submits once", len(calls7) == 1)
    _jid, _fn, _params = calls7[0]
    check("retry-password routes to do_extract", _jid == new7 and _fn is server.do_extract)
    check("retry-password injects new password", _params.get("password") == "right-secret", _params)
    check("retry-password injects password encoding",
          _params.get("passwordEncoding") == "gbk", _params)
    check("retry-password keeps sizeConfirmed and path",
          _params.get("sizeConfirmed") is True and _params.get("path") == "/vol1/locked.zip", _params)
    check("retry-password drops batch paths", "paths" not in _params, _params)
    check("retry-password injects uid int", _params.get("uid") == 1000, _params)
with server.JOBS_LOCK:
    check("retry-password removes old job", jid7 not in server.JOBS)
    stored = server.JOBS.get(new7, {}).get("params", {})
check("retry-password seals stored password",
      stored.get("password") != "right-secret" and stored.get("_sealedPassword") is True, stored)
with no_worker() as calls_again:
    h = post("/api/retry-password", {"id": jid7, "password": "x"})
    check("retry-password old id rejected", h.code == 400 and len(calls_again) == 0,
          h.response_json())

# 8) retry-password archive 路由
jid8 = new_waiting_password({"path": "/vol1/locked.7z", "password": "wrong"},
                            kind="/api/archive", title="locked7z")
with no_worker() as calls8:
    h = post("/api/retry-password", {"id": jid8, "password": "right"})
    check("archive retry ok", h.code == 200 and len(calls8) == 1, h.response_json())
    check("archive retry routes to do_archive", calls8[0][1] is server.do_archive, calls8[0][1])

# 9) retry-password 状态与权限校验
jid9 = new_waiting_password({"path": "/vol1/x.zip", "password": "wrong"}, uid="2000")
h = post("/api/retry-password", {"id": jid9, "password": "right"}, uid="1000")
check("retry-password cross-uid rejected", h.code == 400, h.response_json())
with server.JOBS_LOCK:
    check("retry-password cross-uid job untouched", jid9 in server.JOBS
          and not server.JOBS[jid9].get("passwordRetried"))
jid10 = server.new_job("/api/extract", "running", "1000", {"path": "/vol1/y.zip"})
h = post("/api/retry-password", {"id": jid10, "password": "x"})
check("retry-password non-done rejected", h.code == 400, h.response_json())
jid11 = new_waiting_password({"path": "/vol1/z.zip", "password": "wrong"})
with server.JOBS_LOCK:
    server.JOBS[jid11]["cancelled"] = True
h = post("/api/retry-password", {"id": jid11, "password": "x"})
check("retry-password cancelled rejected", h.code == 400, h.response_json())
h = post("/api/retry-password", {"id": jid9, "password": ""}, uid="2000")
check("retry-password empty password rejected", h.code == 400, h.response_json())
jid12 = new_waiting_password({"path": "/vol1/u.zip", "password": "wrong"},
                             kind="/api/list", title="unsupported")
with no_worker() as calls12:
    h = post("/api/retry-password", {"id": jid12, "password": "x"})
    check("retry-password unsupported kind rejected", h.code == 400 and len(calls12) == 0,
          h.response_json())
with server.JOBS_LOCK:
    check("retry-password unsupported kind releases claim",
          not server.JOBS[jid12].get("passwordRetried"))

# 10) 前端契约：重新输入密码不再依赖本会话 jobParams，按钮和自动弹框都按任务字段触发
_tasks_src = open(os.path.join(HERE, os.pardir, "src", "app_modules", "10-tasks.js"),
                  "r", encoding="utf-8").read()
check("task retry button condition", "if (j.done && j.needPassword && !j.ok)" in _tasks_src)
check("task auto prompt calls retry-password",
      "/api/retry-password" in _tasks_src and "submitRetryPassword(j.id, pwd, encoding)" in _tasks_src)
check("frontend sends task path contract", "j.path || ''" in _tasks_src)
_sync = _tasks_src[_tasks_src.index("if (j.done && !seenJobs.has(j.id))"):
                  _tasks_src.index("firstTaskSync = false;")]
check("first sync still prompts pending password",
      _sync.index("if (j.needPassword && !j.ok)") < _sync.index("firstTaskSync && !jobParams.has(j.id)"))
check("first sync still prompts pending confirm",
      _sync.index("if (j.needConfirm && !j.ok)") < _sync.index("firstTaskSync && !jobParams.has(j.id)"))
_tasks_src = None

print("\n%d checks passed" % len(PASS))
