"""飞牛下载联动回归。模拟下载器接口，使用真实队列和解压器，不访问 NAS。"""
import json
import os
from pathlib import Path
import subprocess
import tarfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import zipfile

import testlib

ROOT = Path(testlib.make_root("yuzip-download-"))
testlib.isolate(str(ROOT / "var"), str(Path(__file__).resolve().parents[1] / "src"))
os.environ.update(YUZIP_DEV_NO_ACL="1", TRIM_API_TOKEN="")
import server
from yuzip_server import acl, downloads as dl, download_sources as api, jobs

testlib.require_7z(server)
testlib.allow_test_root(server, ROOT)


class DownloadTest(unittest.TestCase):
    def setUp(self):
        self.uid = str(1000 + len(list(ROOT.glob("user*"))))
        self.folder = ROOT / ("user" + self.uid)
        self.source = self.folder / "input"
        self.output = self.folder / "out"
        self.sub = self.source / "sub"
        self.sub.mkdir(parents=True)
        self.output.mkdir()
        self.rows = []
        self.cloud = []
        self.files = None
        self.info = {}
        self.cli = patch.object(api, "fncli", side_effect=self.request)
        self.cli.start()
        self.addCleanup(self.cli.stop)
        self.action("connect", code="fake-test")

    def request(self, uid, *args):
        self.assertEqual(self.uid, uid)
        if args[0] == "login":
            return {"uid": int(uid), "token_persisted": True, "refresh_token_persisted": True}
        if args == ("download", "ls"):
            return {"tasks": self.rows}
        if args[:2] == ("download", "info"):
            return self.info[int(args[2])]
        if args[:2] == ("download", "files"):
            if self.files is not None:
                return self.files
            row = next(r for r in self.rows if str(r["id"]) == args[2])
            return [dict(name=row["name"], size=row["total_size"], priority=1)]
        if args == ("baidu-netdisk", "status"):
            return {"authorized": True}
        if args[:3] == ("baidu-netdisk", "task", "info"):
            return {"list": []}
        if args[0] == "baidu-netdisk":
            self.assertEqual(args[1:7], ("task", "list", "--transfer", "download", "--state", "completed"))
            return {"list": self.cloud}
        if args != ("logout",):
            raise AssertionError(args)

    def action(self, action, **args):
        return dl.download_action(self.uid, dict(action=action, **args))

    def add(self, provider="fnos", recursive=False, dest=""):
        return self.action("save", source=str(self.source), dest=str(dest), provider=provider,
                           recursive=recursive)["rules"][-1]["id"]

    def archive(self, folder, name="test.zip"):
        path = folder / name
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("sample.txt", "test")
        return path

    def report(self, path, **extra):
        completed = extra.pop("completion_date", 1710100000)
        row = dict(id=len(self.rows)+1, save_dir=str(path.parent),
                   name=path.name, total_size=path.stat().st_size)
        row.update(extra)
        self.rows.append(row)
        self.info[row["id"]] = dict(completion_date=completed, save_path=str(path))

    def test_in_place_and_recursion(self):
        server.update_settings({"deleteOriginal": True}, self.uid)
        self.report(self.archive(self.source, "old.zip"))
        rid = self.add(recursive=True)
        path = self.archive(self.sub)
        self.report(path)
        self.action("check", id=rid)
        for _ in range(200):
            pending = jobs.list_jobs(self.uid)
            if pending and pending[0]["done"]:
                break
            time.sleep(.05)
        self.assertEqual(len(pending), 1)
        self.assertTrue(pending[0]["ok"], pending[0])
        self.assertEqual((self.sub / "test/sample.txt").read_text(), "test")
        self.assertTrue(path.exists())
        self.assertFalse((self.source / "old").exists())
        self.assertFalse(dl.download_action("2000", {"action":"list"})["rules"])
        self.assertNotIn("seen", self.action("list")["rules"][0])
        self.assertNotIn("fake-test", Path(dl._download_store(self.uid)).read_text())

    def test_completed_only_no_scan(self):
        rid = self.add()
        path = self.archive(self.source)
        self.report(path, state="pausedDL", completion_date=0)
        self.report(path, state="downloading", completion_date=0)
        self.report(path, state="failed", completion_date=0)
        self.report(path, error_code=7)
        self.report(path, total_size=5)
        self.report(self.archive(self.sub))
        other = self.folder / "input2"
        other.mkdir()
        self.report(self.archive(other))
        self.report(path, name="../input/test.zip")
        self.report(path, uid=999)
        self.archive(self.source, "unreported.zip")
        with patch.object(os, "listdir", side_effect=AssertionError("禁止扫描")), patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            self.info[1]["completion_date"] = 1710100000
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_fnos_unverified_state_never_submits(self):
        rid = self.add()
        path = self.archive(self.source)
        for state in ("finished", "pausedUP", "complete", "uploading", "stalledUP", 4):
            self.report(path, state=state, type="aria2", completion_date=None)
            self.rows[-1]["completion_date"] = 12345  # 摘要不得代替详情
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            self.info[1]["completion_date"] = 1710100000
            self.info[1]["save_path"] = str(self.source)
            self.assertIn("完整 NAS", self.action("check", id=rid)["rules"][0]["error"])
            submit.assert_not_called()
            self.info[1]["save_path"] = str(path)
            self.action("check", id=rid)
            submit.assert_called_once()

    def test_baidu_no_directory_guessing_or_path_precedence(self):
        rid = self.add("baidu", True)
        path = self.archive(self.source)
        other = self.archive(self.sub)
        row = dict(id=17, status=5, name=path.name, size=path.stat().st_size, savePath=str(self.source))
        self.cloud.append(row)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            row.update(savePath=str(path), targetPath=str(other))
            self.action("check", id=rid)
            submit.assert_not_called()
            row.update(targetPath=str(path))
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_diagnostics_redacted_and_side_effect_free(self):
        self.add("baidu")
        self.add()
        path = self.archive(self.source, "private-file.zip")
        self.report(path)
        row = dict(id="private-id", status=5, name=path.name, savePath=str(self.source),
                   size=path.stat().st_size, currentSize=0, uid="private-user",
                   url="private-url", token="private-token")
        before = Path(dl._download_store(self.uid)).read_bytes()
        with patch.object(jobs, "submit_job") as submit, patch.object(dl, "verify_download") as verify:
            with patch.object(api, "fncli", side_effect=[{"authorized":True}, {"list":[row]},
                                                         {"list":[dict(row, savePath=str(path))]}]):
                a = self.action("diagnose", provider="baidu")["report"]
            b = self.action("diagnose", provider="fnos")["report"]
            self.assertIn("末段与 name 不同", a)
            self.assertIn("末段与 name 一致", a)
            self.assertIn("currentSize 与 size 不同", a)
            self.assertIn("completion_date 为正整数", b)
            self.assertNotIn("private-", a+b)
            self.assertNotIn(str(self.source), a+b)
            submit.assert_not_called()
            verify.assert_not_called()
        self.assertEqual(before, Path(dl._download_store(self.uid)).read_bytes())

    def test_baidu_and_dedup(self):
        rid = self.add("baidu", True, self.output)
        path = self.archive(self.sub)
        size = path.stat().st_size
        for i, status in enumerate([0, 1, 3, 4, 6, 5]):
            self.cloud.append(dict(id=str(i+1), name=path.name, savePath=str(path), size=size,
                                   currentSize=size-1 if status == 5 else size, status=status))
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()  # status=5，进度字段滞后，实际文件大小和内容均正确。
            self.cloud[-1].update(currentSize=size)
            self.action("check", id=rid)
            self.cloud.reverse()
            self.action("check", id=rid)
            self.cloud.append(dict(self.cloud[0], id="duplicate"))
            self.action("check", id=rid)
            submit.assert_called_once()
            params = submit.call_args.args[2]
            self.assertEqual(params["dest"], str(self.output))
            self.assertTrue(params["autoRename"] and params["options"]["keepOriginal"])
            self.assertFalse(params["overwrite"])

    def test_baidu_cloud_account_does_not_replace_gateway_user(self):
        rid = self.add("baidu")
        path = self.archive(self.source)
        row = dict(id=7, uid="cloud-id", status="5", name=path.name, savePath=str(path),
                   size=path.stat().st_size, currentSize=path.stat().st_size)
        self.cloud.append(row)
        with patch.object(acl, "acl_denied", wraps=acl.acl_denied) as check, patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            check.assert_any_call(str(path), self.uid)
            self.assertEqual(submit.call_args.args[2]["uid"], int(self.uid))
            self.cloud.append(dict(row, id=8, nasUid=999))
            self.assertIn("NAS 用户不符", self.action("check", id=rid)["rules"][0]["summary"])
            submit.assert_called_once()
        with patch.object(acl, "acl_denied", return_value=True) as denied, patch.object(jobs, "submit_job") as submit:
            self.cloud.append(dict(row, id=9))
            self.action("check", id=rid)
            denied.assert_called_once_with(str(path), self.uid)
            submit.assert_not_called()

    def test_baidu_probe_raw_and_filtered_counts(self):
        rows = [dict(id=5, status=5, uid="cloud-identifier", name="secret.zip"), dict(id=5, status=5),
                dict(id=6, status=6), dict(id=7, status=5, failCode=23), dict(id=8, status=5, currentSize=4, size=8),
                dict(id=9), dict(status=5)]
        with patch.object(api, "fncli", side_effect=[{"authorized":True}, {"list":rows}]):
            result = self.action("probe", provider="baidu")
        self.assertEqual(result["probeCount"], 7)
        self.assertIn("确认完成 2 条", result["probeSummary"])
        for reason in ("重复任务", "非完成状态", "任务报告错误", "缺少状态", "缺少有效任务 ID"):
            self.assertIn(reason, result["probeSummary"])
        self.assertNotIn("secret.zip", str(result))
        self.assertNotIn("cloud-identifier", str(result))
        with patch.object(api, "fncli", side_effect=[{"authorized":True}, {"list":[]}]):
            self.assertIn("接口返回 0 条", self.action("probe", provider="baidu")["probeSummary"])

    def test_ambiguous_envelopes_do_not_count_as_completed_downloads(self):
        with patch.object(api, "fncli", return_value={"stats": {}}):
            self.assertIn("仅返回统计信息", self.action("probe", provider="fnos")["probeSummary"])
        for body in ({"code": 200, "list": []}, {"data": {"errno": 1, "list": []}},
                     {"records": [{"id": 1, "status": 5}]}):
            with patch.object(api, "fncli", return_value=body), self.assertRaises(ValueError):
                api.completed_tasks(self.uid, "baidu")

    def test_baidu_partial_pages_and_inconsistent_total(self):
        first = {"list":[{"id":1, "status":5}], "total":2}
        second = {"list":[{"id":2, "status":5}], "total":2}
        with patch.object(api, "fncli", side_effect=[first, second]) as calls:
            self.assertEqual(len(api.completed_tasks(self.uid, "baidu")), 2)
            self.assertEqual(calls.call_args.args[-3], "2")
        for pages in ([first, first], [first, {"list":[], "total":2}], [{"list":[], "total":2}]):
            with patch.object(api, "fncli", side_effect=pages), self.assertRaisesRegex(ValueError, "未更新"):
                api.completed_tasks(self.uid, "baidu")

    def test_baidu_migration_ignores_recovered_history(self):
        rid = self.add("baidu")
        state = dl._load_downloads(self.uid)
        del state["rules"][0]["baiduVersion"]
        dl._save_downloads(self.uid, state)
        old = self.archive(self.source, "old.zip")
        row = dict(id=1, status=5, uid=888888, name=old.name, size=old.stat().st_size, savePath=str(old))
        self.cloud.append(row)
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertIn("升级后已同步 1 条", rule["last"])
            submit.assert_not_called()
            new = self.archive(self.source, "new.zip")
            self.cloud.append(dict(row, id=2, name=new.name, size=new.stat().st_size, savePath=str(new)))
            self.action("check", id=rid)
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(new))

    def test_baidu_pending_file_and_size_recovery(self):
        rid = self.add("baidu")
        path = self.archive(self.source)
        content = path.read_bytes()
        path.unlink()
        self.cloud.append(dict(id="12", name=path.name, status=5, size=len(content), currentSize=0,
                               savePath=str(path)))
        with patch.object(jobs, "submit_job") as submit:
            first = self.action("check", id=rid)["rules"][0]
            self.assertIn("重试", first["error"])
            path.write_bytes(content[:-1])
            self.assertIn("大小不符", self.action("check", id=rid)["rules"][0]["error"])
            submit.assert_not_called()
            path.write_bytes(content)
            self.assertFalse(self.action("check", id=rid)["rules"][0]["error"])
            self.action("check", id=rid)
            submit.assert_called_once()

    def test_rule_settings_and_edit_preserve_pending(self):
        data = dict(source=str(self.source), provider="fnos", followGlobal=False, deleteOriginal=True,
                    options={"defaultThreads":"2", "defaultPolicy":"skip", "autoPassword":True,
                             "recursiveExtract":True, "recursiveLimit":27, "detectHiddenArchives":True})
        rid = self.action("save", **data)["rules"][0]["id"]
        self.report(self.archive(self.source))
        self.action("save", id=rid, dest=str(self.output), **data)
        server.update_settings({"defaultThreads":"8", "recursiveLimit":1}, self.uid)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            jid, _, params = submit.call_args.args
            prefs = dl.core.JOBS[jid]["_settings_snapshot"]
            self.assertEqual(params["threads"], 2)
            self.assertEqual(params["dest"], str(self.output))
            self.assertFalse(params["autoRename"] or params["overwrite"] or params["options"]["keepOriginal"])
            self.assertTrue(prefs["autoPassword"] and prefs["detectHiddenArchives"] and prefs["recursiveExtract"])
            self.assertEqual(prefs["recursiveLimit"], 27)
            self.action("pause", id=rid)
            self.assertFalse(self.action("save", id=rid, **data)["rules"][0]["enabled"])
            self.action("resume", id=rid)
            self.action("save", id=rid, provider="fnos", source=str(self.source), followGlobal=True)
            server.update_settings({"defaultThreads":"4", "defaultPolicy":"overwrite","deleteOriginal":True}, self.uid)
            self.report(self.archive(self.source, "other.zip"))
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 2)
            jid, _, params = submit.call_args.args
            self.assertEqual(params["threads"], 4)
            self.assertTrue(params["overwrite"] and params["options"]["keepOriginal"])
            self.assertEqual(dl.core.JOBS[jid]["_settings_snapshot"]["recursiveLimit"],1)

    def test_save_validation_is_fresh_and_not_bypassed(self):
        data = dict(source=str(self.source), provider="fnos", dest=str(self.output))
        def allowed(path, uid, mode="read", *, fresh=False):
            self.assertTrue(fresh)
            return path != str(self.source) or mode == "read"
        with patch.object(acl, "check_acl", side_effect=allowed):
            self.assertTrue(self.action("validate", **data)["verified"])
            with self.assertRaisesRegex(ValueError,"监控目录不可写"):
                self.action("save", **data, deleteOriginal=True)
            with self.assertRaisesRegex(ValueError,"原地解压"):
                self.add()
        with patch.object(acl, "_within_authorized", return_value=False):
            with self.assertRaisesRegex(ValueError, "未获得目录授权"):
                self.action("save", **data)
        with patch.object(acl, "check_acl", return_value=False):
            with self.assertRaisesRegex(ValueError,"输出目录不可写"):
                self.action("validate", field="dest", dest=str(self.output))
            with self.assertRaisesRegex(ValueError,"监控目录不可读"):
                self.action("save", **data)
        for bad in (dict(options={"deleteOriginal":True}), dict(options={"recursiveDepth":9}),
                    dict(options={"defaultPolicy":"other"}), dict(followGlobal="false"), dict(deleteOriginal=1)):
            with self.assertRaises(ValueError):
                self.action("save", **data, **bad)
        self.assertFalse(self.action("list")["rules"])

    def test_encrypted_baidu_with_independent_vault(self):
        server.update_settings({"autoPassword": False}, self.uid)
        rule = self.action("save", provider="baidu", source=str(self.source), dest=str(self.output),
                           followGlobal=False, options={"autoPassword": True, "passwordOrder": "saved"})["rules"][0]
        (self.source / "item").write_bytes(b"test")
        path = self.source / "locked.7z"
        subprocess.run([server.SEVENZ, "a", "-psecret", "-mhe=on", str(path), "item"], cwd=self.source,
                       check=True, stdout=subprocess.DEVNULL)
        self.cloud.append(dict(id=12, name=path.name, savePath=str(path), status=5,
                               size=path.stat().st_size, currentSize=0))
        with patch.object(dl.settings._yz_vault, "vault_list",
                          return_value=[{"password": "bad"}, {"password": "secret"}]):
            self.action("check", id=rule["id"])
            for _ in range(200):
                pending = jobs.list_jobs(self.uid)
                if pending and pending[0]["done"]:
                    break
                time.sleep(.05)
        self.assertTrue(pending and pending[0]["ok"], pending)
        self.assertEqual((self.output / "locked" / "item").read_bytes(), b"test")
        self.assertTrue(path.exists())
        self.assertNotIn("secret", Path(dl._download_store(self.uid)).read_text())

    def test_submit_failure_is_retriable(self):
        rid = self.add()
        self.report(self.archive(self.source))
        with patch.object(jobs, "submit_job", side_effect=RuntimeError("暂时失败")):
            self.assertIn("暂时失败", self.action("check", id=rid)["rules"][0]["error"])
        self.assertFalse(jobs.list_jobs(self.uid))
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            self.action("check", id=rid)
            submit.assert_called_once()

    def test_delete_original_and_nested_success(self):
        rid = self.action("save", provider="baidu", source=str(self.source), deleteOriginal=True,
                          options={"recursiveExtract":True,"cleanupNested":True})["rules"][0]["id"]
        nested = self.archive(self.folder,"inner.zip")
        path = self.source / "outer.zip"
        with zipfile.ZipFile(path,"w") as z:
            z.write(nested, "inner.zip")
        self.cloud.append(dict(id=31, status=5, name=path.name, savePath=str(path),
                               size=path.stat().st_size, currentSize=0))
        with patch.object(acl, "may_remove_original", return_value=False):
            self.assertIn("原包写入", self.action("check", id=rid)["rules"][0]["error"])
            self.assertEqual(jobs.list_jobs(self.uid), [])
        self.action("check", id=rid)
        for _ in range(200):
            pending = jobs.list_jobs(self.uid)
            if pending and pending[0]["done"]:
                break
            time.sleep(.05)
        self.assertTrue(pending[0]["ok"],pending)
        self.assertFalse(path.exists())
        self.assertFalse((self.source/"outer"/"inner.zip").exists())
        self.assertEqual((self.source/"outer"/"inner"/"sample.txt").read_text(),"test")

    def test_delete_revoked_after_queue_and_history_safe(self):
        self.report(self.archive(self.source, "old.zip"))
        rid = self.action("save", provider="fnos", source=str(self.source), deleteOriginal=True,
                          options={"defaultPolicy":"overwrite"})["rules"][0]["id"]
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            self.action("history", id=rid)
            self.action("history", id=rid)
            submit.assert_called_once()
            params = submit.call_args.args[2]
            self.assertTrue(params["options"]["keepOriginal"] and params["autoRename"])
            self.assertFalse(params["overwrite"])
            path = self.archive(self.source)
            self.report(path)
            self.action("check", id=rid)
            jid, _, params = submit.call_args.args
            with patch.object(acl, "may_remove_original", return_value=False):
                with self.assertRaisesRegex(ValueError, "删除"):
                    server.do_extract(dl.core.JOBS[jid], params)
            self.assertTrue(path.exists())

    def test_pause_resume_and_failure(self):
        rid = self.add(recursive=True)
        with self.assertRaises(ValueError):
            self.action("save", source=str(self.sub), provider="fnos")
        self.action("pause", id=rid)
        self.report(self.archive(self.source))
        self.action("resume", id=rid)
        self.report(self.archive(self.source, "new.zip"))
        with patch.object(api, "fncli", side_effect=ValueError("断线")):
            self.assertIn("断线", self.action("check", id=rid)["rules"][0]["error"])
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
        self.assertEqual(self.action("remove", id=rid)["rules"], [])

    def test_bt_files_and_recheck(self):
        rid = self.add(recursive=True)
        path = self.archive(self.sub)
        self.report(path, type="qbt", save_dir=str(self.source), state="pausedUP")
        self.files = [dict(name=str(path), size=path.stat().st_size, priority=0)]
        self.info[1]["save_path"] = str(self.source)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            self.files.append(dict(self.files[0], priority=1))
            self.rows[0]["id"] = 2
            self.info[2] = self.info[1]
            self.action("check", id=rid)
            submit.assert_called_once()
            params = submit.call_args.args[2]
            path.rename(path.with_suffix(".old"))
            self.archive(self.sub)
            with self.assertRaisesRegex(ValueError, "变化"):
                server.do_extract({}, params)

    def test_acl_and_links(self):
        rid = self.add()
        path = self.archive(self.source)
        symlink = self.source / "link.zip"
        symlink.symlink_to(path)
        bad = self.source / "tail.zip"
        bad.write_bytes(path.read_bytes()[:-5])
        self.report(symlink)
        self.report(bad)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            self.report(path)
            with patch.object(acl, "acl_denied", return_value=True):
                self.action("check", id=rid)
            submit.assert_not_called()

    def test_wrong_user(self):
        with patch.object(api, "fncli", return_value={"uid": "999", "token_persisted": True,
                                                     "refresh_token_persisted": True}):
            with self.assertRaises(ValueError):
                self.action("connect", code="dummy")
        self.assertFalse(self.action("list")["connected"])

    def test_download_scopes_only(self):
        prefix = "http://127.0.0.1:5666/signin?client_id=test&code_challenge=abc%2Btest&"
        scopes = "trim.user.all+trim.download.all+trim.file.read+trim.baidu_netdisk.all+trim.docker.all"
        response = dict(authorization_pending=True, authorization_url=prefix + "scope=" + scopes)
        with patch.object(api, "fncli", return_value=response):
            url = self.action("authorize")["url"]
            self.assertTrue(url.startswith("/signin?client_id=test&code_challenge=abc%2Btest&"))
            self.assertEqual(parse_qs(urlsplit(url).query)["scope"], ["trim.download.all trim.baidu_netdisk.all"])
            for query in ("", "scope=trim.user.all", "scope=" + scopes + "&%73cope=trim.file.write"):
                response["authorization_url"] = prefix + query
                with self.assertRaises(ValueError):
                    self.action("authorize")

    def test_legacy_session_requires_new_consent(self):
        rid = self.add()
        state = dl._load_downloads(self.uid)
        del state["providerErrors"]
        state["baiduOnly"] = False
        dl._save_downloads(self.uid, state)
        with patch.object(api, "fncli", side_effect=AssertionError("不能使用旧授权")):
            legacy = self.action("list")
            self.assertFalse(legacy["connected"])
            self.assertIn("旧", legacy["loginError"])
            with self.assertRaisesRegex(ValueError, "连接"):
                self.action("check", id=rid)
        self.assertEqual(self.action("connect", code="new")["rules"][0]["id"], rid)

    def test_download_only_without_user_scope(self):
        rid = self.add()
        login = dict(token_persisted=True, refresh_token_persisted=True)
        with patch.object(api, "fncli", side_effect=[login, {"tasks":[]}, {"authorized": True}, ValueError(api.BAIDU_ROUTE)]):
            state = self.action("connect", code="download-only")
        self.assertTrue(state["connected"])
        self.assertEqual(list(state["providerErrors"]), ["baidu"])
        path = self.archive(self.source)
        self.report(path)
        with patch.object(acl, "acl_denied", return_value=True) as denied, patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            denied.assert_called_once_with(str(path), self.uid)
            submit.assert_not_called()
        with patch.object(api, "fncli", side_effect=[{"authorized": True}, {"list": []}]):
            self.assertFalse(self.action("probe", provider="baidu")["providerErrors"])

    def test_both_without_user_scope(self):
        login = dict(uid=None, token_persisted=True, refresh_token_persisted=True)
        with patch.object(api, "fncli", side_effect=[login, {"tasks":[]}, {"authorized":True}, {"list":[]}]) as calls:
            state = self.action("connect", code="both")
            self.assertTrue(state["connected"])
            self.assertFalse(state["providerErrors"])
            self.assertEqual([c.args[1] for c in calls.call_args_list], ["login", "download", "baidu-netdisk", "baidu-netdisk"])

    def test_baidu_only_and_reconnect(self):
        rid = self.add("baidu", True)
        other = self.add()
        login = dict(uid=None, token_persisted=True, refresh_token_persisted=True)
        def limited(uid, *args):
            if args[0] == "login":
                return login
            if args[0] == "download":
                raise ValueError("下载中心未授权")
            self.assertEqual(args[0], "baidu-netdisk")
            return self.request(uid, *args)
        path = self.archive(self.sub)
        self.cloud.append(dict(id="1", status=5, name=path.name, savePath=str(path), size=path.stat().st_size))
        with patch.object(api, "fncli", side_effect=limited), patch.object(jobs, "submit_job") as submit:
            state = self.action("connect", code="limited")
            self.assertEqual(list(state["providerErrors"]), ["fnos"])
            self.assertIn("下载中心", self.action("check", id=other)["rules"][1]["error"])
            with self.assertRaisesRegex(ValueError, "下载中心"):
                self.action("probe", provider="fnos")
            self.action("check", id=rid)
            self.action("check", id=rid)
            submit.assert_called_once()
        self.assertFalse(self.action("connect", code="full")["providerErrors"])

    def test_empty_download_center_with_baidu_denied(self):
        login = dict(uid=None, token_persisted=True, refresh_token_persisted=True)
        for empty in ({"stats": {}}, {"body": {"stats": {"dl_speed": 0}}},
                      {"data": {"rsp": {"code": 200, "body": {"tasks": []}}}}):
            with patch.object(api, "fncli", side_effect=[login, empty, {"authorized": True}, ValueError(api.BAIDU_ROUTE)]):
                view = self.action("connect", code="new")
                self.assertTrue(view["connected"])
                self.assertEqual(list(view["providerErrors"]), ["baidu"])
        with patch.object(api, "fncli", return_value={"stats": {}}):
            rid = self.add()
        self.report(self.archive(self.source))
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()

    def test_fnos_envelopes_and_incomplete_snapshots(self):
        self.report(self.archive(self.source))
        raw = json.dumps({"tasks": self.rows}, ensure_ascii=False)
        block = {"data": raw, "total_size": len(raw.encode()), "offset": 0}
        for response in ({"data": {"block": block}}, {"data": {"body": raw}},
                         {"rsp": {"code": 200, "body": {"tasks": self.rows}}}):
            with patch.object(api, "fncli", return_value=response):
                self.assertEqual(api._fnos_tasks(self.uid), self.rows)
        rid = self.add()
        before = Path(dl._download_store(self.uid)).read_bytes()
        for malformed in ({}, {"tasks": None}, {"block": dict(block, offset=1)}, {"block": dict(block, total_size=1)},
                          {"code": 403, "body": {}}, {"result": "fail", "data": {"stats": {}}},
                          {"body": {"errors": ["secret"]}}, {"secret": "private"}, {"tasks": ["secret"]},
                          {"tasks": {"1": {"id": 2}}}, {"stats": {}, "error_code": 403},
                          {"tasks": [{"name": "secret"}]}, None):
            with patch.object(api, "fncli", return_value=malformed):
                error = self.action("check", id=rid)["rules"][0]["error"]
                self.assertTrue(error)
                self.assertNotIn("secret", error)
                self.assertEqual(before, Path(dl._download_store(self.uid)).read_bytes())

    def test_rejected_routes_keep_session_for_retry(self):
        login = dict(uid=None, token_persisted=True, refresh_token_persisted=True)
        replies = [login, {"unexpected": 1}, {"authorized":True}, ValueError(api.BAIDU_ROUTE)]
        with patch.object(api, "fncli", side_effect=replies) as calls:
            self.action("connect", code="limited")
            self.assertEqual(calls.call_count, 4)
        view = self.action("list")
        self.assertFalse(view["connected"])
        self.assertTrue(view["sessionSaved"])
        self.assertIn("403", view["providerErrors"]["baidu"])
        self.assertIn("格式", view["providerErrors"]["fnos"])
        with self.assertRaises(ValueError):
            self.add()
        recovered = self.action("probe", provider="fnos")
        self.assertTrue(recovered["connected"])
        self.assertEqual(list(recovered["providerErrors"]), ["baidu"])
        self.assertFalse(self.action("disconnect")["sessionSaved"])

    def test_baidu_route_diagnostics(self):
        for status, hint in ((ValueError(api.BAIDU_ROUTE), "均返回 403"), ({"authorized": True}, "fileTask/list"),
                             ({"authorized": False}, "重新登录")):
            with patch.object(api, "fncli", side_effect=[status, ValueError(api.BAIDU_ROUTE)]):
                with self.assertRaisesRegex(ValueError, hint):
                    self.action("probe", provider="baidu")
        with patch.object(api, "fncli", side_effect=[ValueError(api.BAIDU_ROUTE), {"list":[]}]):
            self.assertEqual(self.action("probe", provider="baidu")["probeCount"], 0)

    def test_probe_does_not_consume_tasks(self):
        rid = self.add("baidu")
        before = Path(dl._download_store(self.uid)).read_bytes()
        with patch.object(api, "fncli", side_effect=[{"authorized": True}, {"list": [{"id":1, "status":5}]}]):
            self.assertEqual(self.action("probe", provider="baidu")["probeCount"], 1)
        for reply in ({"authorized": False}, {"code": 2000}, {"errno": -6}):
            with patch.object(api, "fncli", side_effect=[reply, {"list":[]}]), self.assertRaisesRegex(ValueError, "重新登录"):
                self.action("probe", provider="baidu")
        self.assertEqual(before, Path(dl._download_store(self.uid)).read_bytes())
        self.assertEqual(rid, self.action("list")["rules"][0]["id"])

    def test_expired_snapshot_and_recovery(self):
        rid = self.add("baidu")
        rev = self.action("list")["revision"]
        self.assertIsNone(dl.download_snapshot(int(self.uid), rev))
        with patch.object(api, "fncli", return_value={"code":401}):
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
        bad = dl.download_snapshot(self.uid, rev)
        self.assertEqual(bad["rules"][0]["error"], api.BAIDU_LOGIN)
        self.assertIsNone(dl.download_snapshot("900001", rev))
        self.action("check", id=rid)
        self.assertFalse(dl.download_snapshot(self.uid, bad["revision"])["rules"][0]["error"])

    def test_cli_messages_are_sanitized(self):
        for msg, hint in [(b"refresh failed: HTTP 401 Unauthorized", "飞牛授权失效"),
                          (b"gateway denied the Baidu Netdisk route", "403"),
                          (b"Baidu Netdisk is not authorized", "百度账号"),
                          (b"saved session is required", "重新授权"),
                          (b"HTTP 502", "502"), (b"unknown error", "5666")]:
            error = api._cli_failure("baidu-netdisk", msg + b" secret-token")
            self.assertIn(hint, error)
            self.assertNotIn("secret-token", error)

    def test_folder_task_children(self):
        rid = self.add("baidu", True)
        path = self.archive(self.sub)
        size = path.stat().st_size
        self.cloud.append(dict(id="folder", status=5, count=2, currentSize=0, size=123, uid=55555))
        def mock(uid, *args):
            if args[:3] == ("baidu-netdisk", "task", "info"):
                self.assertEqual(args[3], "folder")
                return {"list": [dict(name=path.name, savePath=str(path), size=size,
                                      currentSize=size, status=state, uid=55555, isDir="0") for state in (5, 6)]}
            return self.request(uid, *args)
        with patch.object(api, "fncli", side_effect=mock), patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_baidu_incomplete_children_do_not_block_valid_files(self):
        rid = self.add("baidu", True)
        self.cloud.append(dict(id=32, status=5, isDir=True, count=2))
        paths = [self.archive(self.sub, n) for n in ("a.zip", "b.zip")]
        children = [dict(name=p.name, savePath=str(p), size=p.stat().st_size,
                         currentSize=0, status=5) for p in paths]
        children[0]["size"] = 0

        def mock(uid, *args):
            if args[:3] == ("baidu-netdisk", "task", "info"):
                return {"list": children}
            return self.request(uid, *args)

        with patch.object(api, "fncli", side_effect=mock), patch.object(jobs, "submit_job") as submit:
            self.assertIn("重试", self.action("check", id=rid)["rules"][0]["error"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(paths[1]))
            children[0]["size"] = paths[0].stat().st_size
            self.assertFalse(self.action("check", id=rid)["rules"][0]["error"])
            self.assertEqual(submit.call_count, 2)
            self.assertEqual(submit.call_args.args[2]["path"], str(paths[0]))

    def test_baidu_single_missing_size_uses_completed_details(self):
        rid = self.add("baidu")
        path = self.archive(self.source)
        row = dict(id=77, name=path.name, status=5, size=0, savePath=str(path))
        self.cloud.append(row)
        with patch.object(api, "fncli", side_effect=[{"list": [row]}, {"list": [
                dict(row, size=path.stat().st_size, currentSize=0)]}]) as cli, patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            self.assertEqual(cli.call_args.args[1:5], ("baidu-netdisk", "task", "info", "77"))
            submit.assert_called_once()

    def test_shared_snapshot_and_retry(self):
        self.add()
        self.add(dest=self.output, provider="baidu")
        self.action("save", provider="fnos", source=str(self.sub))
        self.report(self.archive(self.source))
        self.report(self.archive(self.sub))
        with patch.object(api, "fncli", side_effect=self.request) as calls, patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            self.assertEqual(calls.call_count, 6)  # 两次列表，各两次 info 与 files
            self.assertEqual(submit.call_count, 2)
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            self.assertEqual(submit.call_count, 2)

    def test_tar_and_invalid_exe(self):
        rid = self.add()
        path = self.source / "example.tar"
        text = self.source / "sample.txt"
        text.write_text("test")
        with tarfile.open(path, "w") as tf:
            tf.add(text, arcname="sample.txt")
        self.report(path)
        exe = self.source / "setup.exe"
        exe.write_bytes(b"MZ" + bytes(64))
        self.report(exe)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_7z(self):
        (self.source / "item").write_bytes(b"test")
        path = self.source / "test.7z"
        subprocess.run([server.SEVENZ, "a", str(path), "item"], cwd=self.source, check=True,
                       stdout=subprocess.DEVNULL)
        self.assertTrue(dl.verify_download(str(path), str(self.output), self.uid))


if __name__ == "__main__":
    unittest.main(verbosity=2)
