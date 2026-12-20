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
from yuzip_server import acl, downloads as dl, download_sources as api, http_server, jobs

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
        self.task_files = {}
        self.baidu_details = {}
        self.baidu_running = {}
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
            raise AssertionError("不应调用下载中心 info 接口: %r" % (args,))
        if args[:2] == ("download", "files"):
            key = str(args[2])
            if key not in self.task_files:
                raise AssertionError("未预期的下载中心文件明细调用: %r" % (args,))
            return self.task_files[key]
        if args == ("baidu-netdisk", "status"):
            raise AssertionError("检测/检查不应调用百度账号状态接口")
        if args[:3] == ("baidu-netdisk", "task", "info"):
            key = str(args[3])
            page = int(args[args.index("--page") + 1])
            state = args[args.index("--state") + 1]
            if state == "running":
                rows = self.baidu_running.get(key, [])
                return {"list": rows if page == 1 else [], "total": len(rows)}
            if state != "completed":
                raise AssertionError("百度任务明细状态无效: %r" % (args,))
            entry = self.baidu_details.get(key)
            if entry is None:
                raise AssertionError("未预期的百度任务明细调用: %r" % (args,))
            if isinstance(entry, dict):
                total = entry.get("total", sum(len(v) for k, v in entry.items() if isinstance(k, int)))
                return {"list": entry.get(page, []), "total": total}
            return {"list": entry if page == 1 else [], "total": len(entry)}
        if args[0] == "baidu-netdisk":
            self.assertEqual(args[1:7], ("task", "list", "--transfer", "download", "--state", "completed"))
            return {"list": self.cloud}
        if args != ("logout",):
            raise AssertionError(args)

    def action(self, action, **args):
        return dl.download_action(self.uid, dict(action=action, **args))

    def add(self, provider="fnos", recursive=False, dest="", source=None, providers=None):
        return self.action("save", source=str(self.source if source is None else source), dest=str(dest),
                           providers=providers or [provider], recursive=recursive)["rules"][-1]["id"]

    def archive(self, folder, name="test.zip"):
        path = folder / name
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("sample.txt", "test")
        return path

    def report(self, path, **extra):
        completion = extra.pop("completion_time", extra.pop("completion_date", 1710100000))
        row = dict(id=len(self.rows)+1, save_dir=str(path.parent).rstrip("/") + "/",
                   name=path.name, size=path.stat().st_size, total_size=path.stat().st_size,
                   state="complete", error_code=0, error_message="",
                   addition_time=1710000000 + len(self.rows), completion_time=completion)
        row.update(extra)
        self.rows.append(row)
        return row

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
        bad_rows = [
            self.report(path, state="pausedDL"),
            self.report(path, state="downloading", completion_time=1710100000),
            self.report(path, state="failed"),
            self.report(path, completion_time=0),
            self.report(path, completion_time=None),
            self.report(path, error_code=7),
            self.report(path, error_message="下载失败"),
            self.report(path, size=5),
            self.report(path, save_dir="relative/dir"),
            self.report(path, save_dir=""),
            self.report(path, name="../input/test.zip"),
            self.report(path, uid=999),
        ]
        self.report(self.archive(self.sub))
        other = self.folder / "input2"
        other.mkdir()
        self.report(self.archive(other))
        self.archive(self.source, "unreported.zip")
        with patch.object(os, "listdir", side_effect=AssertionError("禁止扫描")), \
                patch.object(api, "fncli", side_effect=self.request) as calls, \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertIn("未提交", rule["last"])
            self.assertEqual({c.args[1:3] for c in calls.call_args_list if c.args[1] == "download"}, {("download", "ls")})
            # 大小不符、保存目录缺失/不规范、无效文件名这些异常记录不阻塞后续检查，最多自动重试。
            self.assertIn("无效路径段", rule["last"])

    def test_fnos_completion_fields_and_summary_path(self):
        rid = self.add()
        path = self.archive(self.source)
        # 非完成状态不提交；即使带正整数完成时间也不能在 downloading 状态入队。
        for state in ("finished", "waiting", "downloading", "pausedDL", "stalledDL", "removed", 4):
            self.report(path, state=state)
        # 已完成状态但缺少正整数完成时间不提交。
        self.report(path, state="uploading", completion_time=0)
        self.report(path, state="complete", completion_time=0)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            # 修正为真实完成记录后仅按列表保存目录/文件名/大小入队，不调用 info/files。
            row = self.rows[0]
            row.update(state="complete", completion_time=1710100000)
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))
            # 任务记录缺少保存目录时给出明确错误，补齐后重试成功。
            bad = self.report(self.archive(self.source, "second.zip"), save_dir="")
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 1)
            bad["save_dir"] = str(self.source)
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 2)

    def test_baidu_path_from_target_dir_or_conflict(self):
        rid = self.add("baidu", True)
        path = self.archive(self.source)
        other = self.archive(self.sub)
        row = dict(id=17, status=5, name=path.name, size=path.stat().st_size)
        self.cloud.append(row)
        with patch.object(jobs, "submit_job") as submit:
            # 列表行没有路径字段时不猜测、不扫描，也不额外查询任务明细。
            self.action("check", id=rid)
            submit.assert_not_called()
            # 真实接口格式：name + targetPath 保存目录拼出唯一路径。
            row.update(targetPath=str(self.source))
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))
            submit.reset_mock()
            # 两个路径字段指向不同文件时拒绝处理。
            with self.assertRaisesRegex(ValueError, "唯一"):
                list(api.completed_files(self.uid, "baidu", dict(row, savePath=str(other / path.name))))

    def test_probe_report_redacted_and_side_effect_free(self):
        self.add("baidu")
        path = self.archive(self.source, "private-file.zip")
        self.report(path)
        row = dict(id="private-id", status=5, name=path.name, savePath=str(path),
                   size=path.stat().st_size, currentSize=0, uid="private-user",
                   url="private-url", token="private-token")
        before = Path(dl._download_store(self.uid)).read_bytes()
        with patch.object(jobs, "submit_job") as submit, patch.object(dl, "verify_download") as verify, \
                patch.object(acl, "directory_roots", return_value=[str(self.source)]), \
                patch.object(acl, "acl_denied", return_value=False):
            with patch.object(api, "fncli", return_value={"list": [row]}) as calls:
                result = self.action("probe", provider="baidu")
            self.assertEqual(calls.call_count, 1)
            report = result["probeReport"]
            self.assertIn("完成列表：共 1 条（已完成 1 条）", report)
            self.assertIn("可读取压缩包 1 个；无读取权限 0 个；文件已不存在 0 个；无法处理 0 个", report)
            self.assertNotIn("尚未核对路径和文件", result["probeSummary"])
            for debug_word in ("name", "targetPath", "savePath", "size", "status=", "failCode", "处理条件"):
                self.assertNotIn(debug_word, report)
            self.assertNotIn("private-", report + result["probeSummary"])
            self.assertNotIn(str(self.source), report + result["probeSummary"])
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

    def test_baidu_downloaded_folder_uses_per_file_details(self):
        rid = self.add("baidu", True, self.output)
        folder = self.source / "资料文件夹"
        sub = folder / "子目录"
        sub.mkdir(parents=True)
        a = self.archive(folder, "a.zip")
        b = self.archive(sub, "b.zip")
        hidden = folder / "改名.bin"
        hidden.write_bytes(a.read_bytes())
        note = folder / "说明.txt"
        note.write_text("非压缩包")
        dot = folder / ".隐藏.zip"
        dot.write_bytes(a.read_bytes())
        unlisted = self.archive(folder, "未登记.zip")
        self.cloud.append(dict(id="folder-1", isDir=True, status=5, name=folder.name,
                               targetPath=str(self.source), size=99999, currentSize=99999))
        self.baidu_details["folder-1"] = [
            dict(id=1, isDir=False, status="5", name=a.name, savePath=str(a), size=a.stat().st_size),
            dict(id=2, isDir=False, status="5", name=b.name, savePath=str(b), size=b.stat().st_size),
            dict(id=3, isDir=False, status="5", name=hidden.name, savePath=str(hidden), size=hidden.stat().st_size),
            dict(id=4, isDir=False, status="5", name=note.name, savePath=str(note), size=note.stat().st_size),
            dict(id=5, isDir=False, status="5", name=dot.name, savePath=str(dot), size=dot.stat().st_size),
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submitted = sorted(call.args[2]["path"] for call in submit.call_args_list)
            self.assertEqual(submitted, sorted([str(a), str(b), str(hidden)]))
            for call in submit.call_args_list:
                params = call.args[2]
                self.assertEqual(params["dest"], str(self.output))
                self.assertEqual(params["_downloadSize"], Path(params["path"]).stat().st_size)
            self.assertTrue(unlisted.exists())
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 3)

    def test_baidu_folder_incomplete_child_waits(self):
        rid = self.add("baidu", True, self.output)
        folder = self.source / "未完成资料"
        folder.mkdir()
        a = self.archive(folder, "a.zip")
        b = self.archive(folder, "b.zip")
        self.cloud.append(dict(id="folder-2", isDir=True, status=5, name=folder.name,
                               targetPath=str(self.source), size=2, currentSize=2))
        self.baidu_details["folder-2"] = [
            dict(id=1, isDir=False, status="5", name=a.name, savePath=str(a), size=a.stat().st_size),
            dict(id=2, isDir=False, status="3", name=b.name, savePath=str(b), size=b.stat().st_size),
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertIn("未完成", (rule.get("last") or "") + (rule.get("error") or ""))

    def test_baidu_folder_details_paginate(self):
        rid = self.add("baidu", True, self.output)
        folder = self.source / "多文件资料"
        folder.mkdir()
        files = [self.archive(folder, "part%d.zip" % i) for i in range(3)]
        row = dict(id="folder-3", isDir=True, status=5, name=folder.name,
                   targetPath=str(self.source), size=3, currentSize=3)
        self.cloud.append(row)
        self.baidu_details["folder-3"] = {
            1: [dict(id=i + 1, isDir=False, status="5", name=p.name, savePath=str(p), size=p.stat().st_size)
                for i, p in enumerate(files[:2])],
            2: [dict(id=3, isDir=False, status="5", name=files[2].name, savePath=str(files[2]),
                     size=files[2].stat().st_size)],
            "total": 3,
        }
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submitted = sorted(call.args[2]["path"] for call in submit.call_args_list)
            self.assertEqual(submitted, sorted(str(p) for p in files))

    def test_baidu_folder_submits_completed_children_incrementally(self):
        rid = self.add("baidu", True, self.output)
        folder = self.source / "增量资料"
        folder.mkdir()
        a = self.archive(folder, "a.zip")
        b = self.archive(folder, "b.zip")
        self.cloud.append(dict(id="folder-4", isDir=True, status=5, name=folder.name,
                               targetPath=str(self.source), size=2, currentSize=0))
        da = dict(id=1, isDir=False, status="5", name=a.name, savePath=str(a), size=a.stat().st_size)
        db = dict(id=2, isDir=False, status="5", name=b.name, savePath=str(b), size=b.stat().st_size)
        self.baidu_details["folder-4"] = [da]
        self.baidu_running["folder-4"] = [dict(id=2, isDir=True, name=folder.name,
                                               savePath=str(folder), status=3)]
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            self.assertEqual([call.args[2]["path"] for call in submit.call_args_list], [str(a)])
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 1)
            self.baidu_details["folder-4"] = [da, db]
            self.action("check", id=rid)
            self.assertEqual(sorted(call.args[2]["path"] for call in submit.call_args_list),
                             sorted([str(a), str(b)]))
            submit.reset_mock()
            self.baidu_running.pop("folder-4")
            self.action("check", id=rid)
            submit.assert_not_called()
            self.action("check", id=rid)
            submit.assert_not_called()

    def test_fnos_bt_folder_uses_per_file_details(self):
        rid = self.add("fnos", True, self.output)
        folder = self.source / "BT资料"
        sub = folder / "子目录"
        sub.mkdir(parents=True)
        a = self.archive(folder, "a.zip")
        b = self.archive(sub, "b.zip")
        video = folder / "video.mp4"
        video.write_bytes(b"not an archive")
        skipped = self.archive(folder, "跳过.zip")
        self.archive(folder, "未登记.zip")
        row = dict(id=len(self.rows) + 1, type="qbt", save_dir=str(self.source).rstrip("/") + "/",
                   name=folder.name, size=99999, total_size=99999,
                   state="complete", error_code=0, error_message="",
                   addition_time=1710000000, completion_time=1710100000)
        self.rows.append(row)
        self.task_files[str(row["id"])] = [
            dict(name="/a.zip", size=a.stat().st_size, progress=1, priority=1),
            dict(name="/子目录/b.zip", size=b.stat().st_size, progress=1, priority=1),
            dict(name="/video.mp4", size=video.stat().st_size, progress=1, priority=1),
            dict(name="/跳过.zip", size=skipped.stat().st_size, progress=0, priority=0),
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submitted = sorted(call.args[2]["path"] for call in submit.call_args_list)
            self.assertEqual(submitted, sorted([str(a), str(b)]))
            for call in submit.call_args_list:
                params = call.args[2]
                self.assertEqual(params["dest"], str(self.output))
                self.assertEqual(params["_downloadSize"], Path(params["path"]).stat().st_size)
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 2)

    def test_fnos_bt_single_file_uses_per_file_details(self):
        rid = self.add("fnos", True, self.output)
        path = self.archive(self.source, "single.zip")
        row = self.report(path, type="qbt", state="seeding", total_size=path.stat().st_size)
        self.task_files[str(row["id"])] = [
            dict(name="single.zip", size=path.stat().st_size, progress=1, priority=1),
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_fnos_bt_folder_incomplete_file_waits(self):
        rid = self.add("fnos", True, self.output)
        folder = self.source / "BT未完成"
        folder.mkdir()
        a = self.archive(folder, "a.zip")
        b = self.archive(folder, "b.zip")
        row = dict(id=len(self.rows) + 1, type="qbt", save_dir=str(self.source).rstrip("/") + "/",
                   name=folder.name, size=99999, total_size=99999,
                   state="complete", error_code=0, error_message="",
                   addition_time=1710000000, completion_time=1710100000)
        self.rows.append(row)
        self.task_files[str(row["id"])] = [
            dict(name="/a.zip", size=a.stat().st_size, progress=1, priority=1),
            dict(name="/b.zip", size=b.stat().st_size, progress=0.5, priority=1),
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertIn("未完成", (rule.get("last") or "") + (rule.get("error") or ""))

    def test_manual_check_overwrites_old_result_when_no_new_records(self):
        rid = self.add("fnos", True, self.output)
        folder = self.source / "BT多文件"
        folder.mkdir()
        archives = [self.archive(folder, name) for name in ("a.zip", "b.zip", "c.zip")]
        row = dict(id=len(self.rows) + 1, type="qbt", save_dir=str(self.source).rstrip("/") + "/",
                   name=folder.name, size=99999, total_size=99999,
                   state="complete", error_code=0, error_message="",
                   addition_time=1710000000, completion_time=1710100000)
        self.rows.append(row)
        self.task_files[str(row["id"])] = [
            dict(name="/" + path.name, size=path.stat().st_size, progress=1, priority=1)
            for path in archives
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertEqual(submit.call_count, 3)
            self.assertEqual(rule["last"], "本次检查 1 条完成记录，提交 3 个压缩包")
            rule = self.action("check", id=rid)["rules"][0]
            self.assertEqual(submit.call_count, 3)
            self.assertEqual(rule["last"], "本次检查没有新的完成记录")
            self.assertFalse(rule.get("error"), rule)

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
        with patch.object(api, "fncli", side_effect=[{"list":rows}]) as calls:
            result = self.action("probe", provider="baidu")
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(result["probeCount"], 7)
        self.assertIn("确认完成 2 条", result["probeSummary"])
        for reason in ("重复任务", "非完成状态", "任务报告错误", "缺少状态", "缺少有效任务 ID"):
            self.assertIn(reason, result["probeSummary"])
        report = result["probeReport"]
        self.assertIn("完成列表：共 7 条（已完成 5 条、其中异常 1 条、其他状态 2 条）", report)
        for debug_word in ("name", "targetPath", "savePath", "size", "status=", "failCode", "处理条件"):
            self.assertNotIn(debug_word, report)
        self.assertNotIn("secret.zip", str(result))
        self.assertNotIn("cloud-identifier", str(result))
        with patch.object(api, "fncli", side_effect=[{"list":[]}]) as calls:
            empty = self.action("probe", provider="baidu")["probeSummary"]
            self.assertIn("接口返回 0 条", empty)
            self.assertNotIn("未按目录筛选", empty)
            self.assertEqual(calls.call_count, 1)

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
        rule = state["rules"][0]
        # 旧版单下载器记录：无 providers/born/monitors，baiduVersion 缺失表示旧实验版升级。
        rule["provider"] = "baidu"
        rule.pop("providers")
        rule.pop("born")
        state.pop("version")
        state.pop("monitors")
        rule["seen"] = []
        rule["pending"] = {}
        dl._write_downloads(self.uid, state)
        old = self.archive(self.source, "old.zip")
        row = dict(id=1, status=5, uid=888888, name=old.name, size=old.stat().st_size, savePath=str(old))
        self.cloud.append(row)
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertIn("升级后已同步 1 条", rule["last"])
            self.assertEqual(rule["providers"], ["baidu"])
            self.assertNotIn("seen", rule)
            self.assertEqual(dl._load_downloads(self.uid)["version"], 3)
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
            rule = self.action("check", id=rid)["rules"][0]
            self.assertIn("无读写权限的下载", rule["last"])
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
            preview = self.action("history", id=rid)["history"]
            submit.assert_not_called()
            self.assertTrue(preview["token"])
            self.assertEqual([c["path"] for c in preview["candidates"]], [str(self.source / "old.zip")])
            self.assertTrue(any("飞牛下载中心 · 发现 1 个可添加的压缩包" in line for line in preview["lines"]))
            self.assertIn("按当前监控策略处理（独立设置；原包解压成功后删除；同名文件覆盖；BT 做种：解压并保留原包）",
                          preview["lines"][-1])
            self.assertFalse(any("文件核对" in line or "任务列表" in line or "state=" in line
                                 for line in preview["lines"]))
            result = self.action("history_add", id=rid, token=preview["token"],
                                 ids=[c["id"] for c in preview["candidates"]])
            self.assertEqual((result["added"], result["already"]), (1, 0))
            submit.assert_called_once()
            params = submit.call_args.args[2]
            self.assertFalse(params["options"]["keepOriginal"])
            self.assertFalse(params["autoRename"])
            self.assertTrue(params["overwrite"])
            again = self.action("history", id=rid)["history"]
            self.assertEqual(again["candidates"], [])
            self.assertEqual(again["token"], "")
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

    def test_startup_baseline_records_history_without_submit(self):
        rid = self.add(recursive=True)
        down = self.archive(self.source, "down.zip")
        self.report(down)
        dl._DOWNLOAD_BASELINE_ONCE.add((self.uid, "fnos"))
        with patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_not_called()
        self.assertNotIn((self.uid, "fnos"), dl._DOWNLOAD_BASELINE_ONCE)
        rule = self.action("list")["rules"][0]
        self.assertIn("启动后登记 1 条新增完成记录为历史", rule["last"])
        self.assertIn("补查历史", rule["last"])
        preview = self.action("history", id=rid)["history"]
        self.assertEqual([c["path"] for c in preview["candidates"]], [str(down)])
        after = self.archive(self.source, "after.zip")
        self.report(after)
        with patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(after))
        self.assertNotIn("启动后登记", self.action("list")["rules"][0]["last"])

    def test_startup_baseline_survives_provider_error(self):
        rid = self.add("fnos", True, self.output)
        path = self.archive(self.source, "down.zip")
        self.report(path)
        dl._DOWNLOAD_BASELINE_ONCE.add((self.uid, "fnos"))
        with patch.object(api, "fncli", side_effect=ValueError("飞牛会话缺失或授权失效")), \
                patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_not_called()
        self.assertIn((self.uid, "fnos"), dl._DOWNLOAD_BASELINE_ONCE)
        with patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_not_called()
        self.assertNotIn((self.uid, "fnos"), dl._DOWNLOAD_BASELINE_ONCE)
        preview = self.action("history", id=rid)["history"]
        self.assertEqual([c["path"] for c in preview["candidates"]], [str(path)])

    def test_fnos_summary_retry_and_file_change_recheck(self):
        rid = self.add(recursive=True)
        path = self.archive(self.sub)
        row = self.report(path, save_dir=str(self.source))  # 与文件名组成错误路径，文件不存在先待重试
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            row["save_dir"] = str(self.sub)
            self.action("check", id=rid)
            submit.assert_called_once()
            params = submit.call_args.args[2]
            self.assertEqual(params["path"], str(path))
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
        with patch.object(api, "fncli", side_effect=[login, {"tasks":[]}, ValueError(api.BAIDU_ROUTE), {"authorized": True}]):
            state = self.action("connect", code="download-only")
        self.assertTrue(state["connected"])
        self.assertEqual(list(state["providerErrors"]), ["baidu"])
        path = self.archive(self.source)
        self.report(path)
        with patch.object(acl, "acl_denied", return_value=True) as denied, patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            denied.assert_called_once_with(str(path), self.uid)
            submit.assert_not_called()
        with patch.object(api, "fncli", side_effect=[{"list": []}]):
            self.assertFalse(self.action("probe", provider="baidu")["providerErrors"])

    def test_both_without_user_scope(self):
        login = dict(uid=None, token_persisted=True, refresh_token_persisted=True)
        with patch.object(api, "fncli", side_effect=[login, {"tasks":[]}, {"list":[]}]) as calls:
            state = self.action("connect", code="both")
            self.assertTrue(state["connected"])
            self.assertFalse(state["providerErrors"])
            self.assertEqual([c.args[1] for c in calls.call_args_list], ["login", "download", "baidu-netdisk"])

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
        replies = [login, {"unexpected": 1}, ValueError(api.BAIDU_ROUTE), {"authorized":True}]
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
        # 列表成功时不查询账号状态（省去约 0.5 秒）；列表被网关 403 拒绝时才补查状态区分原因。
        with patch.object(api, "fncli", side_effect=[{"list":[]}]) as calls:
            self.assertEqual(self.action("probe", provider="baidu")["probeCount"], 0)
            self.assertEqual(calls.call_count, 1)
        for status, hint in ((ValueError(api.BAIDU_ROUTE), "均返回 403"), ({"authorized": True}, "fileTask/list"),
                             ({"authorized": False}, "重新登录")):
            with patch.object(api, "fncli", side_effect=[ValueError(api.BAIDU_ROUTE), status]) as calls:
                with self.assertRaisesRegex(ValueError, hint):
                    self.action("probe", provider="baidu")
                self.assertEqual(calls.call_count, 2)

    def test_probe_does_not_consume_tasks(self):
        rid = self.add("baidu")
        before = Path(dl._download_store(self.uid)).read_bytes()
        with patch.object(api, "fncli", side_effect=[{"list": [{"id":1, "status":5}]}]) as calls:
            self.assertEqual(self.action("probe", provider="baidu")["probeCount"], 1)
            self.assertEqual(calls.call_count, 1)
        for reply in ({"code": 2000}, {"errno": -6}):
            with patch.object(api, "fncli", side_effect=[reply]), self.assertRaisesRegex(ValueError, "重新登录"):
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
        self.assertEqual(bad["rules"][0]["error"], "百度网盘 · " + api.BAIDU_LOGIN)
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

    def test_baidu_row_without_archive_name_is_ignored(self):
        rid = self.add("baidu", True)
        self.cloud.append(dict(id="folder", status=5, count=2, currentSize=0, size=123, uid=55555))
        with patch.object(api, "fncli", side_effect=[{"list": self.cloud}]) as calls, \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertFalse(rule["error"])
            self.assertEqual(calls.call_count, 1)
            self.assertEqual(calls.call_args.args[1:3], ("baidu-netdisk", "task"))

    def test_baidu_missing_size_retries_without_info_request(self):
        rid = self.add("baidu")
        path = self.archive(self.source)
        row = dict(id=77, name=path.name, status=5, size=0, targetPath=str(self.source))
        self.cloud.append(row)
        with patch.object(api, "fncli", side_effect=lambda *a: {"list": self.cloud}) as cli, \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertIn("重试", rule["error"])
            submit.assert_not_called()
            self.assertEqual(cli.call_count, 1)
            row["size"] = path.stat().st_size
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule["error"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))
            self.assertEqual(cli.call_count, 2)

    def test_baidu_target_dir_with_name_builds_path(self):
        rid = self.add("baidu")
        path = self.archive(self.source)
        row = dict(id=78, name=path.name, status=5, size=path.stat().st_size,
                   currentSize=0, targetPath=str(self.source))
        self.cloud.append(row)
        with patch.object(api, "fncli", side_effect=[{"list": self.cloud}]), \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule["error"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_baidu_probe_reads_all_pages(self):
        rows = [dict(id=str(i), status=5, name="f%d.zip" % i, targetPath="/vol1/1000/a",
                     size=10, createdAt=i) for i in range(1, 61)]
        def mock(uid, *args):
            page = int(args[args.index("--page") + 1])
            return {"list": rows[(page - 1) * 50: page * 50]}
        with patch.object(api, "fncli", side_effect=mock) as calls:
            result = self.action("probe", provider="baidu")
            self.assertEqual(result["probeCount"], 60)
            self.assertEqual(calls.call_count, 2)
            self.assertNotIn("仅读取首页", result["probeSummary"])

    def test_shared_snapshot_and_retry(self):
        self.add()
        self.add(dest=self.output, provider="baidu")
        self.action("save", provider="fnos", source=str(self.sub))
        self.report(self.archive(self.source))
        self.report(self.archive(self.sub))
        with patch.object(api, "fncli", side_effect=self.request) as calls, patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            # 每个下载器一次列表，不再调用 info/files；下载中心任务直接用列表完成字段和保存目录。
            self.assertEqual(calls.call_count, 2)
            self.assertEqual(sorted(c.args[1:3] for c in calls.call_args_list),
                             [("baidu-netdisk", "task"), ("download", "ls")])
            self.assertEqual(submit.call_count, 2)
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            self.assertEqual(submit.call_count, 2)
            self.assertEqual(calls.call_count, 4)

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

    def test_rule_multi_provider_shared_snapshot(self):
        rid = self.action("save", source=str(self.source), dest=str(self.output),
                          providers=["fnos", "baidu"], recursive=True)["rules"][0]["id"]
        fnos_path = self.archive(self.source, "fnos.zip")
        baidu_path = self.archive(self.source, "baidu.zip")
        self.report(fnos_path)
        self.cloud.append(dict(id="m1", status=5, name=baidu_path.name, savePath=str(baidu_path),
                               size=baidu_path.stat().st_size, currentSize=0))
        calls = []
        def counted(uid, *args):
            calls.append(args)
            return self.request(uid, *args)
        with patch.object(api, "fncli", side_effect=counted), patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertEqual(rule["providers"], ["fnos", "baidu"])
            self.assertFalse(rule["error"])
            self.assertIn("飞牛下载中心 · 任务列表", rule["summary"])
            self.assertIn("百度网盘 · 完成列表", rule["summary"])
            self.assertIn("\n", rule["summary"])
            self.assertEqual(submit.call_count, 2)
            self.assertEqual(sorted(call.args[2]["path"] for call in submit.call_args_list),
                             sorted([str(fnos_path), str(baidu_path)]))
            list_calls = [c for c in calls if c[:2] == ("download", "ls")]
            info_calls = [c for c in calls if c[:2] == ("download", "info")]
            files_calls = [c for c in calls if c[:2] == ("download", "files")]
            baidu_calls = [c for c in calls if c[0] == "baidu-netdisk" and c[1:3] == ("task", "list")]
            self.assertEqual((len(list_calls), len(info_calls), len(files_calls), len(baidu_calls)), (1, 0, 0, 1))
            calls.clear()
            submit.reset_mock()
            self.action("check", id=rid)
            submit.assert_not_called()
            self.assertEqual(sum(1 for c in calls if c[:2] == ("download", "ls")), 1)
            self.assertEqual(sum(1 for c in calls if c[0] == "baidu-netdisk" and c[1:3] == ("task", "list")), 1)
            self.assertFalse([c for c in calls if c[:2] in (("download", "info"), ("download", "files"))])

    def test_shared_provider_results_used_by_all_rules(self):
        first = self.add()
        second = self.action("save", source=str(self.sub), providers=["fnos"], recursive=True)["rules"][-1]["id"]
        top = self.archive(self.source, "top.zip")
        nested = self.archive(self.sub, "nested.zip")
        self.report(top)
        self.report(nested)
        with patch.object(api, "fncli", side_effect=self.request) as calls, patch.object(jobs, "submit_job") as submit:
            self.action("check", id=first)
            self.assertEqual(submit.call_count, 2)
            self.assertEqual(sorted(call.args[2]["path"] for call in submit.call_args_list),
                             sorted([str(top), str(nested)]))
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "ls")]), 1)
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "info")]), 0)
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "files")]), 0)
            next_top = self.archive(self.source, "top2.zip")
            self.report(next_top)
            calls.reset_mock()
            submit.reset_mock()
            # 对任一共享监控点立即检查，都会处理订阅同一下载器的其他监控新任务。
            self.action("check", id=second)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(next_top))
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "ls")]), 1)
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "info")]), 0)
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "files")]), 0)

    def test_full_disk_permission_filtering_and_silent_skip(self):
        rid = self.action("save", source="", dest="", providers=["fnos"])["rules"][0]["id"]
        allowed = self.archive(self.source, "allowed.zip")
        denied_acl = self.archive(self.source, "denied.zip")
        restricted_dir = self.folder / "restricted"
        restricted_dir.mkdir()
        restricted = self.archive(restricted_dir, "restricted.zip")
        bad = self.source / "bad.zip"
        bad.write_bytes(b"not an archive")
        for path in (allowed, denied_acl, restricted, bad):
            self.report(path)
        def acl_denied(path, uid, mode="read"):
            return path == str(denied_acl)
        with patch.object(acl, "directory_roots", return_value=[str(self.source)]), \
                patch.object(acl, "acl_denied", side_effect=acl_denied), \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertEqual(rule["source"], "")
            self.assertTrue(rule["recursive"])
            self.assertFalse(rule["error"])
            self.assertIn("跳过 2 个无读写权限的下载", rule["last"])
            self.assertIn("跳过 1 个无法处理的下载", rule["last"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(allowed))
            self.assertEqual(dl._load_downloads(self.uid)["rules"][0]["last"], rule["last"])
            submit.reset_mock()
            self.action("check", id=rid)
            submit.assert_not_called()

    def test_full_disk_delete_original_permission_skip(self):
        rid = self.action("save", source="", dest="", providers=["fnos"], deleteOriginal=True)["rules"][0]["id"]
        locked = self.archive(self.source, "locked.zip")
        removable = self.archive(self.source, "removable.zip")
        self.report(locked)
        self.report(removable)
        with patch.object(acl, "directory_roots", return_value=[str(self.source)]), \
                patch.object(acl, "may_remove_original", side_effect=lambda path, uid: path == str(removable)), \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule["error"])
            self.assertIn("跳过 1 个无读写权限的下载", rule["last"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(removable))
            self.assertFalse(submit.call_args.args[2]["options"]["keepOriginal"])

    def test_overlap_priority_follows_manual_order(self):
        full_id = self.action("save", source="", dest="", providers=["fnos"])["rules"][-1]["id"]
        specific_id = self.action("save", source=str(self.source), dest=str(self.output),
                                  providers=["fnos"], recursive=True)["rules"][-1]["id"]
        first = self.archive(self.source, "first.zip")
        self.report(first)
        with patch.object(jobs, "submit_job") as submit:
            # 列表顺序决定优先级：后创建的规则默认靠后，先由排在前的全盘规则处理。
            self.action("check", id=full_id)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(first))
            self.assertEqual(submit.call_args.args[2]["dest"], str(self.source))
            submit.reset_mock()
            moved = self.action("move", id=specific_id, direction="up")
            self.assertEqual([r["id"] for r in moved["rules"]], [specific_id, full_id])
            self.action("move", id=specific_id, direction="up")
            second = self.archive(self.source, "second.zip")
            self.report(second)
            self.action("check", id=full_id)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(second))
            self.assertEqual(submit.call_args.args[2]["dest"], str(self.output))
            submit.reset_mock()
            self.action("pause", id=specific_id)
            third = self.archive(self.source, "third.zip")
            self.report(third)
            self.action("check", id=full_id)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(third))
            self.assertEqual(submit.call_args.args[2]["dest"], str(self.source))
            with self.assertRaisesRegex(ValueError, "移动方向"):
                self.action("move", id=specific_id, direction="left")

    def test_new_rule_baseline_shares_provider_without_swallowing(self):
        first = self.add()
        existing = self.archive(self.source, "existing.zip")
        self.report(existing)
        # 新规则保存时共享下载器结果只登记历史，不抢占既有规则尚未处理的新下载。
        second = self.action("save", source=str(self.source), dest=str(self.output), providers=["fnos"],
                             recursive=True)["rules"][-1]["id"]
        with patch.object(api, "fncli", side_effect=self.request) as calls, patch.object(jobs, "submit_job") as submit:
            self.action("check", id=second)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(existing))
            # 共享下载中心任务列表一次，不读取逐任务 info/files 明细。
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "ls")]), 1)
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "info")]), 0)
            new = self.archive(self.source, "new.zip")
            self.report(new)
            submit.reset_mock()
            calls.reset_mock()
            self.action("check", id=first)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(new))
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "ls")]), 1)
            self.assertEqual(len([c for c in calls.call_args_list if c.args[1:3] == ("download", "info")]), 0)
            state = dl._load_downloads(self.uid)
            first_rule = next(r for r in state["rules"] if r["id"] == first)
            second_rule = next(r for r in state["rules"] if r["id"] == second)
            self.assertEqual(first_rule["born"]["fnos"], second_rule["born"]["fnos"] - 1)

    def test_multi_provider_one_unavailable_still_processes_other(self):
        rid = self.action("save", source=str(self.source), dest=str(self.output),
                          providers=["fnos", "baidu"], recursive=True)["rules"][0]["id"]
        state = dl._load_downloads(self.uid)
        state["providerErrors"]["fnos"] = "下载中心未授权"
        dl._save_downloads(self.uid, state)
        path = self.archive(self.source, "cloud.zip")
        self.cloud.append(dict(id="p1", status=5, name=path.name, savePath=str(path),
                               size=path.stat().st_size))
        def flaky(uid, *args):
            if args[:2] == ("download", "ls"):
                raise ValueError("下载中心未授权")
            return self.request(uid, *args)
        with patch.object(api, "fncli", side_effect=flaky), patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))
            self.assertIn("下载中心未授权", rule["error"])
            self.assertEqual(dl._load_downloads(self.uid)["providerErrors"]["fnos"], "下载中心未授权")

    def test_legacy_seen_and_pending_migration(self):
        rid = self.add()
        done = self.archive(self.source, "done.zip")
        self.report(done)
        with patch.object(jobs, "submit_job"):
            self.action("check", id=rid)
        pending = self.archive(self.source, "pending.zip")
        self.report(pending)
        pending.unlink()
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
        state = dl._load_downloads(self.uid)
        rule = state["rules"][0]
        tasks = state["monitors"]["fnos"]["tasks"]
        seen = [key for key, entry in tasks.items() if entry[1] == 1]
        pending_keys = {key: 1 for key, entry in tasks.items() if entry[1] == 2}
        self.assertTrue(seen and pending_keys)
        rule["provider"] = "fnos"
        rule.pop("providers")
        rule.pop("born")
        rule["seen"] = seen
        rule["pending"] = pending_keys
        state.pop("version")
        state.pop("monitors")
        dl._write_downloads(self.uid, state)
        pending.write_bytes(done.read_bytes())
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(pending))
            migrated = dl._load_downloads(self.uid)
            self.assertEqual(migrated["version"], 3)
            self.assertNotIn("seen", migrated["rules"][0])
            self.assertNotIn("pending", migrated["rules"][0])

    def test_baidu_known_page_early_stop(self):
        page1 = [dict(id=str(i + 1), status=5, name="file%d.zip" % (i + 1),
                      savePath="/vol1/1000/f%d.zip" % (i + 1), size=10, createdAt=1000 + i)
                 for i in range(50)]
        page2 = [dict(id="51", status=5, name="file51.zip", savePath="/vol1/1000/f51.zip",
                      size=10, createdAt=2000)]
        def mock(uid, *args):
            self.assertEqual(args[:3], ("baidu-netdisk", "task", "list"))
            page = int(args[args.index("--page") + 1])
            return {"list": page1 if page == 1 else page2, "total": 0, "statusCount": {}}
        known = {api._task_key("baidu", row["id"], row["createdAt"]) for row in page1}
        with patch.object(api, "fncli", side_effect=mock) as calls:
            result = api.completed_tasks(self.uid, "baidu", known=known)
            self.assertEqual(len(result), 50)
            self.assertEqual(calls.call_count, 1)
            # 补查历史/探测不传 known，需扫描完整列表。
            result = api.completed_tasks(self.uid, "baidu")
            self.assertEqual(len(result), 51)
            self.assertEqual(calls.call_count, 3)

    def test_fnos_seeding_default_keeps_original(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          recursive=True, deleteOriginal=True)["rules"][0]["id"]
        self.assertEqual(self.action("list")["rules"][0]["seedPolicy"], "keep")
        seeding = self.archive(self.source, "seeding.zip")
        self.report(seeding, state="seeding")
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule["error"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(seeding))
            self.assertTrue(submit.call_args.args[2]["options"]["keepOriginal"])
        self.report(self.archive(self.source, "normal.zip"), state="complete")
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertFalse(submit.call_args.args[2]["options"]["keepOriginal"])

    def test_fnos_seeding_skip_and_resume_policy(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          recursive=True, seedPolicy="skip")["rules"][0]["id"]
        seeding = self.archive(self.source, "seeding.zip")
        self.report(seeding, state="uploading")
        store = Path(dl._download_store(self.uid))
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertFalse(rule["error"])
            self.assertIn("1 个做种中的任务等待做种完成后再处理", rule["last"])
            saved = store.read_bytes()
            self.action("check", id=rid)
            submit.assert_not_called()
            self.assertEqual(saved, store.read_bytes())
            self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                        recursive=True, seedPolicy="keep", id=rid)
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertTrue(submit.call_args.args[2]["options"]["keepOriginal"])

    def test_fnos_seeding_normal_policy_follows_delete(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          recursive=True, deleteOriginal=True, seedPolicy="normal")["rules"][0]["id"]
        seeding = self.archive(self.source, "seeding.zip")
        self.report(seeding, state="stalledUP")
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertFalse(submit.call_args.args[2]["options"]["keepOriginal"])

    def test_fnos_probe_report_states_and_actual_sample(self):
        good = self.report(self.archive(self.source, "good.zip"), state="complete")
        self.report(self.archive(self.source, "err.zip"), state="error", error_code=50331671,
                    error_message="download failed", size=0, completion_time=0)
        with patch.object(api, "fncli", return_value={"tasks": self.rows}), \
                patch.object(acl, "directory_roots", return_value=[str(self.source)]), \
                patch.object(acl, "acl_denied", return_value=False):
            result = self.action("probe", provider="fnos")
        report = result["probeReport"]
        self.assertIn("任务列表：共 2 条（已完成 1 条、出错 1 条）", report)
        self.assertIn("可读取压缩包 1 个", report)
        for debug_word in ("state=", "error_code", "completion_time", "save_dir", "name", "size",
                           "优先可处理压缩包", "处理条件"):
            self.assertNotIn(debug_word, report)
        self.assertNotIn("good.zip", report)

    def test_probe_audits_missing_and_permission(self):
        ok = self.archive(self.source, "ok.zip")
        missing = self.source / "gone.zip"
        denied = self.archive(self.source, "denied.zip")
        self.cloud.extend([
            dict(id=11, status=5, name=ok.name, targetPath=str(self.source), size=ok.stat().st_size),
            dict(id=12, status=5, name=missing.name, targetPath=str(self.source), size=10),
            dict(id=13, status=5, name=denied.name, targetPath=str(self.source), size=denied.stat().st_size),
        ])
        with patch.object(api, "fncli", return_value={"list": self.cloud}), \
                patch.object(acl, "directory_roots", return_value=[str(self.source)]), \
                patch.object(acl, "acl_denied", side_effect=lambda p, u, m="read": p == str(denied)):
            result = self.action("probe", provider="baidu")
        self.assertIn("可读取压缩包 1 个；无读取权限 1 个；文件已不存在 1 个；无法处理 0 个",
                      result["probeReport"])
        self.assertIn("完成列表：共 3 条（已完成 3 条）", result["probeReport"])
        self.assertNotIn("targetPath", result["probeReport"])

    def test_check_interval_shared_setting(self):
        self.assertEqual(self.action("list")["checkInterval"], 3)
        view = self.action("interval", seconds=7)
        self.assertEqual(view["checkInterval"], 7)
        self.assertEqual(dl._download_interval(dl._load_downloads(self.uid)), 7)
        supported = {k for k, v in view.items() if k not in ("serverNow",)}
        for bad in (0, 3601, "abc", True, None, 1.5):
            with self.assertRaisesRegex(ValueError, "检查间隔"):
                self.action("interval", seconds=bad)
        listed = self.action("list")
        self.assertEqual(listed["checkInterval"], 7)
        self.assertEqual({k for k in listed if k not in ("serverNow",)}, supported)
        self.assertIsInstance(listed["serverNow"], float)
        self.assertIsNone(listed["nextCheck"])
        dl._DOWNLOAD_NEXT[self.uid] = listed["serverNow"] + 7
        scheduled = self.action("list")
        self.assertAlmostEqual(scheduled["nextCheck"], dl._DOWNLOAD_NEXT[self.uid], places=3)
        snapshot = dl.download_snapshot(self.uid, "stale")
        self.assertIsInstance(snapshot["serverNow"], float)
        self.assertEqual(snapshot["nextCheck"], scheduled["nextCheck"])

    def test_stored_provider_error_auto_recovers_in_background(self):
        rid = self.add("fnos")
        path = self.archive(self.source)
        self.report(path)
        state = dl._load_downloads(self.uid)
        state["providerErrors"]["fnos"] = "飞牛网关拒绝访问（403）"
        state["connected"] = False
        dl._save_downloads(self.uid, state)
        self.assertIn(self.uid, dl._DOWNLOAD_USERS)
        with patch.object(jobs, "submit_job") as submit:
            state = dl._load_downloads(self.uid)
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_called_once()
        state = dl._load_downloads(self.uid)
        self.assertEqual(state["providerErrors"], {})
        self.assertTrue(state["connected"])
        rule = self.action("list")["rules"][0]
        self.assertFalse(rule["error"])

    def test_poll_skips_providers_without_enabled_rules(self):
        self.add("fnos")
        self.action("save", source=str(self.sub), providers=["baidu"], recursive=False)
        baidu_id = self.action("list")["rules"][1]["id"]
        self.action("pause", id=baidu_id)
        state = dl._load_downloads(self.uid)
        with patch.object(api, "fncli", side_effect=self.request) as calls:
            dl._download_check(self.uid, state, state["rules"])
        self.assertTrue(calls.call_count >= 1)
        self.assertTrue(all(c.args[1] == "download" for c in calls.call_args_list))

    def test_more_than_50_new_tasks_all_processed(self):
        rid = self.add("baidu", True, self.output)
        paths = [self.archive(self.source, "p%03d.zip" % i) for i in range(120)]
        self.cloud = [dict(id=str(i + 1), status=5, name=z.name, savePath=str(z),
                           size=z.stat().st_size, currentSize=0, createdAt=1000 + i)
                      for i, z in enumerate(paths)]
        pages = {1: self.cloud[:50], 2: self.cloud[50:100], 3: self.cloud[100:]}
        def mock(uid, *args):
            page = int(args[args.index("--page") + 1])
            return {"list": pages.get(page, [])}
        with patch.object(api, "fncli", side_effect=mock) as calls, \
                patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 120)
            self.assertEqual(calls.call_count, 3)

    def test_queue_full_waits_without_dropping_tasks(self):
        rid = self.add("baidu", True, self.output)
        path = self.archive(self.source)
        self.cloud.append(dict(id="q1", status=5, name=path.name, savePath=str(path),
                               size=path.stat().st_size, currentSize=0))
        with patch.object(http_server, "_reserve", return_value=False), \
                patch.object(jobs, "submit_job") as submit:
            for _ in range(12):
                rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertIn("任务队列暂满", rule["last"])
            self.assertFalse(rule["error"])
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(path))

    def test_batch_over_queue_limit_resumes_with_incremental_polling(self):
        rid = self.add("baidu", True, self.output)
        paths = [self.archive(self.source, "q%03d.zip" % i) for i in range(205)]
        self.cloud = [dict(id=str(i + 1), status=5, name=z.name, savePath=str(z),
                           size=z.stat().st_size, currentSize=0, createdAt=2000 + i)
                      for i, z in enumerate(paths)]
        pages = {page: self.cloud[(page - 1) * 50:page * 50] for page in range(1, 6)}
        def mock(uid, *args):
            page = int(args[args.index("--page") + 1])
            return {"list": pages.get(page, [])}
        with patch.object(api, "fncli", side_effect=mock), \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertEqual(submit.call_count, 200)
            self.assertIn("任务队列暂满", rule["last"])
        with dl.core.JOBS_LOCK:
            for job in dl.core.JOBS.values():
                if job.get("uid") == self.uid:
                    job["done"] = True
        state = dl._load_downloads(self.uid)
        with patch.object(api, "fncli", side_effect=mock), \
                patch.object(jobs, "submit_job") as submit:
            dl._download_check(self.uid, state, state["rules"])
            self.assertEqual(submit.call_count, 5)

    def test_dedup_records_cleaned_when_original_missing_or_changed(self):
        rid = self.add()
        path = self.archive(self.source, "dedup.zip")
        self.report(path)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
        state = dl._load_downloads(self.uid)
        self.assertEqual(len(state["submitted"]), 1)
        self.assertEqual(len(state["delivered"]), 1)
        self.assertEqual(len(state["dedupPaths"]), 2)
        path.unlink()
        state = dl._load_downloads(self.uid)
        dl._download_check(self.uid, state, state["rules"])
        state = dl._load_downloads(self.uid)
        self.assertEqual(state["submitted"], [])
        self.assertEqual(state["delivered"], [])
        self.assertEqual(state["dedupPaths"], {})

        other = self.archive(self.source, "changed.zip")
        self.report(other)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_called_once()
        other.write_bytes(b"changed content")
        state = dl._load_downloads(self.uid)
        dl._download_check(self.uid, state, state["rules"])
        state = dl._load_downloads(self.uid)
        self.assertEqual(state["submitted"], [])
        self.assertEqual(len(state["delivered"]), 1)
        self.assertFalse(any(key.startswith("f:") for key in state["dedupPaths"]))
        self.assertTrue(any(key.startswith("m:") for key in state["dedupPaths"]))

    def test_content_detection_for_renamed_bare_and_hidden_archives(self):
        rid = self.add("fnos", True, self.output)
        data = self.archive(self.source, "source.zip").read_bytes()
        files = {
            "renamed.bin": data,
            "noext": data,
            "photo.JPG": data,
            "clip.mp4": b"\0\0\0\x18ftypisom" + bytes(80) + data,
            "plain.jpg": b"\x89PNG\r\n\x1a\n" + bytes(128),
            "ignore.docx": data,
            "vol4.part2.rar": data,
        }
        paths = {}
        for name, content in files.items():
            path = self.source / name
            path.write_bytes(content)
            paths[name] = path
            self.report(path)
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule["error"])
            submitted = sorted(Path(call.args[2]["path"]).name for call in submit.call_args_list)
            self.assertEqual(submitted, ["clip.mp4", "noext", "photo.JPG", "renamed.bin"])

        bid = self.add("baidu", True, self.output)
        baidu_path = self.source / "packed.data"
        baidu_path.write_bytes(data)
        self.cloud.append(dict(id="c-renamed", status=5, name=baidu_path.name,
                               targetPath=str(self.source), size=len(data), currentSize=0))
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=bid)["rules"][0]
            self.assertFalse(rule["error"])
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(baidu_path))

    def test_deleted_downloader_records_clean_registry(self):
        fnos_rid = self.add("fnos", True, self.output)
        fnos_path = self.archive(self.source, "gone-fnos.zip")
        self.report(fnos_path)
        with patch.object(jobs, "submit_job"):
            self.action("check", id=fnos_rid)
        monitor = dl._load_downloads(self.uid)["monitors"]["fnos"]
        self.assertEqual(len(monitor["tasks"]), 1)
        self.rows.clear()
        state = dl._load_downloads(self.uid)
        with patch.object(jobs, "submit_job") as submit:
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_not_called()
        monitor = dl._load_downloads(self.uid)["monitors"]["fnos"]
        self.assertEqual(monitor["tasks"], {})

        baidu_rid = self.add("baidu", True, self.output)
        baidu_path = self.archive(self.source, "gone-baidu.zip")
        self.cloud.append(dict(id="b1", status=5, name=baidu_path.name, savePath=str(baidu_path),
                               size=baidu_path.stat().st_size, currentSize=0, createdAt=3000))
        with patch.object(jobs, "submit_job"):
            self.action("check", id=baidu_rid)
        monitor = dl._load_downloads(self.uid)["monitors"]["baidu"]
        self.assertEqual(len(monitor["tasks"]), 1)
        self.cloud.clear()
        state = dl._load_downloads(self.uid)
        with patch.object(jobs, "submit_job") as submit:
            dl._download_check(self.uid, state, state["rules"])
            submit.assert_not_called()
        monitor = dl._load_downloads(self.uid)["monitors"]["baidu"]
        self.assertEqual(monitor["tasks"], {})

    def test_manual_check_reports_missing_and_permission(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          followGlobal=False)["rules"][0]["id"]
        locked = self.archive(self.source, "locked.zip")
        missing = self.archive(self.source, "gone.zip")
        self.report(locked)
        self.report(missing)
        missing.unlink()
        with patch.object(acl, "acl_denied", side_effect=lambda p, u, m="read": p == str(locked)), \
                patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_not_called()
            self.assertIn("1 个文件已不存在", rule["last"])
            self.assertIn("跳过 1 个无读写权限的下载", rule["last"])

    def test_full_check_ignores_incremental_known_stop(self):
        rid = self.add("baidu")
        rows = [dict(id=str(i), status=5, name="f%d.zip" % i, savePath="/vol1/1000/a/f%d.zip" % i,
                     size=10, createdAt=i) for i in range(1, 51)]
        pages = {1: rows, 2: [dict(id="51", status=5, name="f51.zip",
                                   savePath="/vol1/1000/a/f51.zip", size=10, createdAt=51)]}
        def mock(uid, *args):
            page = int(args[args.index("--page") + 1])
            return {"list": pages.get(page, [])}
        state = dl._load_downloads(self.uid)
        monitor = dl._monitor_for(state, "baidu")
        for row in rows:
            entry = dl._register_task(monitor, api._task_key("baidu", row["id"], row["createdAt"]))
            entry[1] = dl._TASK_DONE
        dl._save_downloads(self.uid, state)
        with patch.object(api, "fncli", side_effect=mock) as calls, \
                patch.object(jobs, "submit_job") as submit:
            dl._download_check(self.uid, state, state["rules"])
            self.assertEqual(calls.call_count, 1)
            self.action("check", id=rid)
            self.assertEqual(calls.call_count, 3)

    def test_duplicate_monitor_rejected(self):
        rid = self.action("save", source=str(self.source), dest=str(self.output),
                          providers=["fnos", "baidu"], recursive=True)["rules"][0]["id"]
        with self.assertRaisesRegex(ValueError, "已存在相同的监控任务"):
            self.action("save", source=str(self.source), dest=str(self.output),
                        providers=["baidu", "fnos"], recursive=False)
        # 编辑自身不视为重复。
        saved = self.action("save", id=rid, source=str(self.source), dest=str(self.output),
                            providers=["baidu", "fnos"], recursive=True)["rules"][0]
        self.assertEqual(set(saved["providers"]), {"fnos", "baidu"})
        # 输出目录或下载器选择不同则允许。
        other = self.action("save", source=str(self.source), dest="",
                            providers=["fnos", "baidu"], recursive=True)["rules"]
        self.assertEqual(len(other), 2)
        different_providers = self.action("save", source=str(self.source), dest=str(self.output),
                                          providers=["fnos"], recursive=True)["rules"]
        self.assertEqual(len(different_providers), 3)

    def test_history_preview_add_selected_only(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          followGlobal=False)["rules"][0]["id"]
        first = self.archive(self.source, "first.zip")
        second = self.archive(self.source, "second.zip")
        self.report(first)
        self.report(second)
        with patch.object(jobs, "submit_job") as submit:
            preview = self.action("history", id=rid)["history"]
            submit.assert_not_called()
            self.assertEqual(len(preview["candidates"]), 2)
            self.assertIn("共 2 个可添加的压缩包", preview["lines"][-1])
            self.assertIn("按当前监控策略处理", preview["lines"][-1])
            self.assertNotIn("保留原包，重名自动另存", preview["lines"][-1])
            self.assertTrue(any("发现 2 个可添加的压缩包" in line for line in preview["lines"]))
            self.assertFalse(any("任务列表" in line or "文件核对" in line or "字段可用性" in line
                                 for line in preview["lines"]))
            chosen = preview["candidates"][1]
            result = self.action("history_add", id=rid, token=preview["token"], ids=[chosen["id"]])
            self.assertEqual((result["added"], result["already"]), (1, 0))
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(second))
            remaining = self.action("history", id=rid)["history"]
            self.assertEqual([c["path"] for c in remaining["candidates"]], [str(first)])
            with self.assertRaisesRegex(ValueError, "失效|过期"):
                self.action("history_add", id=rid, token=preview["token"], ids=[preview["candidates"][0]["id"]])
            with self.assertRaisesRegex(ValueError, "请选择"):
                self.action("history_add", id=rid, token=remaining["token"], ids=[])
            with self.assertRaisesRegex(ValueError, "无效"):
                self.action("history_add", id=rid, token=remaining["token"], ids=["bad"])

    def test_history_follows_monitor_policy_and_seeding(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          followGlobal=False, deleteOriginal=True, seedPolicy="normal",
                          options={"defaultPolicy": "overwrite"})["rules"][0]["id"]
        path = self.archive(self.source, "policy.zip")
        self.report(path)
        with patch.object(jobs, "submit_job") as submit:
            preview = self.action("history", id=rid)["history"]
            self.assertIn("按当前监控策略处理（独立设置；原包解压成功后删除；同名文件覆盖；"
                          "BT 做种：解压并按监控的删除原包设置）", preview["lines"][-1])
            result = self.action("history_add", id=rid, token=preview["token"], ids=["0"])
            self.assertEqual(result["added"], 1)
            params = submit.call_args.args[2]
            self.assertFalse(params["options"]["keepOriginal"])
            self.assertTrue(params["overwrite"])
            self.assertFalse(params["autoRename"])

        rid2 = self.action("save", provider="fnos", source=str(self.sub), dest=str(self.output),
                           followGlobal=False, deleteOriginal=True, seedPolicy="keep",
                           options={"defaultPolicy": "skip"})["rules"][-1]["id"]
        seeding = self.archive(self.sub, "seeding.zip")
        self.report(seeding, state="seeding")
        with patch.object(jobs, "submit_job") as submit:
            preview = self.action("history", id=rid2)["history"]
            self.assertIn("按当前监控策略处理（独立设置；原包解压成功后删除；同名文件跳过；"
                          "BT 做种：解压并保留原包）", preview["lines"][-1])
            self.assertEqual(len(preview["candidates"]), 1)
            self.action("history_add", id=rid2, token=preview["token"], ids=["0"])
            params = submit.call_args.args[2]
            self.assertTrue(params["options"]["keepOriginal"])
            self.assertFalse(params["autoRename"])
            self.assertFalse(params["overwrite"])

    def test_history_skip_seeding_policy_excludes_candidates(self):
        rid = self.action("save", provider="fnos", source=str(self.source), dest=str(self.output),
                          followGlobal=False, seedPolicy="skip")["rules"][0]["id"]
        self.report(self.archive(self.source, "seeding.zip"), state="stalledUP")
        preview = self.action("history", id=rid)["history"]
        self.assertEqual(preview["candidates"], [])
        self.assertEqual(preview["token"], "")
        self.assertTrue(any("等待做种完成后再处理" in line for line in preview["lines"]))
        self.assertIn("没有可添加的压缩包", preview["lines"][-1])

    def test_provider_error_lines_separate(self):
        rid = self.action("save", source=str(self.source), dest=str(self.output),
                          providers=["fnos", "baidu"], recursive=True)["rules"][0]["id"]
        path = self.archive(self.source, "cloud.zip")
        self.report(path)
        state = dl._load_downloads(self.uid)
        state["providerErrors"]["baidu"] = "百度未授权"
        dl._save_downloads(self.uid, state)
        view = dl._download_view(self.uid, state)
        rule = view["rules"][0]
        self.assertIn("百度网盘 · 百度未授权", rule["error"])
        self.assertNotIn("飞牛下载中心 · 百度未授权", rule["error"])
        def failing(uid, *args):
            if args[0] == "baidu-netdisk":
                raise ValueError("百度未授权")
            return self.request(uid, *args)
        with patch.object(api, "fncli", side_effect=failing), patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            submit.assert_called_once()
            self.assertIn("百度网盘 · 百度未授权", rule["error"])
            self.assertIn("飞牛下载中心 · 任务列表", rule["summary"])
            self.assertNotIn("飞牛下载中心 · 百度未授权", rule["error"])

    def test_7z(self):
        (self.source / "item").write_bytes(b"test")
        path = self.source / "test.7z"
        subprocess.run([server.SEVENZ, "a", str(path), "item"], cwd=self.source, check=True,
                       stdout=subprocess.DEVNULL)
        self.assertTrue(dl.verify_download(str(path), str(self.output), self.uid))


    def test_fnos_bt_split_volume_group_uses_first_volume(self):
        rid = self.add("fnos", True, self.output)
        folder = self.source / "BT分卷"
        folder.mkdir()
        zpath = self.archive(folder, "pack.zip")
        data = zpath.read_bytes()
        cut = max(1, len(data) // 2)
        p1, p2 = folder / "pack.zip.001", folder / "pack.zip.002"
        p1.write_bytes(data[:cut])
        p2.write_bytes(data[cut:])
        zpath.unlink()
        row = dict(id=len(self.rows) + 1, type="qbt", save_dir=str(self.source).rstrip("/") + "/",
                   name=folder.name, size=99999, total_size=99999,
                   state="complete", error_code=0, error_message="",
                   addition_time=1710000000, completion_time=1710100000)
        self.rows.append(row)
        self.task_files[str(row["id"])] = [
            dict(name="/pack.zip.001", size=p1.stat().st_size, progress=1, priority=1),
            dict(name="/pack.zip.002", size=p2.stat().st_size, progress=1, priority=1),
        ]
        with patch.object(jobs, "submit_job") as submit:
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(p1))
            self.assertEqual(submit.call_args.args[2]["_downloadSize"], p1.stat().st_size)
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 1)

    def test_baidu_folder_split_volume_waits_for_task_and_submits_first(self):
        rid = self.add("baidu", True, self.output)
        folder = self.source / "百度分卷"
        folder.mkdir()
        zpath = self.archive(folder, "pack.zip")
        data = zpath.read_bytes()
        cut = max(1, len(data) // 2)
        p1, p2 = folder / "pack.zip.001", folder / "pack.zip.002"
        p1.write_bytes(data[:cut])
        p2.write_bytes(data[cut:])
        zpath.unlink()
        self.cloud.append(dict(id="folder-vol", isDir=True, status=5, name=folder.name,
                               targetPath=str(self.source), size=2, currentSize=0))
        self.baidu_details["folder-vol"] = [
            dict(id=1, isDir=False, status="5", name=p1.name, savePath=str(p1), size=p1.stat().st_size),
            dict(id=2, isDir=False, status="5", name=p2.name, savePath=str(p2), size=p2.stat().st_size),
        ]
        self.baidu_running["folder-vol"] = [dict(id=2, isDir=True, name=folder.name,
                                                 savePath=str(folder), status=3)]
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            self.baidu_running.pop("folder-vol")
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(p1))


    def _split_parts(self, folder, n=4):
        zpath = self.archive(folder, "pack.zip")
        data = zpath.read_bytes()
        zpath.unlink()
        step = max(1, len(data) // n)
        parts = []
        for i in range(n):
            part = folder / ("pack.zip.%03d" % (i + 1))
            chunk = data[i * step:(i + 1) * step] if i < n - 1 else data[i * step:]
            part.write_bytes(chunk)
            parts.append(part)
        return parts

    def test_baidu_independent_volume_tasks_submit_once_when_complete(self):
        rid = self.add("baidu", True, self.output)
        folder = self.source / "独立分卷"
        folder.mkdir()
        parts = self._split_parts(folder)
        def add_task(part):
            self.cloud.append(dict(id=part.name, status=5, isDir=False, name=part.name,
                                   targetPath=str(folder), size=part.stat().st_size))
        for part in parts[:3]:
            add_task(part)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            add_task(parts[3])
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(parts[0]))
            self.assertEqual(submit.call_args.args[2]["_downloadSize"], parts[0].stat().st_size)
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 1)

    def test_fnos_independent_volume_tasks_submit_once_when_complete(self):
        rid = self.add("fnos", True, self.output)
        folder = self.source / "飞牛独立分卷"
        folder.mkdir()
        parts = self._split_parts(folder)
        for part in parts[:3]:
            self.report(part)
        with patch.object(jobs, "submit_job") as submit:
            self.action("check", id=rid)
            submit.assert_not_called()
            self.report(parts[3])
            rule = self.action("check", id=rid)["rules"][0]
            self.assertFalse(rule.get("error"), rule)
            submit.assert_called_once()
            self.assertEqual(submit.call_args.args[2]["path"], str(parts[0]))
            self.assertEqual(submit.call_args.args[2]["_downloadSize"], parts[0].stat().st_size)
            self.action("check", id=rid)
            self.assertEqual(submit.call_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
