"""app/server.py 功能回归（无需 fnOS）：YUZIP_7Z=/path/to/7zz YUZIP_TMP=/tmp/YuZip-test python3 tools/tests-regress.py；zstd 优先 libzstd。

夹具与工具在 regresslib.py，用例按节拆分在 regress_sections/，这里只按顺序导入执行并汇总结果。
"""
import os
import sys

# 本地回归不带网关 token：默认打开开发 ACL 旁路，生产/网关测试仍会显式模拟拒绝。
if not os.environ.get("TRIM_API_TOKEN"):
    os.environ.setdefault("YUZIP_DEV_NO_ACL", "1")

from regresslib import *
from regresslib import ok, fail, skipped

import regress_sections.s01_create_list_extract
import regress_sections.s02_format_sfx
import regress_sections.s03_vault
import regress_sections.s04_nonutf8_names
import regress_sections.s05_audit_split
import regress_sections.s06_aes_zip
import regress_sections.s07_format_probe
import regress_sections.s08_rename_overwrite
import regress_sections.s09_perf_cache
import regress_sections.s10_acl
import regress_sections.s11_internal_caches
import regress_sections.s12_acl_browse
import regress_sections.s13_format_ui
import regress_sections.s14_suffix_sweep_slots
import regress_sections.s15_dev_uid
import regress_sections.s16_tar_guards_limits
import regress_sections.s17_encrypted_corrupt

print("\n%d pass, %d fail, %d skip" % (len(ok), len(fail), len(skipped)))
for n, e in fail:
    print(" -", n, e)
for n, r in skipped:
    print(" s", n, r)
sys.exit(1 if fail else 0)
