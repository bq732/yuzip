"""加密 7z 部分损坏保留好文件（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# 加密 7z 部分损坏：7-Zip 对损坏块打印 "Data Error in encrypted file. Wrong password? : f1"，
# 与真密码错话术相同，须靠是否写出好文件区分（>0 部分损坏 / ==0 密码错）。
CORRUPT_B64 = (
    "N3q8ryccAAT2Ok4L7AEAAAAAAAAjAAAAAAAAAGwODc1b5n56cmugh1PCIhR42GKo5plXhMIvV4ag2gOXZdUPuMVvCscGlD2fYLcE"
    "oszcHhMrgvWknnwA7SLV+k9XspkQYmGccAzopORWFEEuH495OF+KCEOVkoC7hPnyyM4d5dlenZeKLWcZPyYji+JyZ1yOjYgAy5CT"
    "ijcukfHhhJm4rcF3pfcGQj6+bVh/Z3VDnmTGe5Qh99Dl7mqyzxSryOFLXyuTkK9ZutI3gyjHhRbbSln4uIhn6QrTZcq8f3M0WpIc"
    "FkAOI2UkjdXwrQxxaWFlXX75uZDYH4xTiEfisIafR2rufCoi0k+qRQ1CQ3UxpnIAAIEzB66OlK0lhNJGBbr4tZVPhtB49wpshAtE"
    "fEZsr75gMrNM3p41iicGMdXPhksCd38gYBpTivnu4gxlFntvS6vODccKUyRIUcELYt10jwAYavaa5wv+jFQFZwUvr/W4ylRUboh/"
    "mN0P3YuNr2P7R+Eh3PZadwHz4fVAQ2ax3NhyhnzTb9hxruHY1KfMvhBt85oB3WWZKT5oorymTQNwKcRpUWdtcgvVcOX2e6sa7ERC"
    "6Z+WW3h7qMOy839Ad0W4NqvrQnMS5gEZh31YD9+ijr7SIbgfCghOarwTOywyC49QeDxuFZeRZxjAAiqiROEMz3egpYCybu3AAAAX"
    "BoDwAQmA/AAHCwEAASMDAQEFXQAQAAAMga4KAf8h/YkAAA=="
)

def _test_encrypted_partial_corrupt():
    import base64
    arc = write_file(ROOT + "/corrupt.7z", base64.b64decode(CORRUPT_B64), 'wb')
    dest = new_dir(ROOT + "/out_corrupt")
    result = server.do_extract(job(), {"path": arc, "dest": dest, "password": "secret"})
    # 必须按「部分损坏」收尾，且好文件真的落盘。
    assert result.get("partial") is True, "未标记为部分损坏：%r" % result
    good = []
    for root, _dirs, files in os.walk(dest):
        for name in files:
            if name.startswith("f") and name.endswith(".txt"):
                p = os.path.join(root, name)
                with open(p, 'rb') as fh:
                    assert b"GOOD-CONTENT" in fh.read(), "好文件内容错误：%s" % p
                good.append(name)
    assert len(good) == 4, "应解出 4 个好文件，实际 %r" % sorted(good)
    assert not any(n == "f1.txt" for n in good), "损坏文件 f1.txt 不应出现"
    note = result.get("note") or ""
    assert "损坏" in note, "损坏说明未写入 note：%r" % note
    return "4 good files kept, corrupted f1 skipped, partial=True"

check("encrypted 7z partial corrupt keeps good files", _test_encrypted_partial_corrupt)
