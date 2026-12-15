# —— 职责：文件名编码修复：PUA/代理字节还原、代码页探测与评分 ——
# 7-Zip 无法解码的名字有两种表示：旧版映射到专用区 U+EF00+byte，
# 26.x 透传原始字节（Python 解码成代理转义 U+DC80..U+DCFF）。
PUA_BASE = 0xEF00

def has_raw_bytes(name):
    """当名称携带的是无法解码的文件名字节而非文本时为 True。"""
    # 纯 ASCII 名不可能落入 PUA/代理转义区，走快路径省掉逐字符 ord()。
    if name.isascii():
        return False
    return any(0xEF00 <= ord(ch) <= 0xEFFF or 0xDC80 <= ord(ch) <= 0xDCFF
               for ch in name)

def pua_escape(name):
    """把名称中的原始字节暂存为专用区文本（U+EF00+byte），以便编码成 JSON。

    必须整名转换：旧式编码里某些字节序列本身合法 UTF-8，只改代理字符会丢字节。
    """
    # ASCII 名不含代理转义字节，直接返回；列表里绝大多数条目走这条路径。
    if name.isascii():
        return name
    if not any(0xDC80 <= ord(ch) <= 0xDCFF for ch in name):
        return name
    return "".join(chr(b) if b < 0x80 else chr(PUA_BASE + b)
                   for b in name_to_bytes(name))

def name_to_bytes(name):
    """把 7-Zip 列表中的名称还原为压缩包里存储的原始字节。"""
    if any(0xEF00 <= ord(ch) <= 0xEFFF for ch in name):
        out = bytearray()
        for ch in name:
            code = ord(ch)
            if 0xEF00 <= code <= 0xEFFF:
                out.append(code - PUA_BASE)
            elif code < 0x80:
                out.append(code)
            else:
                out += ch.encode("utf-8", "surrogateescape")
        return bytes(out)
    if any(0xDC80 <= ord(ch) <= 0xDCFF for ch in name):
        return name.encode("utf-8", "surrogateescape")
    try:
        return name.encode("utf-8")
    except UnicodeEncodeError:
        return name.encode("cp437", "replace")

def fix_name(name, codec, from_bytes=False):
    """按选定代码页重新解码成员名（7-Zip 给出的名称可能是 PUA 或代理转义）。"""
    if not codec or codec.lower() in ("utf-8", "utf8", "auto"):
        return pua_escape(name)
    try:
        if from_bytes:
            return name_to_bytes(name).decode(codec)
        return name.encode("cp437").decode(codec)
    except (UnicodeEncodeError, UnicodeDecodeError, LookupError):
        return pua_escape(name)

def looks_garbled(name):
    """当列表中的名称不是纯文本（即字节并非 UTF-8）时为 True。"""
    # ASCII 名既无 PUA/代理字符，也不含正则要求的 \x80-\xff 后继，直接判定。
    if name.isascii():
        return False
    return has_raw_bytes(name) or any(0x2500 <= ord(ch) <= 0x259F for ch in name) or bool(
        re.search(r"[ÃÂÐÑÒÓÔÕÖØÙÚÛÜÝÞß][\x80-\xff]", name)
    )

CODEPAGES = ("gbk", "gb18030", "big5", "cp932", "cp949", "cp850", "cp437")

def score_decoded(text):
    """粗评解码结果像不像真实文件名：汉字加分，半角片假名、控制字符、未知区段扣分。"""
    score = 0
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or 0x7F <= cp <= 0x9F:
            score -= 5
        elif 0xFF61 <= cp <= 0xFF9F:
            # 半角片假名：CP932 误吞 GBK 字节时的典型产物。
            score -= 3
        elif 0x3040 <= cp <= 0x30FF:
            score += 1  # 真正的假名
        elif 0x4E00 <= cp <= 0x9FFF or 0x3400 <= cp <= 0x4DBF:
            score += 3
        elif 0xAC00 <= cp <= 0xD7AF:
            score += 3
        elif cp >= 0xF900:
            score -= 2  # 专用区/兼容性副产物
    return score

# 面向中文 Windows 生成的旧式压缩包，得分相同时优先 GBK/Big5。
CODEPAGE_PRIOR = {"gbk": 2, "big5": 1}

def score_codepages(byte_names):
    """用内置评分从候选代码页里挑出最能解释这批原始字节名的那个。

    byte_names 是一串 bytes（原始文件名字节），返回 (最佳编码, 得分)。
    pick_codepage 的回退路径与 repair_extracted_names 共用这里，避免两处
    各写一遍 CODEPAGES × score_decoded 循环。
    """
    best, best_score = "", 0
    for codec in CODEPAGES:
        score = CODEPAGE_PRIOR.get(codec, 0)
        for name in byte_names:
            try:
                decoded = name.decode(codec)
            except (UnicodeDecodeError, LookupError):
                continue
            score += score_decoded(decoded)
        if score > best_score:
            best, best_score = codec, score
    return best, best_score

def pick_codepage(names):
    """选出最能解释这些名称字节的代码页；优先 charset_normalizer，缺失时用内置评分。"""
    if not names:
        return ""
    if charset_from_bytes is not None:
        # 拼接所有名称的原始字节再判定，单个短文件名统计信息不足。
        blob = b"\n".join(name_to_bytes(n) for n in names if n)
        if blob:
            try:
                matches = charset_from_bytes(blob).best()
                if matches and matches.encoding:
                    enc = matches.encoding.lower().replace("_", "-")
                    aliases = {"gb2312": "gbk", "cp936": "gbk", "gb18030": "gb18030",
                               "big5": "big5", "cp950": "big5", "shift-jis": "cp932",
                               "shift_jis": "cp932", "cp932": "cp932", "euc-kr": "cp949",
                               "cp949": "cp949"}
                    if enc in aliases:
                        return aliases[enc]
            except Exception:
                pass
    best, _ = score_codepages([name_to_bytes(n) for n in names if n])
    return best

def guess_codepage(entries):
    """为含有无法解码名称的列表挑选旧式代码页。"""
    return pick_codepage([e.get("Path", "") for e in entries if has_raw_bytes(e.get("Path", ""))])

def codepage_choices():
    return [
        {"value": "", "label": "自动 / UTF-8（默认）"},
        {"value": "gbk", "label": "GBK / CP936（简体中文）"},
        {"value": "gb18030", "label": "GB18030（简体中文扩展）"},
        {"value": "big5", "label": "Big5 / CP950（繁体中文）"},
        {"value": "cp932", "label": "Shift-JIS / CP932（日文）"},
        {"value": "cp949", "label": "EUC-KR / CP949（韩文）"},
        {"value": "cp437", "label": "CP437（DOS 西欧）"},
        {"value": "cp850", "label": "CP850（DOS 拉丁）"},
    ]

