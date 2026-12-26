"""Context-aware Chinese & multilingual PII detector."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from pii_redactor.patterns import (
    COMMON_SINGLE_SURNAMES,
    COMPOUND_SURNAMES,
    NON_FOREIGN_NAME_WORDS,
    NON_NAME_BOUNDARY_CHARS,
    NON_NAME_WORDS,
    luhn_check,
    normalize_digits,
    validate_cn_id_card,
)


class PIIType(str, Enum):
    NAME = "姓名"
    PHONE = "手机号"
    ID_CARD = "身份证号"
    BANK_CARD = "银行卡号"
    ADDRESS = "详细地址"


@dataclass(frozen=True)
class PIIEntity:
    pii_type: PIIType
    text: str
    start: int
    end: int
    normalized: str
    confidence: float = 0.95


# --- 1. ID Card Pattern (18-digit continuous or spaced/hyphenated) ---
_ID_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"([1-9]\d{5}[\s\-]?(?:19|20)\d{2}[\s\-]?(?:0[1-9]|1[0-2])[\s\-]?(?:0[1-9]|[12]\d|3[01])[\s\-]?\d{3}[\dXx])"
    r"(?![0-9A-Za-z])"
)

# --- 2. Bank Card Pattern (16-19 digits, continuous or grouped by space/hyphen) ---
_BANK_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"(\d{4}(?:[\s\-]?\d{4}){3}(?:[\s\-]?\d{1,3})?|\d{6}[\s\-]?\d{10,13}|\d{16,19})"
    r"(?![0-9A-Za-z])"
)
_BANK_CONTEXT_RE = re.compile(
    r"(?:银行卡|卡号|借记卡|储蓄卡|工资卡|收款卡|建行|工行|农行|中行|招行|交行|邮储|浦发|民生|兴业|中信|光大|平安|银联|发薪卡|绑定卡)"
)
_KNOWN_BIN_RE = re.compile(r"^(?:62|4\d|5[1-5]|3[47]|6011|65)")

# --- 3. PRC Mobile Phone Pattern (supports +86/86, spaces, hyphens, dots, parentheses) ---
_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"((?:\+?86[\s\-]?)?(?:\(?1[3-9]\d\)?[\s\-\.]?\d{4}[\s\-\.]?\d{4}|\(?1[3-9]\d{2}\)?[\s\-\.]?\d{3}[\s\-\.]?\d{4}|1[3-9]\d[\s\-\.]?\d{3}[\s\-\.]?\d{5}|1[3-9]\d{9}))"
    r"(?![0-9A-Za-z])"
)

# --- 4. Address Patterns ---
# Explicit address cue followed by address body
_ADDRESS_CUE_RE = re.compile(
    r"(?:详细住址|详细地址|家庭住址|家庭地址|居住地址|现居地址|现住址|联系地址|收货地址|通信地址|户籍地址|住址|地址|家住|现住|住在|居住在|位于)"
    r"(?:在|为|是)?\s*[:：]?\s*"
    r"([^\n，。；;！!？?]{5,80})"
)

# Granular address markers required to qualify as a detailed address (vs coarse city/district)
_GRANULAR_ADDR_RE = re.compile(
    r"(?:"
    r"(?:路|街|大街|大道|巷|胡同|弄|道|胡同|环路|中路|东路|西路|南路|北路|内大街|外大街)[\u4e00-\u9fffA-Za-z0-9\-甲乙丙丁]{0,16}?(?:\d+号|\d+弄|\d+巷|小区|花园|公寓|大厦|广场|中心|SOHO|soho|苑|庭|府|城|里|坊|村|园|栋|幢|座|楼|室|房|单元)"
    r"|(?:小区|花园|新村|雅苑|名苑|佳苑|华府|公馆|公寓|大厦|广场|中心|SOHO|soho|软件园|科技园|产业园|工业园|创业园|写字楼|宿舍|安置房)[\u4e00-\u9fffA-Za-z0-9\-\s]{0,20}?(?:[A-Za-z0-9一二三四五六七八九十]+(?:栋|幢|座|号楼|号院|塔|期|区|单元|楼|层|室|房)|\d{3,4})"
    r"|(?:村|社区|屯|庄|湾|堡|营|沟|坝|寨)[\u4e00-\u9fffA-Za-z0-9\-\s]{0,18}?(?:\d+号|\d+组|\d+巷|\d+弄|\d+队|\d+排|\d+栋|\d+室|\d{3,4})"
    r"|(?:街道|镇|乡)[\u4e00-\u9fffA-Za-z0-9\-\s]{1,24}?(?:\d+号|\d+弄|\d+巷|小区|花园|村|大厦|公寓|楼|室|栋|座)"
    r"|\d+号(?:院|楼|栋|幢|室|附\d+号?)?"
    r"|[A-Za-z]?\d+(?:栋|幢|座|号楼|单元)\s*[A-Za-z0-9\-]*?(?:室|房|层|楼|\d{3,4})?"
    r")"
)

# Cue-free structured hierarchical address pattern
_PROVINCE_OR_CITY_PREFIX = (
    r"(?:(?:北京市?|上海市?|天津市?|重庆市?|"
    r"(?:河北|山西|辽宁|吉林|黑龙江|江苏|浙江|安徽|福建|江西|山东|河南|湖北|湖南|广东|海南|四川|贵州|云南|陕西|甘肃|青海|台湾)省?|"
    r"(?:内蒙古|广西|西藏|宁夏|新疆)(?:壮族|回族|维吾尔)?(?:自治区)?|"
    r"(?:香港|澳门)(?:特别行政区)?)"
    r"(?:[\u4e00-\u9fff]{2,5}(?:市|自治州|地区|盟))?)"
)

_HIERARCHICAL_ADDR_RE = re.compile(
    r"(?:"
    + _PROVINCE_OR_CITY_PREFIX
    + r"[\u4e00-\u9fff]{1,6}(?:区|县|新区|市|旗|街道|镇|乡|路|街|大街|大道)"
    r"|(?<![\u4e00-\u9fff])(?:[\u4e00-\u9fff]{2,5}(?:市|新区))?[\u4e00-\u9fff]{2,5}(?:区|县|新区)(?:[\u4e00-\u9fff]{1,8}(?:街道|镇|乡))?"
    r"|(?:朝阳|海淀|丰台|西城|东城|昌平|通州|大兴|顺义|房山|石景山|浦东新|徐汇|静安|闵行|黄浦|长宁|普陀|虹口|杨浦|宝山|嘉定|松江|天河|海珠|白云|越秀|荔湾|番禺|南山|福田|龙岗|宝安|龙华|罗湖|盐田|西湖|余杭|滨江|拱墅|上城|萧山|江干|武侯|高新|锦江|青羊|金牛|成华|双流|江汉|洪山|武昌|汉阳|江岸|鼓楼|玄武|秦淮|建邺|雨花台|江宁|渝北|江北|南岸|沙坪坝|九龙坡|雁塔|碑林|莲湖|未央)区(?:[\u4e00-\u9fff]{1,8}(?:街道|镇|乡))?"
    r"|[\u4e00-\u9fff]{2,8}(?:大街|大道|中路|东路|西路|南路|北路|路|街|胡同)"
    r")"
    r"(?:[\u4e00-\u9fffA-Za-z0-9\-\s]{1,55})"
    r"(?=[，,。.;；!！?？\n]|面试|报到|报道|上班|工作|咨询|联系|备用|电话|手机|目前|现在|想|打算|可以|方便|$)"
)

# Trailing non-address words to trim from captured address candidates
_ADDR_STOP_SPLIT_RE = re.compile(
    r"(?:联系电话|联系手机|联系方式|备用号|手机号|电话|手机|微信|身份证|银行卡|卡号|姓名|面试|报到|报道|目前|现在|想应聘|想报名|报名|全职|兼职|有车|没车|无车|电动车|健康证|骑手|可以|方便|谢谢|你好|您好)"
)

# --- 5. Name Patterns ---
# Structured KV cue for Chinese or Foreign name
_NAME_KV_CUE_RE = re.compile(
    r"(?:真实姓名|求职者姓名|候选人姓名|骑手姓名|紧急联系人|联系人|申请人|推荐人|收款人|持卡人|本人姓名|姓名|名字|全名|户名|英文名|外文名|Name|Full\s*Name)"
    r"\s*(?:[:：]|为|是|叫)\s*"
)

# Conversational intro cue for Chinese or Foreign name
_NAME_CONV_CUE_RE = re.compile(
    r"(?:我叫|名字叫|名字是|名叫|姓名叫|全名叫|称呼我|叫我|本人叫|本人是|本人系|本人|你好我是|您好我是|哈喽我是|嗨我是|我是|他叫|她叫|My\s+name\s+is|I['’]m|I\s+am)"
    r"\s*[:：]?\s*",
    re.IGNORECASE,
)

# Middle-dot transliterated / ethnic minority names (e.g., 阿卜杜拉·买买提, 约翰·史密斯)
_MINORITY_NAME_RE = re.compile(
    r"(?<![\u4e00-\u9fff])"
    r"([\u4e00-\u9fff]{2,8}[·•][\u4e00-\u9fff]{2,8}(?:[·•][\u4e00-\u9fff]{2,8})?)"
    r"(?![\u4e00-\u9fff])"
)
_MINORITY_LEADING_CUE_RE = re.compile(
    r"^(?:您好我是|你好我是|请问我是|我叫|我是|本人叫|本人是|本人|姓名叫|姓名是|名字叫|名字是|叫我|称呼我|他叫|她叫|联系人|申请人|叫|是|为|给|找|请|通知)"
)

# Foreign / Latin name token (First Last or First Middle Last, supports O'Connor and Jean-Luc)
_LATIN_TOKEN = r"(?:[A-Z]['’][A-Z][a-z]{1,18}|[A-Z][a-z]{1,18}(?:['’\-][A-Z]?[a-z]{1,18})?)"
_LATIN_NAME_RE = re.compile(rf"({_LATIN_TOKEN}(?:\s+{_LATIN_TOKEN}){{1,2}})")
_LATIN_SINGLE_AFTER_ENG_CUE_RE = re.compile(rf"({_LATIN_TOKEN}(?:\s+{_LATIN_TOKEN}){{0,2}})")

# Structured profile line: start or separator + Chinese name + separator + phone/ID/gender/age
_STRUCTURED_PROFILE_NAME_RE = re.compile(
    r"(?:^|[\n;；\|])\s*([\u4e00-\u9fff]{2,4})\s*[,，/\| \t]+\s*(?:男|女|\+?86[\s\-]?1[3-9]\d|1[3-9]\d[\s\-\.]?\d{4}|[1-9]\d{5}(?:19|20)\d{2})"
)


def _is_valid_cn_name(candidate: str) -> bool:
    """Validate whether a 2-4 char Chinese string is a plausible personal name."""
    if not candidate or not re.fullmatch(r"[\u4e00-\u9fff]{2,4}", candidate):
        return False
    if candidate in NON_NAME_WORDS:
        return False
    # Check compound surname first
    for cs in COMPOUND_SURNAMES:
        if candidate.startswith(cs):
            given = candidate[len(cs):]
            if 1 <= len(given) <= 2 and all(ch not in NON_NAME_BOUNDARY_CHARS for ch in given):
                return True
            return False
    # Single surname: 2 or 3 characters total
    if len(candidate) not in (2, 3):
        return False
    if candidate[0] not in COMMON_SINGLE_SURNAMES:
        return False
    given = candidate[1:]
    if given in NON_NAME_WORDS:
        return False
    if any(ch in NON_NAME_BOUNDARY_CHARS for ch in given):
        return False
    # Reject 2-char combos where the whole word is a common verb/adverb/place/time
    return True


def _is_valid_latin_name(candidate: str) -> bool:
    """Validate whether a Latin string is a plausible foreign personal name."""
    tokens = candidate.strip().split()
    if not tokens or len(tokens) > 3:
        return False
    for tok in tokens:
        clean = tok.lower().strip("'’-")
        if clean in NON_FOREIGN_NAME_WORDS:
            return False
        if len(clean) < 2:
            return False
    return True


def _extract_cn_name_prefix(tail: str) -> str | None:
    """Extract the best valid Chinese name starting at index 0 of `tail`."""
    # First check transliterated middle-dot name at position 0
    m_dot = re.match(r"^([\u4e00-\u9fff]{2,6}[·•][\u4e00-\u9fff]{2,6}(?:[·•][\u4e00-\u9fff]{2,6})?)", tail)
    if m_dot:
        return m_dot.group(1)

    # Check compound surname (4 chars, then 3 chars)
    for cs in COMPOUND_SURNAMES:
        if tail.startswith(cs):
            for length in (4, 3):
                cand = tail[:length]
                if len(cand) == length and _is_valid_cn_name(cand):
                    return cand

    # Check single surname: prefer 3-char name if valid AND 3rd char is not a boundary/grammar char
    m_han = re.match(r"^([\u4e00-\u9fff]{2,4})", tail)
    if not m_han:
        return None
    run = m_han.group(1)

    # Immediate non-name phrase check (e.g. "骑手...", "全职...", "北京市...")
    for prefix_len in (4, 3, 2):
        if len(run) >= prefix_len and run[:prefix_len] in NON_NAME_WORDS:
            return None

    # If the 2-char prefix followed by a 3rd char forms a 3-char valid name, verify boundary
    if len(run) >= 3:
        cand3 = run[:3]
        # Avoid swallowing a trailing 2-char word starting at index 2 (e.g. "张伟今年", "李明住在", "王芳想做", "刘洋可以")
        tail_from_2 = tail[2:4]
        if tail_from_2 in NON_NAME_WORDS or (len(tail) >= 3 and tail[2] in NON_NAME_BOUNDARY_CHARS):
            if _is_valid_cn_name(run[:2]):
                return run[:2]
            return None
        if _is_valid_cn_name(cand3):
            return cand3

    if len(run) >= 2 and _is_valid_cn_name(run[:2]):
        return run[:2]
    return None


def _trim_address(raw: str) -> str:
    """Clean trailing punctuation and non-address clauses from an address match."""
    s = raw.strip(" \t\r\n，,。.;；:：!！?？()（）[]【】")
    split_m = _ADDR_STOP_SPLIT_RE.search(s)
    if split_m and split_m.start() >= 5:
        s = s[: split_m.start()].strip(" \t\r\n，,。.;；:：的")
    # Remove trailing standalone connector words
    s = re.sub(r"(?:这边|那边|附近|旁边|对面|这里|那里)$", "", s).strip()
    return s


class PIIDetector:
    """Multi-stage PII detector with overlap resolution and validation."""

    def detect(self, text: str) -> list[PIIEntity]:
        if not text:
            return []

        norm_text = normalize_digits(text)
        candidates: list[PIIEntity] = []

        # Stage 1: ID Cards (highest structural specificity — must run before bank card & phone)
        candidates.extend(self._detect_id_cards(text, norm_text))

        # Stage 2: Bank Cards (Luhn + BIN/context — must run before phone)
        candidates.extend(self._detect_bank_cards(text, norm_text))

        # Stage 3: Mobile Phones
        candidates.extend(self._detect_phones(text, norm_text))

        # Stage 4: Detailed Addresses
        candidates.extend(self._detect_addresses(text, norm_text))

        # Stage 5: Names (Chinese, minority middle-dot, foreign Latin)
        candidates.extend(self._detect_names(text, norm_text))

        return self._resolve_overlaps(candidates)

    def _detect_id_cards(self, orig: str, norm: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        for m in _ID_CARD_RE.finditer(norm):
            start, end = m.span(1)
            raw_norm = m.group(1)
            if validate_cn_id_card(raw_norm):
                cleaned = re.sub(r"[\s\-_]+", "", raw_norm).upper()
                results.append(
                    PIIEntity(
                        pii_type=PIIType.ID_CARD,
                        text=orig[start:end],
                        start=start,
                        end=end,
                        normalized=cleaned,
                        confidence=0.99,
                    )
                )
        return results

    def _detect_bank_cards(self, orig: str, norm: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        for m in _BANK_CARD_RE.finditer(norm):
            start, end = m.span(1)
            raw_norm = m.group(1)
            digits = re.sub(r"[\s\-_]+", "", raw_norm)
            if not (16 <= len(digits) <= 19):
                continue
            # Skip if this is actually a valid 18-digit ID card
            if len(digits) == 18 and validate_cn_id_card(digits):
                continue
            if not luhn_check(digits):
                continue
            # Check BIN prefix or nearby banking context (within 24 chars before/after)
            ctx_left = norm[max(0, start - 24) : start]
            ctx_right = norm[end : min(len(norm), end + 16)]
            has_bin = bool(_KNOWN_BIN_RE.match(digits))
            has_ctx = bool(_BANK_CONTEXT_RE.search(ctx_left) or _BANK_CONTEXT_RE.search(ctx_right))
            if has_bin or has_ctx:
                results.append(
                    PIIEntity(
                        pii_type=PIIType.BANK_CARD,
                        text=orig[start:end],
                        start=start,
                        end=end,
                        normalized=digits,
                        confidence=0.98 if has_ctx else 0.94,
                    )
                )
        return results

    def _detect_phones(self, orig: str, norm: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        for m in _PHONE_RE.finditer(norm):
            start, end = m.span(1)
            raw_norm = m.group(1)
            digits = re.sub(r"\D+", "", raw_norm)
            if digits.startswith("86") and len(digits) == 13:
                digits = digits[2:]
            if len(digits) != 11 or not re.fullmatch(r"1[3-9]\d{9}", digits):
                continue
            # Guard against order/tracking IDs directly prefixed with ASCII letters/digits like ORD13812345678
            if start > 0 and norm[start - 1].isascii() and norm[start - 1].isalnum():
                continue
            results.append(
                PIIEntity(
                    pii_type=PIIType.PHONE,
                    text=orig[start:end],
                    start=start,
                    end=end,
                    normalized=digits,
                    confidence=0.99,
                )
            )
        return results

    def _detect_addresses(self, orig: str, norm: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []

        # 4a. Cue-based detailed addresses
        for m in _ADDRESS_CUE_RE.finditer(norm):
            body_start = m.start(1)
            raw_body = m.group(1)
            cleaned = _trim_address(raw_body)
            if len(cleaned) < 5:
                continue
            if not _GRANULAR_ADDR_RE.search(cleaned):
                continue
            # Compute exact slice in original text
            offset = raw_body.find(cleaned)
            if offset < 0:
                offset = 0
            start = body_start + offset
            end = start + len(cleaned)
            results.append(
                PIIEntity(
                    pii_type=PIIType.ADDRESS,
                    text=orig[start:end],
                    start=start,
                    end=end,
                    normalized=cleaned,
                    confidence=0.96,
                )
            )

        # 4b. Cue-free hierarchical detailed addresses
        for m in _HIERARCHICAL_ADDR_RE.finditer(norm):
            raw_match = m.group(0)
            cleaned = _trim_address(raw_match)
            if len(cleaned) < 6:
                continue
            if not _GRANULAR_ADDR_RE.search(cleaned):
                continue
            # Avoid matching pure non-address phrases containing "号" like "10月5号面试" or "2026年5号"
            if re.fullmatch(r".*(?:月\d+号|年\d+号).*", cleaned) and not re.search(
                r"(?:路|街|巷|弄|小区|花园|大厦|广场|村|栋|幢|座|室|楼|SOHO|园)", cleaned
            ):
                continue
            offset = raw_match.find(cleaned)
            if offset < 0:
                offset = 0
            start = m.start(0) + offset
            end = start + len(cleaned)
            # Do not begin inside an explicit cue or motion verb prefix like "住在北京市..." or "十点到海淀区..."
            lead_trim = re.match(r"^(?:[\u4e00-\u9fff0-9]{0,5}(?:点到|天到|来到|赶到)|家住|现住|住在|居住在|位于|地址是|地址为|住址是|到|去|在|从)", orig[start:end])
            if lead_trim and len(orig[start + lead_trim.end() : end]) >= 6:
                start += lead_trim.end()
                cleaned = orig[start:end]
            if len(cleaned) >= 6:
                results.append(
                    PIIEntity(
                        pii_type=PIIType.ADDRESS,
                        text=orig[start:end],
                        start=start,
                        end=end,
                        normalized=cleaned,
                        confidence=0.93,
                    )
                )

        return results

    def _detect_names(self, orig: str, norm: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []

        # 5a. Middle-dot transliterated / ethnic minority names (high precision even without cue)
        for m in _MINORITY_NAME_RE.finditer(orig):
            raw_cand = m.group(1)
            start = m.start(1)
            end = m.end(1)
            lead_m = _MINORITY_LEADING_CUE_RE.match(raw_cand)
            if lead_m:
                start += lead_m.end()
                cand = orig[start:end]
            else:
                cand = raw_cand
            parts = re.split(r"[·•]", cand)
            if len(parts) < 2 or len(parts[0]) < 2 or len(parts[1]) < 2:
                continue
            if any(p in NON_NAME_WORDS for p in parts):
                continue
            if any(ch in "省市区县镇街路村站平台系统任务模块" for ch in cand):
                continue
            results.append(
                PIIEntity(
                    pii_type=PIIType.NAME,
                    text=cand,
                    start=start,
                    end=end,
                    normalized=cand,
                    confidence=0.97,
                )
            )

        # 5b. Structured KV name cues (supports Chinese, minority, and Latin/English names)
        for m in _NAME_KV_CUE_RE.finditer(orig):
            pos = m.end()
            tail = orig[pos : pos + 40]
            cue_text = m.group(0)
            is_english_cue = any(k in cue_text for k in ("英文名", "外文名", "Name", "name"))

            # Try Latin name first if tail starts with ASCII letter
            if tail and tail[0].isascii() and tail[0].isalpha():
                pat = _LATIN_SINGLE_AFTER_ENG_CUE_RE if is_english_cue else _LATIN_NAME_RE
                lm = pat.match(tail)
                if lm and _is_valid_latin_name(lm.group(1)):
                    name_txt = lm.group(1)
                    results.append(
                        PIIEntity(
                            pii_type=PIIType.NAME,
                            text=name_txt,
                            start=pos,
                            end=pos + len(name_txt),
                            normalized=name_txt,
                            confidence=0.96,
                        )
                    )
                    continue

            cn_name = _extract_cn_name_prefix(tail)
            if cn_name:
                results.append(
                    PIIEntity(
                        pii_type=PIIType.NAME,
                        text=cn_name,
                        start=pos,
                        end=pos + len(cn_name),
                        normalized=cn_name,
                        confidence=0.97,
                    )
                )

        # 5c. Conversational intro cues ("我叫...", "我是...", "My name is ...")
        for m in _NAME_CONV_CUE_RE.finditer(orig):
            pos = m.end()
            tail = orig[pos : pos + 40]
            if tail and tail[0].isascii() and tail[0].isalpha():
                lm = _LATIN_NAME_RE.match(tail)
                if lm and _is_valid_latin_name(lm.group(1)):
                    name_txt = lm.group(1)
                    results.append(
                        PIIEntity(
                            pii_type=PIIType.NAME,
                            text=name_txt,
                            start=pos,
                            end=pos + len(name_txt),
                            normalized=name_txt,
                            confidence=0.95,
                        )
                    )
                    continue

            cn_name = _extract_cn_name_prefix(tail)
            if cn_name:
                results.append(
                    PIIEntity(
                        pii_type=PIIType.NAME,
                        text=cn_name,
                        start=pos,
                        end=pos + len(cn_name),
                        normalized=cn_name,
                        confidence=0.95,
                    )
                )

        # 5d. Structured delimited profile rows (e.g. "张伟，13812345678")
        for m in _STRUCTURED_PROFILE_NAME_RE.finditer(norm):
            cand = orig[m.start(1) : m.end(1)]
            if _is_valid_cn_name(cand):
                results.append(
                    PIIEntity(
                        pii_type=PIIType.NAME,
                        text=cand,
                        start=m.start(1),
                        end=m.end(1),
                        normalized=cand,
                        confidence=0.93,
                    )
                )

        # 5e. Chinese full name + honorific ("请通知余俊峰先生", "打到王小红女士的")
        for m in re.finditer(r"(?:先生|女士)", orig):
            h_start = m.start()
            found_name = None
            for length in (4, 3, 2):
                if h_start - length < 0:
                    continue
                cand = orig[h_start - length : h_start]
                if not re.fullmatch(r"[\u4e00-\u9fff]{2,4}", cand):
                    continue
                # For 4-char, require compound surname
                if length == 4 and not any(cand.startswith(cs) for cs in COMPOUND_SURNAMES):
                    continue
                if _is_valid_cn_name(cand):
                    found_name = (h_start - length, h_start, cand)
                    break
            if found_name:
                ns, ne, ntxt = found_name
                results.append(
                    PIIEntity(
                        pii_type=PIIType.NAME,
                        text=ntxt,
                        start=ns,
                        end=ne,
                        normalized=ntxt,
                        confidence=0.94,
                    )
                )

        return results

    @staticmethod
    def _resolve_overlaps(entities: list[PIIEntity]) -> list[PIIEntity]:
        """Resolve overlapping spans preferring higher structural priority, then longer span."""
        priority = {
            PIIType.ID_CARD: 5,
            PIIType.BANK_CARD: 4,
            PIIType.PHONE: 3,
            PIIType.ADDRESS: 2,
            PIIType.NAME: 1,
        }
        sorted_ents = sorted(
            entities,
            key=lambda e: (-priority[e.pii_type], -(e.end - e.start), -e.confidence, e.start),
        )
        selected: list[PIIEntity] = []
        for ent in sorted_ents:
            if any(not (ent.end <= s.start or ent.start >= s.end) for s in selected):
                continue
            selected.append(ent)
        selected.sort(key=lambda e: e.start)
        return selected
