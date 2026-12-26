"""Validation helpers, Chinese surname tables, and masking functions."""

from __future__ import annotations

import datetime
import re

# Valid 2-digit PRC administrative division codes (GB/T 2260)
VALID_PROVINCE_CODES: frozenset[str] = frozenset(
    {
        "11", "12", "13", "14", "15",
        "21", "22", "23",
        "31", "32", "33", "34", "35", "36", "37",
        "41", "42", "43", "44", "45", "46",
        "50", "51", "52", "53", "54",
        "61", "62", "63", "64", "65",
        "71", "81", "82", "91",
    }
)

# Top 320+ Chinese single-character surnames covering >99.6% of PRC population
COMMON_SINGLE_SURNAMES: frozenset[str] = frozenset(
    "王李张刘陈杨黄赵周吴徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
    "常康赖施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉缪简车项连芦麦"
    "褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟乐刁沙荣甄鞠须丰巢蒯相查后荆红权盖益桓公晋楚闫法汝鄢涂钦归海帅缑亢况郈有琴商牟佘佴伯赏墨哈谯笪年爱佟言福"
)

# Common Chinese compound (2-character) surnames
COMPOUND_SURNAMES: tuple[str, ...] = (
    "欧阳", "上官", "司马", "诸葛", "皇甫", "慕容", "端木", "令狐",
    "东方", "独孤", "南宫", "宇文", "司徒", "夏侯", "公孙", "尉迟",
    "长孙", "轩辕", "钟离", "拓跋", "司空", "太史", "申屠", "公羊",
    "澹台", "宗政", "濮阳", "淳于", "单于", "微生", "百里", "东郭",
    "呼延", "左丘", "西门", "南门", "鲜于", "闻人", "赫连", "第五",
)

# Words/phrases that must NOT be mistaken for Chinese personal names
NON_NAME_WORDS: frozenset[str] = frozenset(
    {
        "骑手", "专员", "站长", "运营", "主管", "经理", "老师", "师傅", "老板", "同事",
        "全职", "兼职", "众包", "专送", "乐跑", "外卖", "快递", "配送", "同城", "跑腿",
        "新人", "新手", "老手", "熟手", "学生", "退伍", "待业", "自由", "应届", "在职",
        "本地", "外地", "本人", "自己", "大家", "各位", "这边", "那里", "这里", "现在",
        "目前", "今天", "明天", "昨天", "下周", "随时", "立刻", "马上", "尽快", "可以",
        "没有", "有车", "无车", "租车", "买车", "电车", "摩托", "健康", "体检", "合格",
        "办理", "正在", "未知", "清楚", "知道", "明白", "了解", "咨询", "请问", "你好",
        "您好", "谢谢", "感谢", "麻烦", "帮忙", "联系", "电话", "手机", "号码", "微信",
        "地址", "住址", "位置", "站点", "区域", "城市", "街道", "社区", "小区", "附近",
        "面试", "预约", "报名", "入职", "离职", "录用", "淘汰", "工资", "薪资", "底薪",
        "单价", "提成", "补贴", "社保", "保险", "住宿", "宿舍", "装备", "头盔", "餐箱",
        "什么", "怎么", "哪里", "多少", "几个", "哪些", "为什么", "过来", "过去", "一下",
        "一声", "名字", "姓名", "真实", "信息", "资料", "档案", "同意", "撤回", "删除",
        "北京", "上海", "广州", "深圳", "杭州", "成都", "武汉", "南京", "重庆", "西安",
        "天津", "苏州", "长沙", "郑州", "青岛", "宁波", "东莞", "佛山", "合肥", "厦门",
        "朝阳", "海淀", "丰台", "西城", "东城", "浦东", "徐汇", "静安", "天河", "南山",
        "福田", "龙岗", "宝安", "西湖", "余杭", "武侯", "高新", "江汉", "鼓楼", "渝北",
        "中国", "银行", "工商", "建设", "农业", "招商", "交通", "邮政", "平安", "民生",
        "男子", "女子", "男士", "女士", "先生", "小姐", "未成年", "成年", "高中", "大专",
        "本科", "初中", "学历", "经验", "多年", "一年", "两年", "三年", "半年", "干过",
        "做过", "跑过", "送过", "想做", "想干", "想来", "想问", "想要", "希望", "打算",
        "准备", "考虑", "确定", "还没", "已经", "刚才", "之前", "以前", "之后", "以后",
        "问题", "政策", "规则", "要求", "条件", "标准", "时间", "地点", "流程", "进度",
        "工作", "上班", "下班", "排班", "休息", "请假", "白班", "夜班", "早班", "晚班",
        "单量", "保底", "冲单", "奖励", "扣款", "罚款", "押金", "费用", "免费", "收费",
        "系统", "平台", "公司", "团队", "部门", "客服", "人工", "助手", "机器", "模型",
        "测试", "样本", "示例", "数据", "安全", "合规", "隐私", "脱敏", "加密", "权限",
        "个人", "用户", "客户", "商家", "顾客", "乘客", "司机", "员工", "人员", "成员",
        "身份证", "银行卡", "健康证", "电动车", "电瓶车", "摩托车", "驾驶证", "居住证",
        "营业厅", "派出所", "居委会", "物业处", "写字楼", "工业园", "软件园", "科技园",
        "一二", "三四", "左右", "大概", "差不多", "不好", "不错", "挺好", "可以的",
    }
)

# Characters that indicate grammar boundaries or non-personal-name nouns
NON_NAME_BOUNDARY_CHARS: frozenset[str] = frozenset(
    "的我你他她它是在有不就都也还又很太最把被让给从向对跟和与及或但而却虽因所"
    "这那哪每各几多么吗呢吧啊呀哦嗯哈呗嘛啦了着过地其为以于将要会能想可应须"
    "请问说讲叫称找去来进出上下前后左右里外"
    "市省区县镇乡村街道路巷弄号栋幢座楼层室房院园站店厂司部局委行网群卡证单"
    "钱元块万千百十零一二三四五六七八九年月日时分秒周岁男女车门窗桌椅"
    "手电微短邮话音图视件表册据票账款费薪税险照章印签码址域境况态项类"
)

# Common English words that must NOT be mistaken for foreign names
NON_FOREIGN_NAME_WORDS: frozenset[str] = frozenset(
    {
        "soho", "cbd", "app", "api", "vip", "gps", "tcl", "gdp", "ok", "hr", "ai", "id",
        "sms", "pdf", "json", "http", "https", "rest", "jwt", "rbac", "kms", "pii", "dsar",
        "fulltime", "parttime", "undecided", "none", "holding", "processing", "unknown",
        "building", "tower", "plaza", "center", "centre", "road", "street", "avenue", "room",
        "floor", "unit", "block", "zone", "district", "city", "china", "beijing",
        "shanghai", "guangzhou", "shenzhen", "hangzhou", "chengdu", "wuhan", "nanjing",
        "rider", "delivery", "station", "booking", "interview", "salary", "order", "phone",
        "mobile", "address", "card", "bank", "wechat", "alipay", "meituan", "eleme",
        "hello", "hi", "thanks", "please", "sorry", "yes", "no", "good", "morning",
        "afternoon", "evening", "today", "tomorrow", "monday", "tuesday", "wednesday",
        "thursday", "friday", "saturday", "sunday", "january", "february", "march",
        "april", "may", "june", "july", "august", "september", "october", "november", "december",
        "the", "and", "for", "with", "from", "this", "that", "here", "there", "name",
        "my", "is", "am", "are", "was", "were", "have", "has", "can", "will", "want",
        "looking", "applying", "apply", "job", "work", "rider", "ebike", "health",
    }
)

_FULLWIDTH_TRANS = str.maketrans(
    "０１２３４５６７８９ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰＱＲＳＴＵＶＷＸＹＺａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ－—–＿　",
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz---- ",
)


def normalize_digits(text: str) -> str:
    """Convert fullwidth ASCII digits/letters/hyphens to ASCII equivalents."""
    return text.translate(_FULLWIDTH_TRANS)


def validate_cn_id_card(raw: str) -> bool:
    """Validate an 18-digit PRC Resident Identity Card per GB 11643-1999."""
    cleaned = re.sub(r"[\s\-_]+", "", normalize_digits(raw)).upper()
    if len(cleaned) != 18:
        return False
    if not re.fullmatch(r"\d{17}[\dX]", cleaned):
        return False
    if cleaned[:2] not in VALID_PROVINCE_CODES:
        return False
    year = int(cleaned[6:10])
    month = int(cleaned[10:12])
    day = int(cleaned[12:14])
    if not (1900 <= year <= 2030):
        return False
    try:
        datetime.date(year, month, day)
    except ValueError:
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    total = sum(int(cleaned[i]) * weights[i] for i in range(17))
    return check_map[total % 11] == cleaned[17]


def compute_cn_id_checksum(first17: str) -> str:
    """Compute the 18th checksum character for a 17-digit PRC ID prefix."""
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    total = sum(int(first17[i]) * weights[i] for i in range(17))
    return check_map[total % 11]


def luhn_check(raw: str) -> bool:
    """Validate a bank card number using the ISO/IEC 7812 Luhn algorithm."""
    digits = re.sub(r"[\s\-_]+", "", normalize_digits(raw))
    if not digits.isdigit() or not (16 <= len(digits) <= 19):
        return False
    # Reject trivial repeated digits like 0000... or 1111...
    if len(set(digits)) <= 2:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_phone(value: str) -> str:
    """Mask phone number as 138****8000 per Shared Interface Contract v1."""
    digits = re.sub(r"\D+", "", normalize_digits(value))
    if digits.startswith("86") and len(digits) == 13:
        digits = digits[2:]
    if len(digits) >= 7:
        return f"{digits[:3]}****{digits[-4:]}"
    return "****"


def mask_name(value: str) -> str:
    """Mask name as 王** (Chinese) or J*** S**** (Latin) per Shared Interface Contract v1."""
    s = value.strip()
    if not s:
        return "*"
    if re.search(r"[\u4e00-\u9fff]", s):
        if "·" in s or "•" in s:
            sep = "·" if "·" in s else "•"
            parts = s.split(sep)
            return parts[0][0] + "**"
        if len(s) == 1:
            return "*"
        if len(s) == 2:
            return s[0] + "*"
        return s[0] + "*" * (len(s) - 1)
    # Foreign / Latin name
    tokens = s.split()
    masked_tokens = [
        (t[0] + "*" * max(2, len(t) - 1)) if len(t) > 1 else "*"
        for t in tokens
    ]
    return " ".join(masked_tokens)


def mask_id_card(value: str) -> str:
    """Mask 18-digit PRC ID card keeping first 6 and last 4 chars."""
    cleaned = re.sub(r"[\s\-_]+", "", normalize_digits(value)).upper()
    if len(cleaned) >= 10:
        return f"{cleaned[:6]}{'*' * (len(cleaned) - 10)}{cleaned[-4:]}"
    return "****"


def mask_bank_card(value: str) -> str:
    """Mask bank card keeping first 4 and last 4 digits."""
    digits = re.sub(r"\D+", "", normalize_digits(value))
    if len(digits) >= 8:
        return f"{digits[:4]}{'*' * (len(digits) - 8)}{digits[-4:]}"
    return "****"


def mask_address(value: str) -> str:
    """Keep coarse administrative prefix up to district/street and mask granular details."""
    s = value.strip()
    if not s:
        return "****"
    m = re.match(r"^([\u4e00-\u9fff]{2,8}(?:省|市|自治区|区|县|街道|镇))", s)
    if m:
        return f"{m.group(1)}****"
    return (s[:4] + "****") if len(s) > 4 else "****"


def mask_value(pii_type: str, value: str) -> str:
    """Dispatch masking according to PII type."""
    t = pii_type.lower().strip()
    if t in ("phone", "mobile", "手机号"):
        return mask_phone(value)
    if t in ("name", "姓名"):
        return mask_name(value)
    if t in ("id_card", "idcard", "身份证号"):
        return mask_id_card(value)
    if t in ("bank_card", "bankcard", "银行卡号"):
        return mask_bank_card(value)
    if t in ("address", "详细地址"):
        return mask_address(value)
    s = value.strip()
    if len(s) <= 2:
        return "*" * len(s)
    return s[0] + "*" * (len(s) - 2) + s[-1]
