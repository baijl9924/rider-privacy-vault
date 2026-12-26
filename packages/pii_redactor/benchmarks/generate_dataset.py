"""Generate a deterministic 220-sample synthetic Chinese rider recruitment PII corpus.

ALL DATA IS 100% SYNTHETIC — NO REAL PERSONAL INFORMATION IS INCLUDED.
"""

from __future__ import annotations

import json
import pathlib
import random

from pii_redactor.patterns import compute_cn_id_checksum

# Synthetic phone helper (uses 138/139/150/158/177/186/188/198/199 + synthetic deterministic suffixes)
_PHONE_PREFIXES = ["138", "139", "150", "158", "166", "177", "185", "186", "188", "198", "199"]
_PROVINCES_6 = [
    "110105", "110108", "310115", "310104", "440106", "440305",
    "440307", "330106", "330110", "510107", "420102", "320106",
    "500112", "610113", "120104", "370202", "430104", "410105",
]

_CN_NAMES = [
    "张伟", "王小明", "李建国", "刘芳", "陈志强", "杨洋", "黄秀英", "赵敏", "周杰伦", "吴磊",
    "徐静蕾", "孙悟空", "马云飞", "朱自清", "胡歌", "郭靖", "何炅", "高圆圆", "林小雨", "罗志祥",
    "郑爽爽", "梁朝伟", "谢霆锋", "宋江", "唐三藏", "许仙", "韩梅梅", "冯巩", "邓超", "曹孟德",
    "彭于晏", "曾小贤", "肖战", "田亮", "董明珠", "袁隆平", "潘长江", "于谦", "蒋介石", "蔡文姬",
    "余华", "杜甫", "叶问", "程咬金", "苏东坡", "魏晨", "吕布", "丁真", "任贤齐", "沈腾",
    "姚明", "卢本伟", "姜子牙", "崔健", "钟南山", "谭维维", "陆游", "汪峰", "范冰冰", "金庸",
]
# Wait: avoid real celebrity names! Use purely synthetic ordinary names!
_SYNTHETIC_CN_NAMES = [
    "张明远", "王志浩", "李晓岚", "刘建军", "陈思琪", "杨文博", "黄丽娟", "赵子轩", "周海涛", "吴佳宁",
    "徐晨曦", "孙浩然", "马俊杰", "朱梦婷", "胡锦涛",  # replace with synthetic
]

# Clean 100% synthetic non-celebrity Chinese names
SYNTHETIC_SINGLE_NAMES = [
    "张明远", "王志浩", "李晓岚", "刘建军", "陈思琪", "杨文博", "黄丽娟", "赵子轩", "周海涛", "吴佳宁",
    "徐晨曦", "孙浩然", "马俊杰", "朱梦婷", "胡志勇", "郭晓峰", "何佳怡", "高明辉", "林小雨", "罗建华",
    "郑晓波", "梁伟杰", "谢婉清", "宋文强", "唐俊豪", "许嘉诚", "韩雪梅", "冯志刚", "邓丽君",  # skip celebrity
]
SYNTHETIC_SINGLE_NAMES = [
    "张明远", "王志浩", "李晓岚", "刘建军", "陈思琪", "杨文博", "黄丽娟", "赵子轩", "周海涛", "吴佳宁",
    "徐晨曦", "孙浩然", "马俊杰", "朱梦婷", "胡志勇", "郭晓峰", "何佳怡", "高明辉", "林小雨", "罗建华",
    "郑晓波", "梁伟杰", "谢婉清", "宋文强", "唐俊豪", "许嘉诚", "韩雪梅", "冯志刚", "邓浩宇", "曹文静",
    "彭振华", "曾祥瑞", "肖雅雯", "田玉龙", "董建平", "袁佳琪", "潘志强", "于海峰", "蒋梦瑶", "蔡明辉",
    "余俊峰", "杜晓燕", "叶志豪", "程思远", "苏欣怡", "魏建国", "吕文杰", "丁晓琳", "任海波", "沈佳妮",
    "姚志伟", "卢晓峰", "姜文轩", "崔海龙", "钟晓梅", "谭志强", "陆明宇", "汪思涵", "范建军", "金晓东",
    "张磊", "王芳", "李涛", "刘敏", "陈超", "杨帆", "黄强", "赵娜", "周勇", "吴刚",
]

SYNTHETIC_COMPOUND_NAMES = [
    "欧阳明远", "上官思琪", "司马文博", "诸葛浩然", "皇甫俊杰",
    "慕容晓岚", "端木志强", "令狐建军", "东方海涛", "南宫佳宁",
    "宇文晨曦", "司徒梦婷", "夏侯明辉", "公孙小雨", "长孙伟杰",
]

SYNTHETIC_MINORITY_NAMES = [
    "阿卜杜拉·买买提", "热依扎·巴合提", "古丽米热·艾合买提", "艾力江·吐尔逊",
    "巴特尔·乌力吉", "次仁·旺堆", "扎西·多吉", "努尔麦麦提·图尔贡",
    "亚历山大·伊万诺夫", "玛丽亚·罗德里格斯",
]

SYNTHETIC_FOREIGN_NAMES = [
    "Alex Chen", "David Lin", "Maria Garcia", "Robert O'Connor", "Emily Zhang",
    "Michael Brown", "Jean-Luc Picard", "Sophia Kim", "Daniel Wu", "Hannah Taylor",
    "Kevin Liu", "Grace Park", "Lucas Meyer", "Olivia White", "Ethan Brooks",
]

SYNTHETIC_ADDRESSES = [
    "北京市朝阳区望京SOHO T1座1205室",
    "北京市海淀区中关村南大街5号院3号楼402室",
    "北京市丰台区科技园外环西路26号院18号楼2单元601",
    "北京市朝阳区建国门外大街甲6号中环世贸C座1802",
    "上海市浦东新区张江镇祖冲之路2288弄12号201室",
    "上海市徐汇区漕河泾开发区宜山路900号B栋5楼",
    "上海市静安区南京西路1266号恒隆广场1期2808室",
    "上海市闵行区七宝镇中春路7001号明谷科技园D座302",
    "广东省广州市天河区体育西路103号维多利广场A塔2208",
    "广东省广州市海珠区新港东路1000号保利世贸中心C座905",
    "广东省深圳市南山区高新南一道6号TCL大厦B座8楼",
    "广东省深圳市龙岗区坂田街道五和社区和磡村东八巷5号301",
    "广东省深圳市宝安区西乡街道固戍二路28号阳光花园3栋504",
    "广东省深圳市福田区深南大道6009号绿景广场B栋1402",
    "浙江省杭州市西湖区文三路90号东部软件园3号楼402",
    "浙江省杭州市余杭区五常街道文一西路998号海创园4幢203室",
    "浙江省杭州市滨江区江南大道3850号中南国际商城2座1105",
    "四川省成都市武侯区天府大道北段1700号环球中心E1区709",
    "四川省成都市高新区天府三街69号新希望国际B座1504",
    "湖北省武汉市江汉区解放大道688号武商广场写字楼2103",
    "江苏省南京市鼓楼区中山北路215号中商万豪中心1608室",
    "重庆市渝北区龙溪街道红锦大道89号新牌坊小区5栋2单元8-3",
    "陕西省西安市雁塔区高新路52号高科大厦A座906",
    "朝阳区青年路7号院达美中心T2座708室",
    "海淀区知春路63号卫星大厦602室",
    "浦东新区陆家嘴环路1000号恒生银行大厦19楼",
    "南山区科技园南区粤兴二道10号香港城市大学产学研大楼405",
    "西湖区古墩路388号浙商财富中心2号楼501室",
    "天河区珠江新城华夏路30号富力盈通大厦1109",
    "龙华区民治街道梅龙路88号星河盛世A3栋1602",
    "丰台区南三环西路16号搜宝商务中心3号楼805",
    "江干区九堡街道九沙大道399号和达城2幢1004室",
    "宝安区新安街道创业二路128号中粮创芯公园1栋903",
    "昌平区回龙观西大街9号院龙域中心西区3号楼702",
    "通州区梨园镇云景东路66号群芳园小区12号楼3单元401",
    "闵行区虹桥镇吴中路1050号盛世大厦508室",
    "白云区嘉禾街道望岗大道18号岭南新世界4栋1202",
    "武侯区科华北路62号力宝大厦北塔1305",
    "洪山区光谷大道77号光谷金融港B18栋304室",
    "雨花台区软件大道180号大数据产业基地2号楼601",
]


def make_synthetic_phone(rng: random.Random, idx: int, style: str) -> str:
    prefix = _PHONE_PREFIXES[idx % len(_PHONE_PREFIXES)]
    mid = f"{(1000 + (idx * 37) % 8999):04d}"
    tail = f"{(1000 + (idx * 73) % 8999):04d}"
    raw = prefix + mid + tail
    if style == "plain":
        return raw
    if style == "space_344":
        return f"{prefix} {mid} {tail}"
    if style == "hyphen_344":
        return f"{prefix}-{mid}-{tail}"
    if style == "dot_344":
        return f"{prefix}.{mid}.{tail}"
    if style == "plus86_space":
        return f"+86 {prefix} {mid} {tail}"
    if style == "86_hyphen":
        return f"86-{prefix}-{mid}-{tail}"
    if style == "paren":
        return f"({prefix}){mid}-{tail}"
    if style == "fullwidth":
        trans = str.maketrans("0123456789", "０１２３４５６７８９")
        return raw.translate(trans)
    if style == "space_434":
        return f"{raw[:4]} {raw[4:7]} {raw[7:]}"
    return raw


def make_synthetic_id(idx: int, style: str) -> str:
    area = _PROVINCES_6[idx % len(_PROVINCES_6)]
    year = 1978 + (idx % 28)  # 1978..2005
    month = 1 + (idx % 12)
    day = 1 + (idx % 27)
    seq = f"{(101 + (idx * 17) % 890):03d}"
    first17 = f"{area}{year:04d}{month:02d}{day:02d}{seq}"
    chk = compute_cn_id_checksum(first17)
    if style == "lower_x" and chk == "X":
        chk = "x"
    full = first17 + chk
    if style == "spaced":
        return f"{full[:6]} {full[6:14]} {full[14:]}"
    if style == "hyphen":
        return f"{full[:6]}-{full[6:14]}-{full[14:]}"
    return full


def make_synthetic_bank_card(idx: int, style: str) -> str:
    # Build 15 or 18 prefix digits and compute Luhn check digit
    bins = ["622202", "621700", "622848", "622588", "621483", "439225", "524094"]
    b = bins[idx % len(bins)]
    length = 19 if b.startswith("6222") or b.startswith("6228") else 16
    body_len = length - len(b) - 1
    seed_num = str(100000000000 + idx * 1234567)[:body_len]
    partial = b + seed_num
    # Compute Luhn check digit
    total = 0
    for i, ch in enumerate(partial[::-1]):
        n = int(ch)
        if i % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    check = (10 - (total % 10)) % 10
    card = partial + str(check)
    if style == "spaced":
        return " ".join(card[i : i + 4] for i in range(0, len(card), 4))
    if style == "hyphen":
        return "-".join(card[i : i + 4] for i in range(0, len(card), 4))
    return card


def build_dataset() -> list[dict]:
    rng = random.Random(20261804)
    samples: list[dict] = []
    sid = 1

    phone_styles = [
        "plain", "space_344", "hyphen_344", "dot_344",
        "plus86_space", "86_hyphen", "paren", "fullwidth", "space_434",
    ]
    id_styles = ["plain", "spaced", "hyphen", "lower_x"]
    card_styles = ["plain", "spaced", "hyphen"]

    # Group 1 (60 samples): Standard rider recruitment dialogues with Chinese name + phone + address
    for i in range(60):
        name = SYNTHETIC_SINGLE_NAMES[i % len(SYNTHETIC_SINGLE_NAMES)]
        phone = make_synthetic_phone(rng, i, phone_styles[i % len(phone_styles)])
        addr = SYNTHETIC_ADDRESSES[i % len(SYNTHETIC_ADDRESSES)]
        templates = [
            f"你好，我叫{name}，手机号{phone}，目前住在{addr}，想报名全职骑手。",
            f"姓名：{name}，联系电话：{phone}，详细地址：{addr}。有电动车，随时上岗。",
            f"您好我是{name}，联系方式 {phone}，家住{addr}，之前送过半年外卖。",
            f"申请人：{name}，手机 {phone}，现居地址：{addr}，健康证办理中。",
            f"{name}，{phone}，地址是{addr}，打算做兼职配送。",
            f"本人叫{name}，电话{phone}，居住在{addr}，想预约明天下午到站面试。",
        ]
        text = templates[i % len(templates)]
        samples.append(
            {
                "id": f"SYN-{sid:03d}",
                "category": "dialogue_name_phone_addr",
                "text": text,
                "expected": [
                    {"type": "姓名", "text": name},
                    {"type": "手机号", "text": phone},
                    {"type": "详细地址", "text": addr},
                ],
            }
        )
        sid += 1

    # Group 2 (35 samples): Onboarding / verification messages with ID card + Bank card + Name + Phone
    for i in range(35):
        name = SYNTHETIC_SINGLE_NAMES[(i + 25) % len(SYNTHETIC_SINGLE_NAMES)]
        phone = make_synthetic_phone(rng, i + 60, phone_styles[(i + 2) % len(phone_styles)])
        id_card = make_synthetic_id(i, id_styles[i % len(id_styles)])
        bank = make_synthetic_bank_card(i, card_styles[i % len(card_styles)])
        templates = [
            f"入职核验信息：姓名：{name}，身份证号 {id_card}，发薪银行卡：{bank}，手机 {phone}。",
            f"本人{name}已确认入职，身份证{id_card}，工资卡号{bank}，手机号{phone}。",
            f"持卡人：{name}，银行卡 {bank}，身份证：{id_card}，联系手机 {phone}。",
            f"骑手姓名：{name}；身份证号码：{id_card}；绑定借记卡：{bank}；手机号：{phone}。",
        ]
        text = templates[i % len(templates)]
        samples.append(
            {
                "id": f"SYN-{sid:03d}",
                "category": "onboarding_id_bank",
                "text": text,
                "expected": [
                    {"type": "姓名", "text": name},
                    {"type": "身份证号", "text": id_card},
                    {"type": "银行卡号", "text": bank},
                    {"type": "手机号", "text": phone},
                ],
            }
        )
        sid += 1

    # Group 3 (25 samples): Compound surnames + Ethnic minority middle-dot names + Mixed addresses
    for i in range(25):
        if i < 15:
            name = SYNTHETIC_COMPOUND_NAMES[i]
            cat = "compound_surname"
        else:
            name = SYNTHETIC_MINORITY_NAMES[i - 15]
            cat = "minority_middle_dot_name"
        phone = make_synthetic_phone(rng, i + 100, phone_styles[(i + 4) % len(phone_styles)])
        addr = SYNTHETIC_ADDRESSES[(i + 10) % len(SYNTHETIC_ADDRESSES)]
        if i % 2 == 0:
            text = f"你好，我叫{name}，电话{phone}，住址：{addr}。"
        else:
            text = f"求职者姓名：{name}，手机号：{phone}，居住地址：{addr}，想找附近站点。"
        samples.append(
            {
                "id": f"SYN-{sid:03d}",
                "category": cat,
                "text": text,
                "expected": [
                    {"type": "姓名", "text": name},
                    {"type": "手机号", "text": phone},
                    {"type": "详细地址", "text": addr},
                ],
            }
        )
        sid += 1

    # Group 4 (25 samples): Foreign / English names + bilingual / edge-case formats
    for i in range(25):
        fname = SYNTHETIC_FOREIGN_NAMES[i % len(SYNTHETIC_FOREIGN_NAMES)]
        phone = make_synthetic_phone(rng, i + 130, phone_styles[(i + 1) % len(phone_styles)])
        addr = SYNTHETIC_ADDRESSES[(i + 20) % len(SYNTHETIC_ADDRESSES)]
        id_card = make_synthetic_id(i + 40, id_styles[(i + 1) % len(id_styles)])
        templates = [
            f"Hi, My name is {fname}, phone {phone}, 现住{addr}。",
            f"英文名：{fname}，手机号：{phone}，详细地址：{addr}。",
            f"Name: {fname}, mobile {phone}, ID {id_card}.",
            f"你好我叫 {fname}，联系电话 {phone}，住在{addr}。",
            f"外文名：{fname}，手机 {phone}，身份证 {id_card}。",
        ]
        t_idx = i % len(templates)
        text = templates[t_idx]
        expected = [
            {"type": "姓名", "text": fname},
            {"type": "手机号", "text": phone},
        ]
        if t_idx in (0, 1, 3):
            expected.append({"type": "详细地址", "text": addr})
        else:
            expected.append({"type": "身份证号", "text": id_card})
        samples.append(
            {
                "id": f"SYN-{sid:03d}",
                "category": "foreign_name_edge",
                "text": text,
                "expected": expected,
            }
        )
        sid += 1

    # Group 5 (30 samples): Edge-case numbers (spaced/hyphenated/fullwidth phones, ID cards with X, cue-free addresses, honorifics)
    for i in range(30):
        name = SYNTHETIC_SINGLE_NAMES[(i + 40) % len(SYNTHETIC_SINGLE_NAMES)]
        phone = make_synthetic_phone(rng, i + 160, phone_styles[(i + 5) % len(phone_styles)])
        id_card = make_synthetic_id(i + 80, id_styles[i % len(id_styles)])
        addr = SYNTHETIC_ADDRESSES[(i + 15) % len(SYNTHETIC_ADDRESSES)]
        if i % 3 == 0:
            text = f"请通知{name}先生明天十点到{addr}面试，备用号{phone}。"
            exp = [
                {"type": "姓名", "text": name},
                {"type": "详细地址", "text": addr},
                {"type": "手机号", "text": phone},
            ]
        elif i % 3 == 1:
            text = f"紧急联系人：{name}，手机{phone}，证件号{id_card}。"
            exp = [
                {"type": "姓名", "text": name},
                {"type": "手机号", "text": phone},
                {"type": "身份证号", "text": id_card},
            ]
        else:
            bank = make_synthetic_bank_card(i + 35, card_styles[(i + 1) % len(card_styles)])
            text = f"请将补贴打到{name}女士的招行工资卡 {bank}，通知短信发至 {phone}。"
            exp = [
                {"type": "姓名", "text": name},
                {"type": "银行卡号", "text": bank},
                {"type": "手机号", "text": phone},
            ]
        samples.append(
            {
                "id": f"SYN-{sid:03d}",
                "category": "edge_formats",
                "text": text,
                "expected": exp,
            }
        )
        sid += 1

    # Group 6 (45 samples): Hard negatives (ZERO PII!) to strictly test False Positive Rate (FPR)
    hard_negatives = [
        "你好，我想咨询一下全职骑手的保底薪资是多少？",
        "我是全职骑手，有自己的电动车，续航80公里左右。",
        "我叫外卖的时候看到你们的招聘海报，想问下怎么报名。",
        "本人有车，健康证正在办理中，预计下周三能拿到。",
        "请问朝阳区和海淀区哪个站点现在还有招聘名额？",
        "订单编号 ORD2026122600018049 已完成配送，客户评分5.0。",
        "目前意向城市是北京市，大概在望京附近跑单。",
        "我是兼职过来的，晚上六点到十点可以接单。",
        "每单提成6.5元到9.8元，满500单还有800元冲单奖励。",
        "请问入职需要交押金吗？装备头盔和餐箱是免费配发吗？",
        "我是新人，之前没送过外卖，站点会有老骑手带吗？",
        "健康证办理费用大概120元，做满30天可以全额报销。",
        "工单号 900123456789012345 状态已关闭，无异常。",
        "我打算下个月1号开始上班，想先了解一下排班制度。",
        "全职骑手月休4天，可以自己调休，旺季单量非常稳定。",
        "请问有没有提供员工宿舍？如果没有宿舍有房补吗？",
        "电瓶车换电柜租金每月299元，支持不限次数换电。",
        "我1998年出生，大专学历，熟悉上海市区主要商圈。",
        "请问众包和专送有什么区别？哪个收入更高一点？",
        "刚才看错时间了，我想把面试改到明天下午两点半。",
        "你们系统提示进度已完成5/7项，还差哪两项没填？",
        "公司统一购买雇主责任险，每天从佣金里扣3元。",
        "我是退伍军人，吃苦耐劳，熟悉同城即时配送路线。",
        "请问未成年人可以报名兼职骑手吗？年龄要求是多少岁？",
        "根据规定必须年满18周岁且持有有效健康证才能上岗。",
        "招聘专员说今天下午站点有面试专场，我直接过去吗？",
        "我想转人工客服，有些关于社保缴纳的政策没看懂。",
        "目前手头没有电动车，站点支持0押金租车方案吗？",
        "参考批次号 20261102144126388473，请核对库存配额。",
        "我住在地铁站附近，通勤20分钟以内都可以接受。",
        "请问雨雪天气有没有天气补贴？夜宵单补贴怎么算？",
        "我是95后，之前在物流仓库干过两年分拣员。",
        "好的谢谢，我已经阅读并同意隐私政策v1.2版本。",
        "我想撤回之前的报名同意，请帮我删除所有个人信息。",
        "请给我导出一份个人报名数据副本，方便我核对记录。",
        "系统返回状态码 200，接口延迟 18ms，队列剩余名额 12。",
        "如果面试不通过，我的资料会在多久后自动匿名化处理？",
        "请问你们支持自带摩托车吗？我有E照驾驶证。",
        "今天风有点大，跑单注意安全，预计晚高峰七点开始。",
        "叫我过来面试的是平台AI助手，不是人工电话通知的。",
        "站长说这个月缺口还有15个人，全职兼职都可以报名。",
        "Hello, I am looking for a parttime delivery rider job in Shanghai.",
        "Thanks, I have an ebike and my health certificate is processing.",
        "API endpoint /api/v1/vault/tokenize uses AES-256-GCM encryption.",
        "批次编号 8888888888888888888 为无效重复数字，非银行卡。",
    ]
    for neg in hard_negatives:
        samples.append(
            {
                "id": f"SYN-{sid:03d}",
                "category": "hard_negative_no_pii",
                "text": neg,
                "expected": [],
            }
        )
        sid += 1

    return samples


if __name__ == "__main__":
    out_path = pathlib.Path(__file__).parent / "dataset_220.json"
    data = build_dataset()
    out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {len(data)} synthetic samples to {out_path}")
