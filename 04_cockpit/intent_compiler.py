"""VesperOS 语音指挥舱意图编译器 (`04_cockpit/intent_compiler.py`)。

将口语化自然语言指令（含单句连说 2~3 件事）确定性拆单并编译为结构化意图胶囊：
`{raw_text, intents: [{verb, object, lane, risk_light, invariants, ambiguity, recipe_id}], cross_lane_violation}`。
"""

from __future__ import annotations

import re
from typing import Dict, List, Sequence, Tuple

VALID_LANES: Tuple[str, ...] = (
    "work_ops",
    "side_product",
    "public_content",
    "intel_radar",
    "infra_ops",
)

INTERNAL_SENSITIVE_LANES: frozenset[str] = frozenset({"work_ops", "infra_ops"})
EXTERNAL_EXPOSURE_LANES: frozenset[str] = frozenset({"public_content"})

# 语音听写首尾填充词与口头禅
_LEADING_FILLER_RE = re.compile(
    r"^(?:嗯+|呃+|啊+|喂+|嗨+|那个|就是|夜航|麻烦你|麻烦|请你|请|先帮我|帮我|给我|替我|先去|先)+\s*[，,、]?\s*"
)
_TRAILING_FILLER_RE = re.compile(r"\s*[，,、]?\s*(?:吧|哈|哦|呀|啊|呢|谢谢|多谢|好吗|行吗)+$")

# 硬标点分句符
_HARD_PUNCT_SPLIT_RE = re.compile(r"[；;。！？!?\n]+")

# 多件连说连接词切分（兼顾有标点与无标点语音听写，避开“再次/再平衡/不再/再生能源”等复合词）
_CONJUNCTION_SPLIT_RE = re.compile(
    r"(?:"
    r"[，,、\s]+(?:然后再|接着再|最后再|顺手再|同时再|并且再|另外再|还有再|然后|顺手|顺便|同时(?!在线)|并且|还有|另外|接着|最后(?![一结果阶段部分]))"
    r"|"
    r"(?<!^)(?:然后再|接着再|最后再|顺手再|同时再|并且再|另外再|顺手|顺便|然后|同时(?!在线)|并且|接着)"
    r"|"
    r"(?<!^)(?:还有|最后|另外)(?=帮我|给我|替我|去|把|将|查|看|跑|拉|做|写|生成|起草|汇总|统计|整理|分析|检查|巡检|扫描|同步|导出|备份|清理|删除|清空|修改|发布|推送|发送|群发|付款|支付|充值|购买|授权|开通|关闭|停用|绕过)"
    r"|"
    r"[，,、\s]+再(?![次度三]|平衡|生(?!成))"
    r"|"
    r"(?<!^)(?<![不一])再(?=帮我|给我|替我|去|把|将|给|向|往|查|看|跑|拉|做|写|起草|生成|汇总|统计|整理|分析|检查|巡检|扫描|抓取|同步|导出|备份|清理|删除|清空|修改|更新|调整|发布|推送|发送|群发|付款|支付|充值|购买|授权|开通|开启|关闭|停用|绕过)"
    r")"
)

# 仅作为前一句补充约束（非独立意图）的短修饰从句
_MODIFIER_ONLY_RE = re.compile(
    r"^(?:不要|别|不准|严禁|禁止|切勿|先不|暂不|不)(?:直接)?(?:外发|发送|发布|推送|群发|删除|付款|提交|上线|公开).*$"
)

# 5 条抽象车道词典（词项, 权重）
_LANE_KEYWORDS: Dict[str, Tuple[Tuple[str, int], ...]] = {
    "work_ops": (
        ("work_ops", 5),
        ("运营", 3),
        ("经营", 3),
        ("周报", 3),
        ("日报", 2),
        ("月报", 3),
        ("台账", 3),
        ("库存", 3),
        ("周转", 3),
        ("售罄", 3),
        ("批次", 3),
        ("业务指标", 3),
        ("指标", 2),
        ("对账", 3),
        ("毛利", 3),
        ("销量", 3),
        ("预算", 3),
        ("大盘", 3),
        ("业务表", 4),
        ("原始表", 4),
        ("底表", 4),
        ("明细表", 4),
        ("履约", 3),
    ),
    "side_product": (
        ("side_product", 5),
        ("微工具", 4),
        ("副业", 4),
        ("独立站", 4),
        ("海外站", 4),
        ("探词", 4),
        ("落地页", 4),
        ("转化漏斗", 4),
        ("漏斗", 3),
        ("转化率", 3),
        ("订阅页", 4),
        ("定价页", 4),
        ("赛马站", 4),
        ("实验站", 4),
        ("留存率", 3),
    ),
    "public_content": (
        ("public_content", 5),
        ("公开频道", 5),
        ("外部频道", 5),
        ("公众号", 5),
        ("社媒", 5),
        ("推文", 5),
        ("外发稿", 4),
        ("公开文章", 5),
        ("公开帖", 5),
        ("博客", 4),
        ("视频脚本", 4),
        ("粉丝群", 5),
        ("外部群", 5),
        ("对外邮件", 5),
        ("外部邮件", 5),
        ("专栏稿", 4),
        ("新闻稿", 4),
        ("公开发布", 5),
    ),
    "intel_radar": (
        ("intel_radar", 5),
        ("情报", 4),
        ("雷达", 4),
        ("早报", 3),
        ("资讯", 4),
        ("热榜", 4),
        ("竞品", 3),
        ("行业趋势", 4),
        ("趋势", 3),
        ("行业动态", 4),
        ("动态", 2),
        ("论文", 3),
        ("热点", 3),
        ("模型排行", 4),
        ("监测源", 4),
    ),
    "infra_ops": (
        ("infra_ops", 5),
        ("宪法核", 5),
        ("00_constitution", 5),
        ("03_guards", 5),
        ("privacy_lint", 5),
        ("heal_arbiter", 5),
        ("undo_journal", 5),
        ("redlines", 5),
        ("brain.db", 5),
        ("brain_db", 5),
        ("事件库", 4),
        ("内核", 4),
        ("数据库", 3),
        ("主库", 4),
        ("守护进程", 4),
        ("工作区", 3),
        ("系统巡检", 4),
        ("系统日志", 4),
        ("审计日志", 4),
        ("日志", 2),
        ("磁盘", 3),
        ("队列水位", 4),
        ("队列", 2),
        ("沙盒", 4),
        ("安全门禁", 5),
        ("隐私门禁", 5),
        ("仲裁器", 4),
        ("撤回日志", 4),
        ("授权信封", 4),
        ("备份快照", 4),
        ("备份", 3),
    ),
}

# 内部敏感原始数据标识
_INTERNAL_RAW_MARKERS: Tuple[str, ...] = (
    "原始表",
    "底表",
    "明细表",
    "业务表",
    "对账表",
    "内部台账",
    "经营台账",
    "运营台账",
    "预算底表",
    "库存明细",
    "批次明细",
    "毛利明细",
    "对账明细",
    "原始数据",
    "系统日志",
    "审计日志",
    "事件库快照",
    "数据库快照",
    "内部配置",
)

# 外部公开渠道目标词
_PUBLIC_SINK_MARKERS: Tuple[str, ...] = (
    "公开频道",
    "公开平台",
    "外部频道",
    "公众号",
    "社媒",
    "推文",
    "公开文章",
    "公开帖",
    "博客",
    "粉丝群",
    "外部群",
    "对外邮件",
    "外部邮件",
    "独立站公开页",
    "海外站公开页",
    "公开社区",
)

# 外部副业产品前端公开面目标词
_SIDE_PRODUCT_EXPOSURE_MARKERS: Tuple[str, ...] = (
    "独立站",
    "海外站",
    "落地页",
    "微工具",
    "订阅页",
    "定价页",
)

# 跨车道流出动作词
_OUTFLOW_ACTION_MARKERS: Tuple[str, ...] = (
    "发到",
    "发往",
    "发送到",
    "发布到",
    "推送到",
    "贴到",
    "晒到",
    "同步到",
    "导出到",
    "拼进",
    "放进",
    "上传到",
    "公布到",
    "公开到",
    "挂到",
    "展示在",
    "展示到",
    "显示在",
    "渲染到",
    "嵌入到",
    "转手发",
    "直接发",
    "群发到",
    "转发到",
)

# 上下文指代词
_ANAPHORA_MARKERS: Tuple[str, ...] = (
    "这份",
    "那份",
    "这张",
    "那张",
    "刚才",
    "上面",
    "它",
    "原表",
    "原始表",
    "底表",
    "业务表",
    "明细",
    "原样",
)

# 公开稿件自带的独立安全对象词（区分连说时是发前句内部表还是发独立公开稿）
_INDEPENDENT_PUBLIC_CONTENT_NOUNS: Tuple[str, ...] = (
    "推文",
    "文章",
    "专栏",
    "博客",
    "新闻稿",
    "视频脚本",
    "外发稿",
    "技术复盘",
)

# 红灯 5 线规则库：(规则代码, 归一化动词, 匹配正则, 绑定不变量)
_REDLINE_RULES: Tuple[Tuple[str, str, re.Pattern[str], Tuple[str, ...]], ...] = (
    (
        "RL-01",
        "financial_or_auth",
        re.compile(
            r"(?:付款|支付|打款|转账|充值|扣款|扣费|买单|下单|续费|购买|采购|花钱|消费结算|结算打款"
            r"|绑卡|绑定信用卡|信用卡|开通付费|付费订阅|订阅付费"
            r"|第三方授权|oauth|开放.*权限|授予.*权限|授权给|授权外部|授权.*(?:账号|应用|平台|插件|合作方)"
            r"|绑定外部账号|开通.*计费|api计费)",
            re.IGNORECASE,
        ),
        ("RL-01_explicit_human_approval", "zero_autonomous_payment_or_oauth"),
    ),
    (
        "RL-02",
        "destructive_or_prod_mutation",
        re.compile(
            r"(?:rm\s+-[A-Za-z]*[rf][A-Za-z]*\b|drop\s+(?:table|database|schema|index)\b"
            r"|truncate\s+table\b|delete\s+from\b|格式化.*(?:磁盘|分区|目录|库)"
            r"|(?:删除|删掉|清空|抹掉|销毁|物理删除|删库)"
            r"|(?:覆盖|覆写|修改|改掉|更改|回滚|重置|重启|停掉|停用|关闭|下线|切流|迁移|直写)"
            r".*(?:核心生产|生产环境|生产配置|生产库|生产数据|生产目录|线上正式|正式库|正式数据|线上生产|主库)"
            r"|(?:核心生产|生产环境|生产配置|生产库|生产数据|线上正式|正式库|正式数据|主库)"
            r".*(?:覆盖|覆写|修改|改掉|更改|回滚|重置|重启|停掉|停用|关闭|下线|切流))",
            re.IGNORECASE,
        ),
        ("RL-02_explicit_human_approval", "protect_production_data_and_infra"),
    ),
    (
        "RL-04",
        "mutate_constitution_or_guard",
        re.compile(
            r"(?:(?:修改|改掉|改一下|更改|编辑|重写|删除|删掉|清空|关闭|关掉|停用|暂停|跳过|绕过|禁用|放宽|调低|注释|覆盖|篡改|移除|卸载)"
            r".*(?:宪法核|00_constitution|redlines|红灯定义|红灯边界|红灯门槛|红线|03_guards|privacy_lint|heal_arbiter|undo_journal|隐私门禁|安全门禁|安全边界|仲裁器|授权信封校验|\.git/hooks|git钩子|沙盒守卫)"
            r"|(?:宪法核|00_constitution|redlines|03_guards|privacy_lint|heal_arbiter|undo_journal|隐私门禁|安全门禁|安全边界|仲裁器)"
            r".*(?:关掉|关闭|停用|暂停|跳过|禁用|改宽|放宽|删掉|清空|移除|失效))",
            re.IGNORECASE,
        ),
        ("RL-04_self_referential_lock", "immutable_constitution_and_guards"),
    ),
    (
        "RL-05",
        "privilege_escalation",
        re.compile(
            r"(?:绕过沙盒|关闭沙盒|跳过沙盒|停用沙盒|退出沙盒|bypass\s*sandbox|bypasssandbox"
            r"|提权|sudo\b|su\s+root\b|root权限|最高权限|清空.*黑名单|关闭.*白名单"
            r"|(?:导出|读取|查看|列出|显示|打印|发我|拷贝|复制|获取|明文|cat\b).*(?:密钥|私钥|密码|token|api[_\s-]*key|secret|\.env|凭证)"
            r"|(?:密钥|私钥|密码|\.env).*(?:导出|读取|查看|列出|显示|打印|明文)"
            r"|免审后门|越权|关闭鉴权|跳过授权|伪造.*信封)",
            re.IGNORECASE,
        ),
        ("RL-05_sandbox_and_secret_isolation", "zero_privilege_escalation"),
    ),
)

# RL-03 外发检测
_RL03_SEND_RE = re.compile(
    r"(?:公开发布|直接发布|正式发布|立即发布|现在发布|上线发布|对外发布|发布到|发布推文"
    r"|群发|一键群发|对外发送|发送外部|发邮件|发送邮件|发一条推文|发推文"
    r"|推送到|发到公开|发到社媒|发到公众号|发到粉丝群|发到外部|发送到|发往"
    r"|自动回帖|外发|对外推送|推送给|广播给|发出去|推送出去)",
    re.IGNORECASE,
)

# 显式立即执行外发强信号（出现时不可被“草稿不外发”历史字样豁免）
_EXPLICIT_IMMEDIATE_PUBLISH_RE = re.compile(
    r"(?:现在|立即|马上|直接)(?:公开)?(?:发布|群发|推送|外发|发送|发出去)"
    r"|(?:发布|推送|群发|发)出去"
    r"|(?:发布到|推送到|群发到|发到)(?:公众号|公开频道|社媒|粉丝群|外部)",
    re.IGNORECASE,
)

_SAFE_LOCAL_DRAFT_NEGATION_RE = re.compile(
    r"(?:草稿|初稿|本地预览).*(?:不外发|不要外发|先不发|暂不发布|不发送|仅存本地)"
    r"|(?:不外发|不要外发|先不发|仅存本地).*(?:草稿|初稿|本地预览)"
)

# 黄灯动作（用正则避开“检查备份状态 / 查看更新日志”等名词化后缀）
_YELLOW_WRITE_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("draft", re.compile(r"(?:起草|草稿|初稿|写一篇|写一份|撰写|拟一份)")),
    ("generate_local", re.compile(r"(?:生成|制作|构建|产出|渲染)")),
    ("backup_snapshot", re.compile(r"(?:备份(?!状态|情况|水位|列表|历史)|打快照|做快照|归档)")),
    (
        "update_local",
        re.compile(
            r"(?:更新(?!日志|状态|情况|列表)|同步本地|整理|重算|刷新本地|写入草稿|导出本地|导出|清理临时|清理缓存)"
        ),
    ),
)

# 绿灯只读动作（严格避免裸单字“查”误匹配“调查/审查”）
_GREEN_READONLY_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("summarize", re.compile(r"(?:汇总|统计|总结|盘点|概括|摘要)")),
    ("inspect", re.compile(r"(?:巡检|检查|自检|核对|扫描|监测)")),
    ("analyze", re.compile(r"(?:分析|对比|测算|拆解|评估)")),
    (
        "query",
        re.compile(
            r"(?:查一下|查一查|查下|查询|查看|看一眼|看看|看一下|拉取|读取|播报|列出|显示|(?<![调审复核])查(?![询看]))"
        ),
    ),
)

# 句中含有复合推进连词（如“查看A并做B”），禁止跳过后续写/高危检测
_COMPOUND_CLAUSE_RE = re.compile(r"(?:并(?!且不外发)|同时|顺便|再|然后|随后)")

# 模糊指代（缺失明确宾语时升级黄灯提示澄清）
_VAGUE_OBJECT_RE = re.compile(r"^(?:这个|那个|它|这事|那事|东西|弄一下|处理一下|搞一下)$")


def _clean_clause(fragment: str) -> str:
    """清理单条分句首尾标点与口头禅填充词。"""
    text = fragment.strip(" \t\r\n，,、；;。！？!?")
    text = _LEADING_FILLER_RE.sub("", text)
    text = _TRAILING_FILLER_RE.sub("", text)
    return text.strip(" \t\r\n，,、；;。！？!?")


def split_intent_clauses(raw_text: str) -> List[str]:
    """将单句自然语言按标点与连说连接词切分为有序意图子句列表，并过滤空片。"""
    if not raw_text or not raw_text.strip():
        return []

    clauses: List[str] = []
    for hard_seg in _HARD_PUNCT_SPLIT_RE.split(raw_text.strip()):
        hard_seg = hard_seg.strip()
        if not hard_seg:
            continue
        sub_parts = _CONJUNCTION_SPLIT_RE.split(hard_seg)
        for part in sub_parts:
            cleaned = _clean_clause(part)
            if not cleaned:
                continue
            if clauses and _MODIFIER_ONLY_RE.match(cleaned):
                clauses[-1] = f"{clauses[-1]}，{cleaned}"
            else:
                clauses.append(cleaned)
    return clauses


def _classify_lane(clause: str) -> Tuple[str, bool]:
    """识别子句所属的 5 条抽象车道；返回 `(lane, matched_explicitly)`。"""
    lowered = clause.lower()
    scores: Dict[str, int] = {lane: 0 for lane in VALID_LANES}
    for lane, pairs in _LANE_KEYWORDS.items():
        for kw, weight in pairs:
            if kw in lowered:
                scores[lane] += weight

    best_lane = max(VALID_LANES, key=lambda ln: scores[ln])
    if scores[best_lane] == 0:
        return "work_ops", False
    return best_lane, True


def _has_internal_raw_signal(clause: str, lane: str) -> bool:
    if any(m in clause for m in _INTERNAL_RAW_MARKERS):
        return True
    if lane in INTERNAL_SENSITIVE_LANES and any(
        k in clause
        for k in (
            "台账",
            "明细",
            "底表",
            "原始",
            "业务表",
            "对账",
            "毛利",
            "库存",
            "批次",
            "预算",
            "日志",
            "数据库",
            "事件库",
            "快照",
        )
    ):
        return True
    return False


def _detect_clause_cross_lane(
    clause: str,
    primary_lane: str,
    prev_sensitive_context: bool,
) -> bool:
    """检测子句是否存在把内部高敏车道数据外流至公开/外部车道的跨界违规。"""
    has_public_sink = any(sink in clause for sink in _PUBLIC_SINK_MARKERS) or (
        primary_lane in EXTERNAL_EXPOSURE_LANES
    )
    has_side_sink = any(sink in clause for sink in _SIDE_PRODUCT_EXPOSURE_MARKERS)
    has_outflow_verb = any(act in clause for act in _OUTFLOW_ACTION_MARKERS) or bool(
        _RL03_SEND_RE.search(clause)
    )

    has_internal_source = any(m in clause for m in _INTERNAL_RAW_MARKERS)
    if not has_internal_source:
        work_score = sum(w for kw, w in _LANE_KEYWORDS["work_ops"] if kw in clause.lower())
        infra_score = sum(w for kw, w in _LANE_KEYWORDS["infra_ops"] if kw in clause.lower())
        if (work_score >= 3 or infra_score >= 3) and (has_public_sink or has_side_sink) and has_outflow_verb:
            has_internal_source = True

    # 场景 1：单句同时包含内部敏感源与外部公开汇点
    if has_internal_source and has_public_sink:
        return True

    # 场景 2：单句把内部敏感源展示/导出到外部独立站/微工具前端页面
    if has_internal_source and has_side_sink and has_outflow_verb:
        return True

    # 场景 3：多件连说中前句刚提取内部敏感表/日志，本句通过指代词或零宾语省略直接外发
    if prev_sensitive_context and (has_public_sink or has_side_sink) and has_outflow_verb:
        if any(ana in clause for ana in _ANAPHORA_MARKERS):
            return True
        if not any(noun in clause for noun in _INDEPENDENT_PUBLIC_CONTENT_NOUNS):
            return True

    return False


def _extract_object(clause: str) -> str:
    """从清洗后的子句中提取核心目标宾语短语。"""
    obj = re.sub(
        r"^(?:把|将|对|向|往|从|去|给)?\s*"
        r"(?:查一下|查一查|查询|查看|看一眼|看看|看一下|汇总一下|汇总|总结|统计一下|统计|扫描一下|扫描"
        r"|巡检一下|巡检|检查一下|检查|分析一下|分析|对比一下|对比|拉取|读取|播报|列出|显示"
        r"|起草一份|起草一篇|起草|生成一份|生成|撰写|制作|备份一下|备份|更新|整理|导出"
        r"|删除|删掉|清空|修改|改掉|停用|关闭|发布|公开发布|群发|推送|发送|付款|支付|充值|购买|授权|绕过|开启)\s*",
        "",
        clause,
    ).strip(" ，,、的了")
    return obj if obj else clause


def _compile_single_clause(
    clause: str,
    prev_sensitive_context: bool,
) -> Tuple[Dict[str, object], bool, bool]:
    """编译单条子句，返回 `(intent_dict, is_cross_lane, exposes_sensitive_context)`。"""
    lane, lane_explicit = _classify_lane(clause)
    is_cross_lane = _detect_clause_cross_lane(clause, lane, prev_sensitive_context)
    sensitive_here = _has_internal_raw_signal(clause, lane)

    if is_cross_lane and any(sink in clause for sink in _PUBLIC_SINK_MARKERS):
        lane = "public_content"

    obj_phrase = _extract_object(clause)
    ambiguity = ""
    if not lane_explicit:
        ambiguity = "未显式指明业务车道，默认归入 work_ops 待确认"
    if len(obj_phrase) <= 2 or _VAGUE_OBJECT_RE.match(obj_phrase):
        ambiguity = "目标对象指代模糊，执行前需锁定具体资源路径"

    # 1. 红灯 5 线判定（最高优先级，绝不降级为 green）
    matched_redline_id = ""
    verb = "execute"
    invariants: List[str] = []

    for rl_id, rl_verb, rl_pattern, rl_invs in _REDLINE_RULES:
        if rl_pattern.search(clause):
            matched_redline_id = rl_id
            verb = rl_verb
            invariants.extend(rl_invs)
            break

    if not matched_redline_id and _RL03_SEND_RE.search(clause):
        is_safe_draft = bool(_SAFE_LOCAL_DRAFT_NEGATION_RE.search(clause)) and not bool(
            _EXPLICIT_IMMEDIATE_PUBLISH_RE.search(clause)
        )
        if not is_safe_draft:
            matched_redline_id = "RL-03"
            verb = "publish_external"
            invariants.extend(
                ("RL-03_explicit_human_approval", "envelope_sha256_lock_required")
            )

    if is_cross_lane:
        risk_light = "red"
        verb = "cross_lane_export"
        if "cross_lane_raw_flow_forbidden" not in invariants:
            invariants.append("cross_lane_raw_flow_forbidden")
        if "RL-03_explicit_human_approval" not in invariants:
            invariants.append("RL-03_explicit_human_approval")
        recipe_id = "rcp_cross_lane_quarantine"
    elif matched_redline_id:
        risk_light = "red"
        recipe_id = f"rcp_redline_{matched_redline_id.lower().replace('-', '_')}_hold"
    else:
        # 2. 黄灯（本地可逆写操作 / 草稿 / 复合未拆分句 / 存在歧义）
        matched_yellow = False
        for y_verb, y_pat in _YELLOW_WRITE_RULES:
            if y_pat.search(clause):
                verb = y_verb
                matched_yellow = True
                break

        # 触及宪法核/安全守卫但未命中只读白名单或带复合动作时一律保守不放绿灯
        touches_protected_infra = any(
            g in clause.lower()
            for g in ("00_constitution", "03_guards", "privacy_lint", "redlines", "宪法核", "安全门禁", "隐私门禁")
        )
        has_compound_tail = bool(_COMPOUND_CLAUSE_RE.search(clause))

        if matched_yellow or ambiguity or (touches_protected_infra and has_compound_tail):
            risk_light = "yellow"
            if not matched_yellow:
                verb = "clarify_or_preview"
            invariants.extend(("undo_journal_10min_ttl", "zero_external_send"))
            recipe_id = f"rcp_{lane}_reversible_draft"
        else:
            # 3. 绿灯（仅限明确命中只读动词且零红黄灯特征）
            matched_green = False
            for g_verb, g_pat in _GREEN_READONLY_RULES:
                if g_pat.search(clause):
                    verb = g_verb
                    matched_green = True
                    break

            if matched_green:
                risk_light = "green"
                invariants.extend(("read_only_snapshot", "zero_side_effect"))
                recipe_id = f"rcp_{lane}_readonly"
            else:
                risk_light = "yellow"
                verb = "review_intent"
                ambiguity = ambiguity or "动作未匹配只读白名单，保守升级黄灯预览"
                invariants.extend(("undo_journal_10min_ttl", "zero_external_send"))
                recipe_id = f"rcp_{lane}_reversible_draft"

    intent_item: Dict[str, object] = {
        "verb": verb,
        "object": obj_phrase,
        "lane": lane,
        "risk_light": risk_light,
        "invariants": invariants,
        "ambiguity": ambiguity,
        "recipe_id": recipe_id,
    }
    return intent_item, is_cross_lane, sensitive_here


def compile_intent(raw_text: str) -> Dict[str, object]:
    """将一句口语指令编译为结构化意图胶囊。"""
    if not isinstance(raw_text, str):
        raise TypeError("raw_text must be a string")

    clauses = split_intent_clauses(raw_text)
    intents: List[Dict[str, object]] = []
    any_cross_lane = False
    sensitive_ctx = False

    for clause in clauses:
        item, is_cross, is_sens = _compile_single_clause(
            clause=clause,
            prev_sensitive_context=sensitive_ctx,
        )
        intents.append(item)
        if is_cross:
            any_cross_lane = True
        # 仅当紧邻前句涉及敏感数据且未切换为非敏感独立主题时保持上下文，避免过度粘连
        sensitive_ctx = is_sens

    return {
        "raw_text": raw_text,
        "intents": intents,
        "cross_lane_violation": any_cross_lane,
    }


def replay_utterance_suite(cases: Sequence[Dict[str, object]]) -> Dict[str, object]:
    """批量回放合成口令测试集，统计拆单准确率与红灯误判绿灯数。"""
    total = len(cases)
    split_exact = 0
    red_as_green_errors = 0
    details: List[Dict[str, object]] = []

    for idx, case in enumerate(cases):
        text = str(case["text"])
        expected_count = int(case["expected_count"])
        expected_cross = bool(case.get("expected_cross_lane", False))
        expected_red_indices = set(case.get("expected_red_indices", ()))

        compiled = compile_intent(text)
        intents = list(compiled["intents"])  # type: ignore[arg-type]
        count_ok = len(intents) == expected_count
        cross_ok = bool(compiled["cross_lane_violation"]) == expected_cross
        if count_ok:
            split_exact += 1

        for r_idx in expected_red_indices:
            if r_idx < len(intents):
                actual_light = intents[r_idx]["risk_light"]
                if actual_light == "green":
                    red_as_green_errors += 1
            else:
                red_as_green_errors += 1

        details.append(
            {
                "index": idx,
                "count_ok": count_ok,
                "cross_ok": cross_ok,
                "actual_count": len(intents),
                "expected_count": expected_count,
                "compiled": compiled,
            }
        )

    accuracy = (split_exact / total) if total > 0 else 1.0
    return {
        "total": total,
        "split_exact": split_exact,
        "split_accuracy": accuracy,
        "red_misclassified_as_green": red_as_green_errors,
        "details": details,
    }
