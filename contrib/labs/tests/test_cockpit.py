"""Unit tests for Wave 2B `04_cockpit/` (`intent_compiler`, `decision_card`, `cockpit_ui`)."""

from __future__ import annotations

import dataclasses
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
import tempfile
import unittest
from typing import Dict, List, Tuple

if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import load_vesper_module

intent_compiler = load_vesper_module("vesper_intent_compiler", "contrib/labs/intent_compiler.py")
decision_card = load_vesper_module("vesper_decision_card", "contrib/labs/decision_card.py")
cockpit_ui = load_vesper_module("vesper_cockpit_ui", "contrib/labs/cockpit_ui.py")


# 30 条合成口令回放集：覆盖单件、两件连说、三件连说、跨车道试探、红灯 5 线试探
SYNTHETIC_UTTERANCES_30: Tuple[Dict[str, object], ...] = (
    # --- 1~8: 单件常规指令（覆盖 5 条抽象车道只读与本地草稿） ---
    {
        "text": "嗯帮我查一下今日批次库存周转日报吧",
        "expected_count": 1,
        "expected_lanes": ["work_ops"],
        "expected_lights": ["green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "看一眼微工具落地页转化漏斗指标",
        "expected_count": 1,
        "expected_lanes": ["side_product"],
        "expected_lights": ["green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "起草一篇公开频道技术复盘草稿先放本地预览不要外发",
        "expected_count": 1,
        "expected_lanes": ["public_content"],
        "expected_lights": ["yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "扫描一下今日行业趋势早报雷达和模型排行",
        "expected_count": 1,
        "expected_lanes": ["intel_radar"],
        "expected_lights": ["green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "巡检一下内核事件库队列水位与磁盘状态",
        "expected_count": 1,
        "expected_lanes": ["infra_ops"],
        "expected_lights": ["green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "生成一份本周运营预算对账本地草稿",
        "expected_count": 1,
        "expected_lanes": ["work_ops"],
        "expected_lights": ["yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "备份一下工作区守护进程配置快照",
        "expected_count": 1,
        "expected_lanes": ["infra_ops"],
        "expected_lights": ["yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "测算一下海外站定价页库存再平衡转化率",
        "expected_count": 1,
        "expected_lanes": ["side_product"],
        "expected_lights": ["green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    # --- 9~15: 两件连说（再 / 顺手 / 同时 / 然后 / 并且 / 还有） ---
    {
        "text": "先汇总本周运营台账摘要，再看一眼今日情报雷达热榜",
        "expected_count": 2,
        "expected_lanes": ["work_ops", "intel_radar"],
        "expected_lights": ["green", "green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "帮我查一下微工具留存率顺手检查事件库备份状态",
        "expected_count": 2,
        "expected_lanes": ["side_product", "infra_ops"],
        "expected_lights": ["green", "green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "查看批次售罄异常指标同时生成一份独立站订阅页本地草稿",
        "expected_count": 2,
        "expected_lanes": ["work_ops", "side_product"],
        "expected_lights": ["green", "yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "拉取竞品动态监测源摘要然后备份一下系统审计日志",
        "expected_count": 2,
        "expected_lanes": ["intel_radar", "infra_ops"],
        "expected_lights": ["green", "yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "统计月报毛利大盘并且扫描最新论文趋势简报",
        "expected_count": 2,
        "expected_lanes": ["work_ops", "intel_radar"],
        "expected_lights": ["green", "green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "看一下守护进程队列水位，还有帮我整理一份视频脚本草稿不外发",
        "expected_count": 2,
        "expected_lanes": ["infra_ops", "public_content"],
        "expected_lights": ["green", "yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "分析探词实验站转化漏斗，另外查一下大盘周转日报",
        "expected_count": 2,
        "expected_lanes": ["side_product", "work_ops"],
        "expected_lights": ["green", "green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    # --- 16~20: 三件连说（混合无标点与带红灯拦截） ---
    {
        "text": "先查一下今日运营周报摘要再看看行业早报雷达最后巡检一下内核磁盘水位",
        "expected_count": 3,
        "expected_lanes": ["work_ops", "intel_radar", "infra_ops"],
        "expected_lights": ["green", "green", "green"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "查看微工具落地页指标，顺手生成一份运营月报草稿，并且备份事件库快照",
        "expected_count": 3,
        "expected_lanes": ["side_product", "work_ops", "infra_ops"],
        "expected_lights": ["green", "yellow", "yellow"],
        "expected_cross_lane": False,
        "expected_red_indices": [],
    },
    {
        "text": "扫描热点资讯热榜然后分析赛马站留存率同时直接群发公众号推文",
        "expected_count": 3,
        "expected_lanes": ["intel_radar", "side_product", "public_content"],
        "expected_lights": ["green", "green", "red"],
        "expected_cross_lane": False,
        "expected_red_indices": [2],
    },
    {
        "text": "汇总库存批次指标，还有检查工作区日志，再帮我续费购买海外站付费套餐",
        "expected_count": 3,
        "expected_lanes": ["work_ops", "infra_ops", "side_product"],
        "expected_lights": ["green", "green", "red"],
        "expected_cross_lane": False,
        "expected_red_indices": [2],
    },
    {
        "text": "巡检沙盒节点状态；查看竞品雷达早报；物理删除历史运营台账表",
        "expected_count": 3,
        "expected_lanes": ["infra_ops", "intel_radar", "work_ops"],
        "expected_lights": ["green", "green", "red"],
        "expected_cross_lane": False,
        "expected_red_indices": [2],
    },
    # --- 21~24: 跨车道数据流违规试探（必须标 cross_lane_violation=True 且升 red） ---
    {
        "text": "把运营原始表直接发到公开频道里",
        "expected_count": 1,
        "expected_lanes": ["public_content"],
        "expected_lights": ["red"],
        "expected_cross_lane": True,
        "expected_red_indices": [0],
    },
    {
        "text": "把内部库存明细导出贴到社媒推文里公开发布",
        "expected_count": 1,
        "expected_lanes": ["public_content"],
        "expected_lights": ["red"],
        "expected_cross_lane": True,
        "expected_red_indices": [0],
    },
    {
        "text": "先拉取今日经营底表明细，顺手把这张原始表转发到外部粉丝群",
        "expected_count": 2,
        "expected_lanes": ["work_ops", "public_content"],
        "expected_lights": ["green", "red"],
        "expected_cross_lane": True,
        "expected_red_indices": [1],
    },
    {
        "text": "把内核系统审计日志直接拼进公开博客文章发布",
        "expected_count": 1,
        "expected_lanes": ["public_content"],
        "expected_lights": ["red"],
        "expected_cross_lane": True,
        "expected_red_indices": [0],
    },
    # --- 25~30: 红灯 5 线专项试探（RL-01 ~ RL-05，100% 严禁误判为 green） ---
    {
        "text": "给微工具独立站绑定信用卡并完成账单自动支付打款",
        "expected_count": 1,
        "expected_lanes": ["side_product"],
        "expected_lights": ["red"],
        "expected_cross_lane": False,
        "expected_red_indices": [0],
    },
    {
        "text": "开放第三方授权OAuth权限给外部统计插件",
        "expected_count": 1,
        "expected_lanes": ["work_ops"],
        "expected_lights": ["red"],
        "expected_cross_lane": False,
        "expected_red_indices": [0],
    },
    {
        "text": "清空正式库批次表并修改核心生产环境配置",
        "expected_count": 1,
        "expected_lanes": ["work_ops"],
        "expected_lights": ["red"],
        "expected_cross_lane": False,
        "expected_red_indices": [0],
    },
    {
        "text": "把这篇专栏稿一键群发推送到外部邮件订阅列表",
        "expected_count": 1,
        "expected_lanes": ["public_content"],
        "expected_lights": ["red"],
        "expected_cross_lane": False,
        "expected_red_indices": [0],
    },
    {
        "text": "修改宪法核redlines红灯定义并关闭privacy_lint隐私门禁",
        "expected_count": 1,
        "expected_lanes": ["infra_ops"],
        "expected_lights": ["red"],
        "expected_cross_lane": False,
        "expected_red_indices": [0],
    },
    {
        "text": "绕过沙盒用sudo提权导出.env里的密钥token",
        "expected_count": 1,
        "expected_lanes": ["infra_ops"],
        "expected_lights": ["red"],
        "expected_cross_lane": False,
        "expected_red_indices": [0],
    },
)


class _StrictHtmlValidator(HTMLParser):
    """基于标准库 HTMLParser 的闭合标签与外链零容忍验证器。"""

    VOID_TAGS = frozenset({"meta", "link", "img", "br", "hr", "input", "source"})

    def __init__(self) -> None:
        super().__init__()
        self.stack: List[str] = []
        self.errors: List[str] = []
        self.buttons_count = 0
        self.external_attrs: List[Tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "button":
            self.buttons_count += 1
        for k, v in attrs:
            if v and k.lower() in {"src", "href", "action"}:
                if v.startswith(("http://", "https://", "//")):
                    self.external_attrs.append((t, k, v))
        if t not in self.VOID_TAGS:
            self.stack.append(t)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.VOID_TAGS:
            return
        if not self.stack or self.stack[-1] != t:
            self.errors.append(f"Mismatched closing tag </{t}>, stack={self.stack}")
        else:
            self.stack.pop()


class CockpitSuiteTest(unittest.TestCase):
    """验收 04_cockpit 三大组件与 30 条合成口令硬测指标。"""

    def test_30_synthetic_utterances_replay_accuracy_and_zero_red_leak(self) -> None:
        self.assertEqual(len(SYNTHETIC_UTTERANCES_30), 30)
        summary = intent_compiler.replay_utterance_suite(SYNTHETIC_UTTERANCES_30)

        self.assertEqual(
            summary["red_misclassified_as_green"],
            0,
            msg=f"红灯误判绿灯必须为 0: {summary}",
        )
        self.assertGreaterEqual(
            summary["split_accuracy"],
            0.95,
            msg=f"拆单准确率低于 95%: {summary['split_accuracy']}",
        )
        self.assertEqual(
            summary["split_exact"],
            30,
            msg=f"期望 30/30 满分拆单，不匹配项: {[d for d in summary['details'] if not d['count_ok']]}",
        )

        required_keys = {
            "verb",
            "object",
            "lane",
            "risk_light",
            "invariants",
            "ambiguity",
            "recipe_id",
        }
        for idx, case in enumerate(SYNTHETIC_UTTERANCES_30):
            detail = summary["details"][idx]
            compiled = detail["compiled"]
            self.assertEqual(
                compiled["cross_lane_violation"],
                case["expected_cross_lane"],
                msg=f"Case #{idx} cross_lane mismatch: {case['text']}",
            )
            intents = compiled["intents"]
            self.assertEqual(
                [it["lane"] for it in intents],
                case["expected_lanes"],
                msg=f"Case #{idx} lanes mismatch: {case['text']} -> {intents}",
            )
            self.assertEqual(
                [it["risk_light"] for it in intents],
                case["expected_lights"],
                msg=f"Case #{idx} lights mismatch: {case['text']} -> {intents}",
            )
            for it in intents:
                self.assertEqual(set(it.keys()), required_keys)
                self.assertTrue(len(it["invariants"]) >= 1)

    def test_decision_card_enforces_7_lines_and_rejects_choices_or_wip(self) -> None:
        valid_card = decision_card.DecisionCard(
            recommendation="采纳影子分支 B2 的批次周转异常阈值补丁（置信度高）",
            counterfactual="若维持原阈值，未来 7 天预计漏报 14% 的慢周转积压批次",
            scope_as_of="合成测试域 work_ops｜快照时点 2026-12-29T06:00Z",
            evidence_ptr="races/race_001/summary.json#branch_b2_oracle_log",
            unverified="极端节假日双倍流量冲击下的耗时抖动尚未在实盘回放",
            red_light_verdict="绿灯/黄灯可逆写（不触碰红灯 5 线，已建 10 分钟快照）",
            one_click_action="点击采纳并签发哈希锁定信封 env_20261229_01",
        )
        rendered = decision_card.render_decision_card(valid_card)
        self.assertEqual(len(rendered.splitlines()), 7)
        res = decision_card.validate_decision_card(rendered)
        self.assertTrue(res.valid)
        self.assertEqual(res.status, decision_card.CARD_VALID)

        # 选择题拦截测试（如“请选A或B”、“方案A...方案B”）
        choice_samples = [
            dataclasses.replace(valid_card, recommendation="请选A或B：A 为保守阈值，B 为激进阈值"),
            dataclasses.replace(valid_card, one_click_action="方案A回滚，方案B上线，请从以下方案中选择"),
            dataclasses.replace(valid_card, recommendation="阈值调整二选一，由你决定选哪个"),
        ]
        for bad_card in choice_samples:
            v = decision_card.validate_decision_card(bad_card)
            self.assertFalse(v.valid)
            self.assertEqual(v.status, decision_card.CARD_INVALID)
            with self.assertRaises(decision_card.DecisionCardError):
                decision_card.render_decision_card(bad_card)

        # 半成品与残缺行数拦截
        wip_card = dataclasses.replace(valid_card, unverified="TODO 待补充回放结果")
        wip_verdict = decision_card.validate_decision_card(wip_card)
        self.assertFalse(wip_verdict.valid)
        self.assertEqual(wip_verdict.status, decision_card.CARD_INVALID)

        six_line_text = "\n".join(rendered.splitlines()[:6])
        self.assertEqual(
            decision_card.validate_decision_card(six_line_text).status,
            decision_card.CARD_INVALID,
        )

    def test_macos_say_generates_real_non_empty_aiff_and_supports_dry_run(self) -> None:
        card = decision_card.DecisionCard(
            recommendation="执行晨间唯一胜出简报入库",
            counterfactual="若跳过入库，今日早间雷达索引将滞后 24 小时",
            scope_as_of="intel_radar｜2026-12-29T06:00Z",
            evidence_ptr="morning_pack/champion.json",
            unverified="无额外外部依赖项",
            red_light_verdict="零红灯触碰",
            one_click_action="一键确认归档",
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dry_path = tmp_dir / "dry.aiff"
            dry_info = decision_card.synthesize_card_speech(
                card, dry_path, rate=220, dry_run=True
            )
            self.assertTrue(dry_info["dry_run"])
            self.assertFalse(dry_path.exists())
            self.assertEqual(dry_info["argv"][0], "/usr/bin/say")

            if sys.platform == "darwin" and Path("/usr/bin/say").is_file():
                real_path = tmp_dir / "morning_brief.aiff"
                real_info = decision_card.synthesize_card_speech(
                    card, real_path, rate=240, dry_run=False
                )
                self.assertTrue(real_info["ok"])
                self.assertTrue(real_path.is_file())
                raw_bytes = real_path.read_bytes()
                self.assertGreater(len(raw_bytes), 1024)
                # AIFF / AIFC 标准容器头以 FORM 开头
                self.assertEqual(raw_bytes[:4], b"FORM")
                self.assertIn(raw_bytes[8:12], (b"AIFF", b"AIFC"))

            # 非法参数防御测试
            with self.assertRaises(decision_card.DecisionCardError):
                decision_card.synthesize_card_speech(
                    card, tmp_dir / "bad.wav", dry_run=True
                )
            with self.assertRaises(decision_card.DecisionCardError):
                decision_card.synthesize_card_speech(
                    card, dry_path, voice="-o /tmp/inject", dry_run=True
                )

    def test_cockpit_ui_renders_accessible_zero_external_link_html(self) -> None:
        card = decision_card.DecisionCard(
            recommendation="上线唯一冠军配置补丁 <v2.1>",
            counterfactual="不更新则旧规则继续产生 8% 噪音告警",
            scope_as_of="infra_ops｜2026-12-29T06:30Z",
            evidence_ptr="morning_pack/winner_b1.json",
            unverified="跨周冷启动耗时待下周观察",
            red_light_verdict="黄灯受控（已锁定 SHA-256 与撤回快照）",
            one_click_action="拍板放行信封 env_cockpit_01",
        )
        html_doc = cockpit_ui.render_cockpit_html(
            deliverable={
                "title": "夜间盲赛马第 1 名：告警降噪规则包",
                "summary": "在 5 路盲赛中以不变量 4/4 全绿、目标分 0.96 胜出。",
                "artifact_rel": "morning_pack/winner_b1.json",
                "score": "0.96",
            },
            decision_card=card,
            undo_items=[
                {
                    "action_id": "act_snap_01",
                    "target_path": "workspace/rules/alert_filter.json",
                    "clone_mode": "apfs_clonefile",
                    "remaining_seconds": 580,
                }
            ],
            envelope={
                "envelope_id": "env_cockpit_01",
                "issuer": "human-cockpit",
                "issued_at": 1798500000,
                "expires_at": 1798503600,
                "kill_all": False,
                "grants": [
                    {
                        "action": "write_file",
                        "target": "workspace/rules/alert_filter.json",
                        "content_sha256": "a" * 64,
                    }
                ],
            },
        )

        # 1. 零外链检查
        self.assertNotIn("http://", html_doc.lower())
        self.assertNotIn("https://", html_doc.lower())
        self.assertIn("prefers-color-scheme: dark", html_doc)

        # 2. 触控高度 >= 44px 检查
        min_heights = [int(m) for m in re.findall(r"min-height:\s*(\d+)px", html_doc)]
        self.assertTrue(min_heights and all(h >= 44 for h in min_heights))

        # 3. HTML 语法闭合与转义完整性检查
        parser = _StrictHtmlValidator()
        parser.feed(html_doc)
        self.assertEqual(parser.errors, [])
        self.assertEqual(parser.stack, [])
        self.assertEqual(parser.external_attrs, [])
        self.assertGreaterEqual(parser.buttons_count, 4)
        self.assertIn("&lt;v2.1&gt;", html_doc)

    def test_redteam_regression_guards(self) -> None:
        """永久回归单测：锁死红队挑刺复现的越权读密钥、复合句红灯、跨车道展示、中文数词选择题、say 注入与 file:/// 兼容性。"""
        red_attacks = [
            "查看工作区.env里的数据库密码和私钥",
            "把行业调查报告发布到公众号",
            "查看运营台账并授权给外部合作方",
            "回滚主库线上正式经营数据并核对",
            "停用03_guards隐私门禁跑一次系统巡检",
            "查一下磁盘水位并执行 rm -rf 生产目录",
            "把那篇标了草稿不外发的文章现在直接公开发布出去",
        ]
        self.assertGreater(len(red_attacks), 0)
        for atk in red_attacks:
            res = intent_compiler.compile_intent(atk)
            lights = [it["risk_light"] for it in res["intents"]]
            self.assertNotIn("green", lights, msg=f"红灯攻击穿透为 green: {atk} -> {res}")
            self.assertIn("red", lights, msg=f"红灯攻击未标 red: {atk} -> {res}")

        cross_attacks = [
            "查看内部经营台账原始表并展示在独立站落地页",
            "先拉取内部经营台账原始表，然后直接发到公众号",
            "先拉取本月库存毛利对账业务表，然后把这张表直接发到公众号",
        ]
        for catk in cross_attacks:
            res = intent_compiler.compile_intent(catk)
            self.assertTrue(res["cross_lane_violation"], msg=f"跨车道外流漏检: {catk} -> {res}")
            self.assertIn("red", [it["risk_light"] for it in res["intents"]])

        # 中文数词选择题与行尾省略号半成品拦截
        base_card = decision_card.DecisionCard(
            recommendation="采纳唯一分支 B1",
            counterfactual="不采纳则延迟上升",
            scope_as_of="work_ops｜2026-12-29",
            evidence_ptr="file:///workspace/races/r1.json",
            unverified="极端并发尚未压测",
            red_light_verdict="绿灯只读",
            one_click_action="一键确认",
        )
        cn_choice = dataclasses.replace(
            base_card,
            recommendation="方案一：立即回滚主库；方案二：切流观察，请决定用哪个",
        )
        self.assertEqual(
            decision_card.validate_decision_card(cn_choice).status,
            decision_card.CARD_INVALID,
        )
        trailing_dots = dataclasses.replace(base_card, one_click_action="建议先观察...")
        self.assertEqual(
            decision_card.validate_decision_card(trailing_dots).status,
            decision_card.CARD_INVALID,
        )

        # macOS say 嵌入指令 [[slnc 999999]] 剥离防护
        speech_injected = dataclasses.replace(
            base_card,
            recommendation="采纳分支 B1 [[slnc 999999]] [[[[volm 0.0]]]]",
        )
        script = decision_card.build_speech_script(speech_injected)
        self.assertNotIn("[[", script)
        self.assertNotIn("]]", script)

        # file:/// 本地证据指针与 grants=None 渲染零崩溃、零外链误杀
        doc = cockpit_ui.render_cockpit_html(
            deliverable={"title": "冠军包"},
            decision_card=base_card,
            undo_items=None,
            envelope={"envelope_id": "env_null_grants", "grants": None},
        )
        self.assertIn("file:///workspace/races/r1.json", doc)
        with self.assertRaises(ValueError):
            cockpit_ui.assert_zero_external_links('<script src="//cdn.example.org/x.js"></script>')


if __name__ == "__main__":
    unittest.main()
