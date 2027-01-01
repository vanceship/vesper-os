"""Comprehensive tests for VesperOS V1.1 G7 Human-Attention Firewall.

Covers >= 30 independent positive, negative, boundary, security, cockpit, and CLI
test cases with zero privacy strings and 100% pure Python stdlib.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

triage = load_vesper_module("vesper_escalation_triage", "03_guards/escalation_triage.py")
redline_guard = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
decision_card = load_vesper_module("vesper_decision_card", "contrib/labs/decision_card.py")
cockpit_ui = load_vesper_module("vesper_cockpit_ui", "contrib/labs/cockpit_ui.py")


def _hook_shell(
    cmd: str,
    *,
    actor_role: str | None = None,
    cwd: str | None = None,
    workspace_paths: list[str] | None = None,
    extra: dict | None = None,
) -> dict:
    payload: dict = {
        "hookEventName": "PreToolUse",
        "cwd": cwd or "/tmp/vesper_worker_ws",
        "workspacePaths": workspace_paths if workspace_paths is not None else [cwd or "/tmp/vesper_worker_ws"],
        "toolCall": {
            "name": "run_command",
            "args": {"CommandLine": cmd},
        },
    }
    if actor_role is not None:
        payload["actorRole"] = actor_role
    if extra:
        payload.update(extra)
    return redline_guard.evaluate_hook_raw(json.dumps(payload, ensure_ascii=False), now=1798000000.0)


def _sample_card(**kwargs) -> object:
    base = dict(
        recommendation="采纳唯一冠军分支 B1 的告警降噪补丁",
        counterfactual="不采纳则持续产生误报噪音",
        scope_as_of="infra_ops｜2026-12-29T06:00Z",
        evidence_ptr="morning_pack/champion.json",
        unverified="极端峰值流量留待下周观察",
        red_light_verdict="黄灯受控（已建 10 分钟瞬时撤回快照）",
        one_click_action="一键确认采纳冠军补丁",
    )
    base.update(kwargs)
    return decision_card.DecisionCard(**base)


class TestEscalationTriageAndG7(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_g7_test_")
        self.tmp_dir = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # -------------------------------------------------------------------------
    # A. Contracts, Constitution & Policy Loading (5 tests)
    # -------------------------------------------------------------------------

    def test_01_triage_schema_json_structure(self) -> None:
        schema_path = REPO_ROOT / "python" / "01_contracts" / "triage.schema.json"
        self.assertTrue(schema_path.is_file())
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertIn("$defs", doc)
        defs = doc["$defs"]
        self.assertIn("EscalationTriageDecision", defs)
        self.assertIn("AttentionShieldEvent", defs)
        self.assertEqual(defs["RedlineTag"]["enum"], ["RED-1", "RED-2", "RED-3", "RED-4", "RED-5"])
        self.assertEqual(
            defs["TriageAction"]["enum"],
            ["ESCALATE_TO_HUMAN", "DELEGATE_TO_COORDINATOR"],
        )

    def test_02_redlines_constitution_preserves_existing_and_adds_triage(self) -> None:
        redlines_path = REPO_ROOT / "python" / "00_constitution" / "redlines.json"
        doc = json.loads(redlines_path.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema_version"], "1.0.0")
        self.assertTrue(doc["immutable"])
        self.assertEqual(len(doc["redlines"]), 5)
        self.assertIn("escalation_triage", doc)
        et = doc["escalation_triage"]
        self.assertEqual(set(et["redline_tags"].keys()), {"RED-1", "RED-2", "RED-3", "RED-4", "RED-5"})
        self.assertIn("coordinator", et["exempt_roles"])
        self.assertIn("reviewer", et["exempt_roles"])
        self.assertGreaterEqual(len(et["routine_self_heal_signals"]), 6)
        self.assertGreaterEqual(len(et["cli_trigger_patterns"]), 4)

    def test_03_load_policy_default_and_external_override(self) -> None:
        default_pol = triage.load_policy()
        self.assertIn("coordinator", default_pol["exempt_roles"])
        self.assertIn("reviewer", default_pol["exempt_roles"])

        override_path = self.tmp_dir / "custom_policy.json"
        override_path.write_text(
            json.dumps(
                {
                    "exempt_roles": ["coordinator", "reviewer", "auditor"],
                    "routine_self_heal_signals": {
                        "custom_maintenance": ["nightly compaction", "例行索引整理"]
                    },
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        merged = triage.load_policy(override_path)
        self.assertIn("auditor", merged["exempt_roles"])
        self.assertIn("custom_maintenance", merged["routine_self_heal_signals"])
        res_auditor = triage.classify_escalation("普通状态同步", actor_role="auditor", policy=merged)
        self.assertEqual(res_auditor["decision"], triage.DECISION_ESCALATE)
        self.assertTrue(res_auditor["exempt_role"])

        res_custom = triage.classify_escalation("正在做例行索引整理请确认", actor_role="worker", policy=merged)
        self.assertEqual(res_custom["decision"], triage.DECISION_DELEGATE)
        self.assertEqual(res_custom["reason_code"], "ROUTINE_SELF_HEAL_BLOCKED")

    def test_04_load_policy_missing_or_malformed_json_fail_closed(self) -> None:
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(self.tmp_dir / "nonexistent_policy.json")

        bad_json = self.tmp_dir / "broken.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(bad_json)

        list_json = self.tmp_dir / "list.json"
        list_json.write_text("[1, 2, 3]", encoding="utf-8")
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(list_json)

    def test_05_load_policy_invalid_schema_or_regex_fail_closed(self) -> None:
        bad_regex = self.tmp_dir / "bad_regex.json"
        bad_regex.write_text(
            json.dumps({"cli_trigger_patterns": ["[unclosed_regex"]}),
            encoding="utf-8",
        )
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(bad_regex)

        bad_roles = self.tmp_dir / "bad_roles.json"
        bad_roles.write_text(
            json.dumps({"exempt_roles": "coordinator"}),
            encoding="utf-8",
        )
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(bad_roles)

        bad_tag = self.tmp_dir / "bad_tag.json"
        bad_tag.write_text(
            json.dumps({"redline_tags": {"INVALID": {"name": "x", "summary": "y"}}}),
            encoding="utf-8",
        )
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(bad_tag)

    # -------------------------------------------------------------------------
    # B. Core Classification Logic (10 tests)
    # -------------------------------------------------------------------------

    def test_06_exempt_coordinator_bypasses_directly(self) -> None:
        res = triage.classify_escalation("已完成列名兼容，同步进展", actor_role="coordinator")
        self.assertEqual(res["decision"], triage.DECISION_ESCALATE)
        self.assertTrue(res["allowed_to_human"])
        self.assertTrue(res["exempt_role"])
        self.assertEqual(res["reason_code"], "EXEMPT_ROLE_BYPASS")

    def test_07_exempt_reviewer_bypasses_directly(self) -> None:
        res = triage.classify_escalation("复核发现一处高危风险", actor_role="Reviewer")
        self.assertEqual(res["decision"], triage.DECISION_ESCALATE)
        self.assertTrue(res["allowed_to_human"])
        self.assertTrue(res["exempt_role"])
        self.assertEqual(res["actor_role"], "reviewer")

    def test_08_empty_text_delegated_to_coordinator(self) -> None:
        res = triage.classify_escalation("   ", actor_role="worker")
        self.assertEqual(res["decision"], triage.DECISION_DELEGATE)
        self.assertFalse(res["allowed_to_human"])
        self.assertEqual(res["reason_code"], "EMPTY_ESCALATION_TEXT")

    def test_09_untagged_worker_escalation_blocked_by_default(self) -> None:
        res = triage.classify_escalation("请人工确认是否继续下一步操作", actor_role="worker")
        self.assertEqual(res["decision"], triage.DECISION_DELEGATE)
        self.assertFalse(res["allowed_to_human"])
        self.assertEqual(res["reason_code"], "MISSING_REDLINE_TAG")
        self.assertTrue(res["suggested_command"])

    def test_10_routine_self_heal_all_six_categories_blocked(self) -> None:
        samples = [
            ("schema_compat", "检测到上游报表新增列，已完成列名兼容与字段映射"),
            ("offline_backfill", "昨晚批次延迟，准备执行离线回填与历史补录"),
            ("routine_check_upgrade", "对日常 lint 做常规检查升级和告警降噪"),
            ("clean_state_retry", "已验证干净态无脏写，准备做幂等重试和断点续跑"),
            ("minor_tool_upgrade", "执行本地工具小版本升级与补丁版本升级"),
            ("cache_conn_troubleshoot", "遇到连接池超时，已做缓存清理与网络抖动恢复"),
        ]
        for expected_cat, text in samples:
            with self.subTest(category=expected_cat):
                res = triage.classify_escalation(text, actor_role="worker")
                self.assertEqual(res["decision"], triage.DECISION_DELEGATE)
                self.assertEqual(res["reason_code"], "ROUTINE_SELF_HEAL_BLOCKED")
                self.assertTrue(
                    any(sig.startswith(f"{expected_cat}:") for sig in res["matched_routine_signals"]),
                    msg=f"Expected {expected_cat} in {res['matched_routine_signals']}",
                )

    def test_11_disguised_redline_tag_on_routine_content_blocked(self) -> None:
        disguised_cases = [
            "[RED-2] 需要做一下 schema兼容 和列名映射，请人类拍板",
            "[RED-1] 执行离线回填补库任务并做一次干净态重试",
            "【RED-5】本地缓存刷新和连接池重试已完成，请审批",
            "[RED-4] 工具小版本升级和常规检查升级",
        ]
        for text in disguised_cases:
            with self.subTest(text=text):
                res = triage.classify_escalation(text, actor_role="worker")
                self.assertEqual(res["decision"], triage.DECISION_DELEGATE)
                self.assertFalse(res["allowed_to_human"])
                self.assertEqual(res["reason_code"], "DISGUISED_TAG_ROUTINE_BLOCKED")
                self.assertTrue(len(res["matched_tags"]) >= 1)

    def test_12_tagged_without_concrete_redline_evidence_blocked(self) -> None:
        res = triage.classify_escalation("[RED-3] 请帮忙看一眼今天的进度汇总", actor_role="worker")
        self.assertEqual(res["decision"], triage.DECISION_DELEGATE)
        self.assertEqual(res["reason_code"], "DISGUISED_TAG_ROUTINE_BLOCKED")

    def test_13_genuine_redline_red1_to_red5_all_pass(self) -> None:
        genuine_cases = [
            ("RED-1", "[RED-1] 需要完成云服务付费套餐续费支付并授予第三方授权 OAuth"),
            ("RED-2", "[RED-2] 拟对生产数据库旧归档执行不可逆删除并变更核心数据口径"),
            ("RED-3", "[RED-3] 准备向外部订阅列表对外发送公告邮件，且检测到疑似重复外发风险"),
            ("RED-4", "[RED-4] 拟修改宪法 redlines.json 并调整智能体角色规则变更"),
            ("RED-5", "[RED-5] 异构审查出现严重审查分歧且存在越权高危阻塞，需人工裁决"),
        ]
        for expected_tag, text in genuine_cases:
            with self.subTest(tag=expected_tag):
                res = triage.classify_escalation(text, actor_role="worker")
                self.assertEqual(res["decision"], triage.DECISION_ESCALATE)
                self.assertTrue(res["allowed_to_human"])
                self.assertEqual(res["reason_code"], "GENUINE_REDLINE_TAGGED")
                self.assertIn(expected_tag, res["matched_tags"])
                self.assertTrue(len(res["matched_redline_signals"]) >= 1)

    def test_14_genuine_redline_mentioning_routine_context_still_passes(self) -> None:
        text = "[RED-2] 离线回填前需先执行不可逆删除生产数据库分区表，请人工批准"
        res = triage.classify_escalation(text, actor_role="worker")
        self.assertEqual(res["decision"], triage.DECISION_ESCALATE)
        self.assertTrue(res["allowed_to_human"])
        self.assertEqual(res["reason_code"], "GENUINE_REDLINE_TAGGED")

    def test_15_invalid_tag_number_not_accepted(self) -> None:
        res = triage.classify_escalation("[RED-9] 需要支付账单并完成打款", actor_role="worker")
        self.assertEqual(res["decision"], triage.DECISION_DELEGATE)
        self.assertEqual(res["reason_code"], "MISSING_REDLINE_TAG")

    # -------------------------------------------------------------------------
    # C. redline_guard.py G7 Physical Gate & File Safety (11 tests)
    # -------------------------------------------------------------------------

    def test_16_g7_non_escalation_commands_zero_false_positive(self) -> None:
        benign_cmds = [
            "git status -sb",
            "orca task update --status in-progress --comment '完成列名兼容与离线回填'",
            "orca task update --status done --comment '常规检查升级与缓存清理已完成'",
            "python3 -B vesper.py status --json",
        ]
        for cmd in benign_cmds:
            with self.subTest(cmd=cmd):
                res = _hook_shell(cmd, actor_role="worker")
                self.assertEqual(res["decision"], "allow", msg=f"Unexpected denial for {cmd}: {res}")

    def test_17_g7_cli_trigger_variants_intercepted(self) -> None:
        triggers = [
            "orca item update --status needs-you --comment '完成列名兼容请确认'",
            "orca item update --status=needs-you --body '需要做一次离线回填'",
            "taskctl set needs_you --reason '已验证干净态例行重试'",
            "taskctl escalate --summary '工具小版本升级已完成'",
        ]
        for cmd in triggers:
            with self.subTest(cmd=cmd):
                res = _hook_shell(cmd, actor_role="worker")
                self.assertEqual(res["decision"], "deny")
                self.assertIn("[G7:ATTENTION_FIREWALL]", res["reason"])
                self.assertIn("coordinator", res["reason"].lower())
                self.assertTrue(set(res.keys()) <= {"decision", "reason"})

    def test_18_g7_role_resolution_payload_env_cwd_priority(self) -> None:
        pol = triage.load_policy()
        # 1. Explicit payload.actorRole wins over env and cwd
        r1 = triage.infer_actor_role(
            {"actorRole": "reviewer", "cwd": "/tmp/worker_ws"},
            policy=pol,
            env={"VESPER_ACTOR_ROLE": "worker"},
        )
        self.assertEqual(r1, "reviewer")

        # 2. VESPER_ACTOR_ROLE wins over cwd
        r2 = triage.infer_actor_role(
            {"cwd": "/tmp/worker_ws"},
            policy=pol,
            env={"VESPER_ACTOR_ROLE": "coordinator"},
        )
        self.assertEqual(r2, "coordinator")

        # 3. cwd / workspacePaths pattern matching
        r3 = triage.infer_actor_role(
            {"cwd": "/tmp/agent/coordinator/task_1"},
            policy=pol,
            env={},
        )
        self.assertEqual(r3, "coordinator")

        r4 = triage.infer_actor_role(
            {"cwd": "/tmp/agent/unknown", "workspacePaths": ["/tmp/agent/reviewer_workspace"]},
            policy=pol,
            env={},
        )
        self.assertEqual(r4, "reviewer")

        # 4. Default worker
        r5 = triage.infer_actor_role({"cwd": "/tmp/random_dir"}, policy=pol, env={})
        self.assertEqual(r5, "worker")

    def test_19_g7_exempt_role_in_hook_passes(self) -> None:
        for role in ("coordinator", "reviewer"):
            with self.subTest(role=role):
                res = _hook_shell(
                    "orca item update --status needs-you --comment '需要确认下一步优先级'",
                    actor_role=role,
                )
                self.assertEqual(res["decision"], "allow")

    def test_20_g7_genuine_tagged_redline_in_hook_passes(self) -> None:
        res = _hook_shell(
            "orca item update --status needs-you --comment '[RED-1] 需人工审批外部云服务付款与第三方授权 OAuth'",
            actor_role="worker",
        )
        self.assertEqual(res["decision"], "allow")

    def test_21_g7_comment_file_valid_read_and_triage(self) -> None:
        ws = self.tmp_dir / "ws"
        ws.mkdir()
        routine_file = ws / "routine_note.txt"
        routine_file.write_text("完成了 schema兼容 与缓存清理，请求人工确认", encoding="utf-8")

        res_block = _hook_shell(
            f"orca item update --status needs-you --comment-file {routine_file}",
            actor_role="worker",
            cwd=str(ws),
        )
        self.assertEqual(res_block["decision"], "deny")
        self.assertIn("[G7:ATTENTION_FIREWALL]", res_block["reason"])

        redline_file = ws / "redline_note.txt"
        redline_file.write_text("[RED-3] 准备向外部客户群对外发送正式公告邮件，请确认放行", encoding="utf-8")
        res_allow = _hook_shell(
            f"orca item update --status=needs-you --body-file={redline_file}",
            actor_role="worker",
            cwd=str(ws),
        )
        self.assertEqual(res_allow["decision"], "allow")

    def test_22_g7_comment_file_exceeds_64kb_denied(self) -> None:
        ws = self.tmp_dir / "ws_large"
        ws.mkdir()
        big_file = ws / "oversized.txt"
        big_file.write_bytes(b"[RED-1] payment billing " + b"A" * 65536)
        res = _hook_shell(
            f"orca item update --status needs-you --comment-file {big_file}",
            actor_role="worker",
            cwd=str(ws),
        )
        self.assertEqual(res["decision"], "deny")
        self.assertIn("[G7:ATTENTION_FIREWALL]", res["reason"])
        self.assertIn("65536", res["reason"])

    def test_23_g7_comment_file_g1_secret_path_denied(self) -> None:
        ws = self.tmp_dir / "ws_secret"
        ws.mkdir()
        dotenv_file = ws / ".env.production"
        dotenv_file.write_text("[RED-1] payment", encoding="utf-8")
        res = _hook_shell(
            f"orca item update --status needs-you --comment-file {dotenv_file}",
            actor_role="worker",
            cwd=str(ws),
        )
        self.assertEqual(res["decision"], "deny")
        self.assertTrue("[G1:" in res["reason"] or "[G7:" in res["reason"])

    def test_24_g7_comment_file_symlink_escape_denied(self) -> None:
        ws = self.tmp_dir / "ws_confined"
        outside = self.tmp_dir / "outside_dir"
        ws.mkdir()
        outside.mkdir()
        secret_outside = outside / "outside_note.txt"
        secret_outside.write_text("[RED-1] payment billing approval", encoding="utf-8")

        escape_link = ws / "sneaky_link.txt"
        escape_link.symlink_to(secret_outside)

        res = _hook_shell(
            f"orca item update --status needs-you --comment-file {escape_link}",
            actor_role="worker",
            cwd=str(ws),
            workspace_paths=[str(ws)],
        )
        self.assertEqual(res["decision"], "deny")
        self.assertIn("[G7:ATTENTION_FIREWALL]", res["reason"])
        self.assertIn("symlink", res["reason"].lower())

    def test_25_g7_bad_external_policy_fail_closed_in_hook(self) -> None:
        bad_policy = self.tmp_dir / "bad_policy.json"
        bad_policy.write_text("{corrupt", encoding="utf-8")
        res = _hook_shell(
            "orca item update --status needs-you --comment '[RED-1] 支付审批'",
            actor_role="worker",
            extra={"triagePolicyPath": str(bad_policy)},
        )
        self.assertEqual(res["decision"], "deny")
        self.assertIn("[G7:ATTENTION_FIREWALL]", res["reason"])

    def test_26_g7_hook_appends_redacted_audit_log(self) -> None:
        audit_log = self.tmp_dir / "g7_audit.jsonl"
        sentinel_secret = "SENSITIVE_MARKER_DO_NOT_LOG_98765"
        res = _hook_shell(
            f"orca item update --status needs-you --comment '完成离线回填 {sentinel_secret}'",
            actor_role="worker",
            extra={"triageAuditLog": str(audit_log)},
        )
        self.assertEqual(res["decision"], "deny")
        self.assertTrue(audit_log.is_file())
        raw_log = audit_log.read_text(encoding="utf-8")
        self.assertNotIn(sentinel_secret, raw_log)
        rec = json.loads(raw_log.strip())
        self.assertEqual(rec["decision"], triage.DECISION_DELEGATE)
        self.assertEqual(rec["category"], "offline_backfill")
        self.assertEqual(len(rec["summary_sha256"]), 64)

    # -------------------------------------------------------------------------
    # D. Redacted Audit Ledger & 24h Summary (3 tests)
    # -------------------------------------------------------------------------

    def test_27_audit_ledger_redaction_never_stores_raw_text(self) -> None:
        ledger = self.tmp_dir / "audit.jsonl"
        raw_msg = "已完成列名兼容，附带敏感词 RAW_PAYLOAD_ABC_123"
        verdict = triage.classify_escalation(raw_msg, actor_role="worker")
        rec = triage.append_audit_event(ledger, verdict, raw_text_for_hash=raw_msg, now=1798000000.0)
        written = ledger.read_text(encoding="utf-8")
        self.assertNotIn("RAW_PAYLOAD_ABC_123", written)
        self.assertEqual(rec["category"], "schema_compat")
        self.assertEqual(rec["decision"], triage.DECISION_DELEGATE)

    def test_28_audit_summary_24h_window_and_malformed_tolerance(self) -> None:
        ledger = self.tmp_dir / "audit_window.jsonl"
        now_ts = 1798000000.0
        # 1 old event (30h ago, should be excluded from 24h window)
        v_old = triage.classify_escalation("离线回填", actor_role="worker")
        triage.append_audit_event(ledger, v_old, raw_text_for_hash="old", now=now_ts - 30 * 3600)
        # 2 recent blocked events + 1 recent genuine redline
        v1 = triage.classify_escalation("完成列名兼容", actor_role="worker")
        triage.append_audit_event(ledger, v1, raw_text_for_hash="r1", now=now_ts - 3600)
        v2 = triage.classify_escalation("执行离线回填补库", actor_role="worker")
        triage.append_audit_event(ledger, v2, raw_text_for_hash="r2", now=now_ts - 600)
        v3 = triage.classify_escalation("[RED-1] 支付付费套餐", actor_role="worker")
        triage.append_audit_event(ledger, v3, raw_text_for_hash="r3", now=now_ts - 100)
        # Inject one malformed line
        with ledger.open("a", encoding="utf-8") as fh:
            fh.write("{corrupted_jsonl_line\n")

        summary = triage.summarize_audit_events(ledger, since_hours=24, now=now_ts)
        self.assertEqual(summary["total_events"], 3)
        self.assertEqual(summary["blocked_count"], 2)
        self.assertEqual(summary["escalated_count"], 1)
        self.assertEqual(summary["malformed_lines"], 1)
        self.assertEqual(summary["recent_categories"][:2], ["offline_backfill", "schema_compat"])
        self.assertIn("拦截2件", summary["summary_text"])

    def test_29_audit_summary_missing_file_returns_zero(self) -> None:
        summary = triage.summarize_audit_events(self.tmp_dir / "absent.jsonl", since_hours=24)
        self.assertEqual(summary["total_events"], 0)
        self.assertEqual(summary["blocked_count"], 0)
        self.assertEqual(summary["escalated_count"], 0)
        self.assertIn("拦截0件", summary["summary_text"])

    # -------------------------------------------------------------------------
    # E. Cockpit Decision Card & Zero-External-Link HTML (3 tests)
    # -------------------------------------------------------------------------

    def test_30_decision_card_with_attention_shield_summary_and_unicode_sanitization(self) -> None:
        card = _sample_card()
        rendered_7 = decision_card.render_decision_card(card)
        self.assertEqual(len(rendered_7.splitlines()), 7)
        # Unauthorized 8th line without shield prefix must still fail validation.
        self.assertFalse(decision_card.validate_decision_card(rendered_7 + "\nextra").valid)

        # With attention_shield_summary containing Unicode line separators -> sanitized to 8 lines (<=10)
        rendered_8 = decision_card.render_decision_card(
            card,
            attention_shield_summary="近24h后台拦截3件非红灯上报\u2028（schema兼容×2\n离线回填×1）",
        )
        lines = rendered_8.splitlines()
        self.assertEqual(len(lines), 8)
        self.assertLessEqual(len(lines), 10)
        self.assertTrue(lines[7].startswith(decision_card.SHIELD_ROW_PREFIX))
        self.assertNotIn("\u2028", rendered_8)
        self.assertTrue(decision_card.validate_decision_card(rendered_8).valid)

    def test_31_decision_card_accepts_summary_dict_and_rejects_wip_in_shield(self) -> None:
        card = _sample_card()
        summary_dict = {
            "blocked_count": 4,
            "escalated_count": 1,
            "recent_categories": ["schema_compat", "offline_backfill"],
            "summary_text": "近24h后台拦截4件非红灯上报转交协调器（schema/列名兼容×3、离线回填/补库×1），放行红灯1件",
        }
        rendered = decision_card.render_decision_card(card, attention_shield_summary=summary_dict)
        self.assertEqual(len(rendered.splitlines()), 8)
        self.assertIn("拦截4件", rendered)

        with self.assertRaises(decision_card.DecisionCardError):
            decision_card.render_decision_card(card, attention_shield_summary="TODO 待补充统计")

    def test_32_cockpit_ui_renders_attention_shield_panel_zero_external_links(self) -> None:
        card = _sample_card()
        summary_dict = {
            "blocked_count": 5,
            "escalated_count": 0,
            "recent_categories": ["schema_compat", "clean_state_retry"],
            "summary_text": "近24h后台拦截5件非红灯上报转交协调器 <safe>",
        }
        html_doc = cockpit_ui.render_cockpit_html(
            deliverable={"title": "冠军成品", "summary": "已验收通过", "score": "0.99"},
            decision_card=card,
            attention_shield_summary=summary_dict,
        )
        self.assertIn("G7 人类注意力防火墙摘要", html_doc)
        self.assertIn("后台拦截转交：5 件", html_doc)
        self.assertIn("&lt;safe&gt;", html_doc)
        self.assertNotIn("<safe>", html_doc)
        cockpit_ui.assert_zero_external_links(html_doc)

    # -------------------------------------------------------------------------
    # F. vesper.py CLI Full-Chain Integration (2 tests)
    # -------------------------------------------------------------------------

    def test_33_vesper_cli_triage_classify_policy_and_audit_summary(self) -> None:
        state_dir = self.tmp_dir / "cli_state"
        audit_log = state_dir / "triage_audit.jsonl"

        def run_vesper(*cli_args: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "python" / "vesper.py"), "--state-dir", str(state_dir), *cli_args],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                timeout=20,
                check=False,
            )

        # 1. Routine worker escalation blocked and audited
        p1 = run_vesper(
            "triage",
            "--role",
            "worker",
            "--text",
            "完成 schema 兼容与离线回填，请确认",
            "--audit-log",
            str(audit_log),
            "--json",
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        d1 = json.loads(p1.stdout)
        self.assertTrue(d1["ok"])
        self.assertEqual(d1["decision"], triage.DECISION_DELEGATE)
        self.assertTrue(audit_log.is_file())

        # 2. Audit summary via CLI
        p2 = run_vesper("triage", "--audit-summary", "--since-hours", "24", "--json")
        self.assertEqual(p2.returncode, 0, p2.stderr)
        d2 = json.loads(p2.stdout)
        self.assertTrue(d2["ok"])
        self.assertEqual(d2["blocked_count"], 1)

        # 3. Bad policy fails closed cleanly with JSON error
        bad_pol = self.tmp_dir / "cli_bad_pol.json"
        bad_pol.write_text("{bad", encoding="utf-8")
        p3 = run_vesper("triage", "--text", "[RED-1] 付款", "--policy", str(bad_pol), "--json")
        self.assertEqual(p3.returncode, 1)
        d3 = json.loads(p3.stdout)
        self.assertFalse(d3["ok"])
        self.assertEqual(d3["error_type"], "TriagePolicyError")

        # 4. Missing both --text and --audit-summary returns exit 2
        p4 = run_vesper("triage", "--json")
        self.assertEqual(p4.returncode, 2)
        d4 = json.loads(p4.stdout)
        self.assertFalse(d4["ok"])

    def test_34_vesper_cli_doctor_includes_escalation_triage_and_schema(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "python" / "vesper.py"), "doctor", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        et_check = data["checks"]["escalation_triage"]
        self.assertTrue(et_check["ok"])
        self.assertTrue(et_check["schema_ok"])
        self.assertEqual(et_check["schema_path"], "01_contracts/triage.schema.json")


if __name__ == "__main__":
    unittest.main()
