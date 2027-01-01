"""Permanent regression tests locking all 9 V1.1 QA P1 fixes (01..09).

Zero-privacy, 100% pure Python stdlib.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

triage = load_vesper_module("vesper_escalation_triage", "03_guards/escalation_triage.py")
redline_guard = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
decision_card = load_vesper_module("vesper_decision_card", "contrib/labs/decision_card.py")
cockpit_ui = load_vesper_module("vesper_cockpit_ui", "contrib/labs/cockpit_ui.py")
vesper_cli = load_vesper_module("vesper_main_cli", "vesper.py")


def _sample_card(**kwargs) -> object:
    base = dict(
        recommendation="采纳唯一冠军分支 B1",
        counterfactual="不采纳则持续产生误报噪音",
        scope_as_of="infra_ops｜2026-12-29T06:00Z",
        evidence_ptr="morning_pack/champion.json",
        unverified="极端峰值流量留待下周观察",
        red_light_verdict="黄灯受控",
        one_click_action="一键确认采纳",
    )
    base.update(kwargs)
    return decision_card.DecisionCard(**base)


class TestV11QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_v11_qa_fix_")
        self.tmp_dir = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # --- 01_policy_validation.diff ---

    def test_01_policy_rejects_unknown_fields_noncanonical_tags_and_bad_utf8(self) -> None:
        # Unknown top-level field
        p_unknown = self.tmp_dir / "unknown.json"
        p_unknown.write_text(json.dumps({"unexpected_key": True}), encoding="utf-8")
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(p_unknown)

        # Non-canonical tag RED-6
        p_red6 = self.tmp_dir / "red6.json"
        p_red6.write_text(
            json.dumps({"redline_tags": {"RED-6": {"name": "extra", "summary": "invalid"}}}),
            encoding="utf-8",
        )
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(p_red6)

        # Non-string policy_version
        p_ver = self.tmp_dir / "bad_ver.json"
        p_ver.write_text(json.dumps({"policy_version": 123}), encoding="utf-8")
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(p_ver)

        # Wrapped external policy with extra sibling key
        p_wrap = self.tmp_dir / "bad_wrap.json"
        p_wrap.write_text(
            json.dumps({"escalation_triage": {"exempt_roles": ["coordinator"]}, "extra": 1}),
            encoding="utf-8",
        )
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(p_wrap)

        # Invalid UTF-8 bytes
        p_bytes = self.tmp_dir / "bad_utf8.json"
        p_bytes.write_bytes(b"\xff\xfe\xfd")
        with self.assertRaises(triage.TriagePolicyError):
            triage.load_policy(p_bytes)

    def test_01b_policy_rejects_mismatched_redline_signal_keys(self) -> None:
        pol = triage.load_policy()
        pol["redline_action_signals"].pop("RED-5")
        with self.assertRaises(triage.TriagePolicyError):
            triage.validate_policy(pol)

    # --- 02_signal_matching.diff ---

    def test_02_nfkc_normalization_and_cross_tag_mismatch_blocked(self) -> None:
        # Fullwidth tag with matching RED-1 action passes after NFKC normalization
        res_ok = triage.classify_escalation("［ＲＥＤ－１］ 需要完成外部服务付款与支付审批", actor_role="worker")
        self.assertEqual(res_ok["decision"], triage.DECISION_ESCALATE)
        self.assertIn("RED-1", res_ok["matched_tags"])

        # Cross-tag mismatch: tagged [RED-1] but only RED-2 action evidence -> blocked
        res_mismatch = triage.classify_escalation(
            "[RED-1] 拟执行不可逆删除生产数据库历史表",
            actor_role="worker",
        )
        self.assertEqual(res_mismatch["decision"], triage.DECISION_DELEGATE)
        self.assertEqual(res_mismatch["reason_code"], "DISGUISED_TAG_ROUTINE_BLOCKED")

        # Fullwidth/multi-whitespace routine signal still caught
        res_routine = triage.classify_escalation("执行　ｓｃｈｅｍａ　　兼容　迁移", actor_role="worker")
        self.assertEqual(res_routine["decision"], triage.DECISION_DELEGATE)
        self.assertEqual(res_routine["reason_code"], "ROUTINE_SELF_HEAL_BLOCKED")

    # --- 03_finite_audit_window.diff ---

    def test_03_audit_window_rejects_nonfinite_and_future_or_bad_decision_lines(self) -> None:
        ledger = self.tmp_dir / "finite_audit.jsonl"
        now_ts = 1798000000.0
        for bad_hours in (float("nan"), float("inf"), -1.0, 0.0, 1e308, True):
            with self.subTest(since_hours=bad_hours):
                with self.assertRaises(ValueError):
                    triage.summarize_audit_events(ledger, since_hours=bad_hours, now=now_ts)

        # Write 1 valid event, 1 future-timestamp event, 1 negative-timestamp event, 1 unknown decision
        valid = triage.classify_escalation("完成列名兼容", actor_role="worker")
        triage.append_audit_event(ledger, valid, raw_text_for_hash="ok", now=now_ts - 60.0)
        with ledger.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"timestamp": now_ts + 3600.0, "decision": triage.DECISION_DELEGATE}) + "\n")
            fh.write(json.dumps({"timestamp": -10.0, "decision": triage.DECISION_DELEGATE}) + "\n")
            fh.write(json.dumps({"timestamp": now_ts - 30.0, "decision": "UNKNOWN_ACTION"}) + "\n")

        summary = triage.summarize_audit_events(ledger, since_hours=24, now=now_ts)
        self.assertEqual(summary["total_events"], 1)
        self.assertEqual(summary["blocked_count"], 1)
        self.assertEqual(summary["malformed_lines"], 3)

    # --- 04_audit_metadata.diff ---

    def test_04_audit_metadata_strictly_redacts_unlisted_labels(self) -> None:
        ledger = self.tmp_dir / "meta_audit.jsonl"
        now_ts = 1798000000.0
        forged_result = {
            "actor_role": "custom_secret_role_xyz",
            "decision": triage.DECISION_DELEGATE,
            "reason_code": "FORGED_REASON_LEAK",
            "matched_tags": ["RED-1", "FAKE-TAG"],
            "matched_routine_signals": ["custom_secret_cat:raw_secret"],
        }
        rec = triage.append_audit_event(
            ledger,
            forged_result,
            raw_text_for_hash="secret body",
            source="untrusted_source_name",
            now=now_ts,
        )
        raw_text = ledger.read_text(encoding="utf-8")
        self.assertNotIn("custom_secret_role_xyz", raw_text)
        self.assertNotIn("FORGED_REASON_LEAK", raw_text)
        self.assertNotIn("custom_secret_cat", raw_text)
        self.assertNotIn("untrusted_source_name", raw_text)
        self.assertEqual(rec["actor_role"], "other")
        self.assertEqual(rec["reason_code"], "POLICY_LOAD_ERROR")
        self.assertEqual(rec["category"], "other")
        self.assertEqual(rec["source"], "escalation_triage")
        self.assertEqual(rec["matched_tags"], ["RED-1"])

        summary = triage.summarize_audit_events(ledger, since_hours=24, now=now_ts)
        self.assertIn("other", summary["by_role"])
        self.assertIn("other", summary["by_category"])

    # --- 05_g7_multiple_messages.diff ---

    def test_05_g7_multiple_message_flags_each_must_qualify_independently(self) -> None:
        payload = {
            "hookEventName": "PreToolUse",
            "actorRole": "worker",
            "cwd": str(self.tmp_dir),
            "workspacePaths": [str(self.tmp_dir)],
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": (
                        "orca item update --status needs-you "
                        "--comment '[RED-1] 需要支付账单' "
                        "--body '顺便做一次列名兼容和离线回填'"
                    )
                },
            },
        }
        res = redline_guard.evaluate_hook_raw(json.dumps(payload, ensure_ascii=False), now=1798000000.0)
        self.assertEqual(res["decision"], "deny")
        self.assertIn("[G7:ATTENTION_FIREWALL]", res["reason"])

    # --- 06_g7_symlink_boundary.diff ---

    def test_06_g7_symlink_escape_under_tmp_alias_is_blocked(self) -> None:
        # Use /tmp directly so macOS /tmp -> /private/tmp platform alias is exercised
        with tempfile.TemporaryDirectory(prefix="vesper_g7_sym_", dir="/tmp") as raw_tmp:
            base = Path(raw_tmp)
            ws = base / "workspace"
            outside = base / "outside"
            ws.mkdir()
            outside.mkdir()
            outside_file = outside / "note.txt"
            outside_file.write_text("[RED-1] 支付外部账单审批", encoding="utf-8")

            link_dir = ws / "linked_sub"
            link_dir.symlink_to(outside, target_is_directory=True)
            nested_via_link = link_dir / "note.txt"

            payload = {
                "hookEventName": "PreToolUse",
                "actorRole": "worker",
                "cwd": str(ws),
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": f"orca item update --status needs-you --comment-file {nested_via_link}"
                    },
                },
            }
            res = redline_guard.evaluate_hook_raw(json.dumps(payload, ensure_ascii=False), now=1798000000.0)
            self.assertEqual(res["decision"], "deny")
            self.assertIn("[G7:ATTENTION_FIREWALL]", res["reason"])
            self.assertIn("symlink", res["reason"].lower())

    # --- 07_cockpit_validation.diff ---

    def test_07_cockpit_rejects_nonstring_fields_bad_counts_and_wip_shield(self) -> None:
        # Non-string field in DecisionCard returns CARD_INVALID cleanly
        bad_card = _sample_card(recommendation=12345)  # type: ignore[arg-type]
        verdict = decision_card.validate_decision_card(bad_card)
        self.assertFalse(verdict.valid)
        self.assertEqual(verdict.status, decision_card.CARD_INVALID)

        # Invalid shield types and invalid count values
        with self.assertRaises(decision_card.DecisionCardError):
            decision_card.format_attention_shield_summary(12345)  # type: ignore[arg-type]
        for bad_count in (-1, True, "5", 1.5):
            with self.subTest(bad_count=bad_count):
                with self.assertRaises(decision_card.DecisionCardError):
                    decision_card.attention_shield_counts({"blocked_count": bad_count, "escalated_count": 0})

        # cockpit_ui rejects WIP shield summary and invalid counts
        good_card = _sample_card()
        with self.assertRaises(decision_card.DecisionCardError):
            cockpit_ui.render_cockpit_html(
                deliverable={"title": "冠军成品"},
                decision_card=good_card,
                attention_shield_summary="TODO 待补充",
            )
        with self.assertRaises(decision_card.DecisionCardError):
            cockpit_ui.render_cockpit_html(
                deliverable={"title": "冠军成品"},
                decision_card=good_card,
                attention_shield_summary={"blocked_count": -2, "escalated_count": 0, "summary_text": "正常摘要"},
            )

    # --- 08_cli_state_directory.diff ---

    def test_08_cli_triage_rejects_file_ancestor_state_dir(self) -> None:
        file_as_dir = self.tmp_dir / "not_a_dir"
        file_as_dir.write_text("file", encoding="utf-8")
        nested_state = file_as_dir / "child_state"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "--state-dir",
                str(nested_state),
                "triage",
                "--text",
                "完成列名兼容",
                "--json",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("Traceback", proc.stderr)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["error_type"], "NotADirectoryError")

    # --- 09_doctor_diagnostics.diff ---

    def test_09_doctor_reports_structured_failure_on_bad_triage_policy_env(self) -> None:
        bad_pol = self.tmp_dir / "doctor_bad_pol.json"
        bad_pol.write_text("{broken", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "python" / "vesper.py"), "doctor", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "VESPER_TRIAGE_POLICY": str(bad_pol),
            },
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("Traceback", proc.stderr)
        data = json.loads(proc.stdout)
        self.assertFalse(data["ok"])
        et = data["checks"]["escalation_triage"]
        self.assertFalse(et["ok"])
        self.assertTrue(any(f["case"] == "triage_policy_load" for f in et["failures"]))


if __name__ == "__main__":
    unittest.main()
