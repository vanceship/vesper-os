"""Permanent zero-privacy regression test suite locking QA-01 through QA-11 fixes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from typing import Sequence

from tests._loader import REPO_ROOT, load_vesper_module

adapters_mod = load_vesper_module("vesper_kernel_adapters", "02_kernel/adapters.py")
privacy_lint = load_vesper_module("vesper_privacy_lint", "03_guards/privacy_lint.py")
undo_journal = load_vesper_module("vesper_undo_journal", "03_guards/undo_journal.py")
redline_guard = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
intent_compiler = load_vesper_module("vesper_intent_compiler", "contrib/labs/intent_compiler.py")
decision_card = load_vesper_module("vesper_decision_card", "contrib/labs/decision_card.py")
cockpit_ui = load_vesper_module("vesper_cockpit_ui", "contrib/labs/cockpit_ui.py")

VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


def _run_cli(args: Sequence[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(VESPER_CLI), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class QaSelfHealingRegressionTest(unittest.TestCase):
    """Locks all 11 QA boundary and security fixes (2 P0 + 9 P1) against regressions."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_qa_reg_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_qa_01_privacy_paths_case_and_multi_slash_without_relative_false_positive(self) -> None:
        # Constructed dynamically so this test source triggers 0 self-scan violations.
        u_seg = "QaReg" + "Synthetic"
        positive_cases = (
            ("/" + "uSeRs/" + u_seg + "/demo.txt", "PRIV_MAC_USER_PATH"),
            ("file:///" + "Users/" + u_seg + "/demo.txt", "PRIV_MAC_USER_PATH"),
            ("//" + "Volumes/" + u_seg + "/vault", "PRIV_VOLUME_PATH"),
            ("/" + "vOlUmEs/" + u_seg + "/vault", "PRIV_VOLUME_PATH"),
            ("/" + "hOmE/" + u_seg + "/cfg", "PRIV_LINUX_HOME_PATH"),
            ("c:\\" + "uSeRs\\" + u_seg + "\\doc", "PRIV_WIN_USER_PATH"),
        )
        self.assertGreater(len(positive_cases), 0)
        for line_text, expected_rule in positive_cases:
            with self.subTest(line_text=line_text):
                hits = privacy_lint.scan_line(line_text, "synthetic.txt", 1)
                self.assertEqual([h.rule_id for h in hits], [expected_rule])

        benign_cases = (
            "../../" + "Users/" + u_seg + "/relative.md",
            "docs/archive/" + "home/" + u_seg + "/note.md",
            "./" + "Volumes/" + u_seg + "/local.md",
            "/" + "Users/EXAMPLE/placeholder.md",
            "/" + "Volumes/volume/placeholder.md",
            "C:\\" + "Users\\Sample\\placeholder.md",
        )
        self.assertGreater(len(benign_cases), 0)
        for benign in benign_cases:
            with self.subTest(benign=benign):
                self.assertEqual(privacy_lint.scan_line(benign, "synthetic.txt", 1), [])

    def test_qa_02_undo_restore_blocks_symlink_and_parent_dir_swap(self) -> None:
        journal = undo_journal.UndoJournal(self.root / "journal")

        # Case A: target file itself swapped with a symlink after snapshot
        target_a = self.root / "target_a.txt"
        victim_a = self.root / "victim_a.txt"
        target_a.write_bytes(b"original_a")
        victim_a.write_bytes(b"untouched_victim_a")
        snap_a = journal.snapshot(target_a)
        target_a.unlink()
        target_a.symlink_to(victim_a)

        with self.assertRaises(undo_journal.UndoSecurityViolationError):
            journal.restore(snap_a["action_id"])
        self.assertTrue(target_a.is_symlink())
        self.assertEqual(victim_a.read_bytes(), b"untouched_victim_a")

        # Case B: parent directory swapped with a symlink to neighbor directory
        sub_dir = self.root / "subdir"
        neighbor_dir = self.root / "neighbor"
        sub_dir.mkdir()
        neighbor_dir.mkdir()
        target_b = sub_dir / "item.txt"
        victim_b = neighbor_dir / "item.txt"
        target_b.write_bytes(b"original_b")
        victim_b.write_bytes(b"untouched_victim_b")
        snap_b = journal.snapshot(target_b)

        sub_dir.rename(self.root / "subdir_moved")
        sub_dir.symlink_to(neighbor_dir, target_is_directory=True)
        with self.assertRaises(undo_journal.UndoSecurityViolationError):
            journal.restore(snap_b["action_id"])
        self.assertEqual(victim_b.read_bytes(), b"untouched_victim_b")

    def test_qa_03_mandate_envelope_rejects_nan_and_inf_timestamps(self) -> None:
        payload_bytes = b"deterministic content"
        digest = hashlib.sha256(payload_bytes).hexdigest()
        bad_timestamps = (
            ("issued_at", float("nan")),
            ("issued_at", float("-inf")),
            ("expires_at", float("nan")),
            ("expires_at", float("inf")),
        )
        self.assertGreater(len(bad_timestamps), 0)
        for field_name, bad_val in bad_timestamps:
            with self.subTest(field=field_name, value=bad_val):
                env_dict = {
                    "envelope_id": "env_qa03",
                    "issuer": "qa-suite",
                    "issued_at": 100.0,
                    "expires_at": 200.0,
                    "kill_all": False,
                    "grants": [
                        {
                            "action": "write_file",
                            "target": "doc.md",
                            "content_sha256": digest,
                        }
                    ],
                }
                env_dict[field_name] = bad_val
                env = undo_journal.MandateEnvelope(env_dict, self.root)
                decision = env.authorize("write_file", "doc.md", payload_bytes, now=150.0)
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.error_code, "ERR_MALFORMED_ENVELOPE")

    def test_qa_04_redline_guard_rejects_empty_and_unterminated_shell_commands(self) -> None:
        invalid_args_list = (
            {},
            {"CommandLine": ""},
            {"CommandLine": "   \t  "},
            {"CommandLine": "# comment only"},
            {"CommandLine": '/bin/echo "unterminated quote'},
            {"CommandLine": ["not", "a", "string"]},
        )
        self.assertGreater(len(invalid_args_list), 0)
        for bad_args in invalid_args_list:
            with self.subTest(args=bad_args):
                raw = json.dumps(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "run_command", "args": bad_args},
                    }
                )
                verdict = redline_guard.evaluate_hook_raw(raw, mode="unattended")
                self.assertEqual(verdict["decision"], "deny", msg=str(verdict))

        valid_raw = json.dumps(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": '/bin/echo "properly quoted"'},
                },
            }
        )
        self.assertEqual(redline_guard.evaluate_hook_raw(valid_raw)["decision"], "allow")

    def test_qa_05_redline_guard_blocks_full_path_and_quoted_git_push(self) -> None:
        git_push_variants = (
            "/usr/bin/git push origin main",
            "'/usr/bin/git' \"push\" origin main",
            "\"/opt/local/bin/git\" --no-pager 'push'",
            "echo ok && /usr/bin/git push",
        )
        self.assertGreater(len(git_push_variants), 0)
        for cmd in git_push_variants:
            with self.subTest(cmd=cmd):
                raw = json.dumps(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    }
                )
                verdict_unattended = redline_guard.evaluate_hook_raw(raw, mode="unattended")
                self.assertEqual(verdict_unattended["decision"], "deny")
                self.assertIn("[G2:", verdict_unattended["reason"])

                verdict_interactive = redline_guard.evaluate_hook_raw(raw, mode="interactive")
                self.assertEqual(verdict_interactive["decision"], "force_ask")

    def test_qa_06_intent_compiler_detects_public_platform_cross_lane_outflow(self) -> None:
        single = intent_compiler.compile_intent("把内部原始库存台账发到公开平台")
        self.assertTrue(single["cross_lane_violation"])
        self.assertEqual([it["risk_light"] for it in single["intents"]], ["red"])

        chained = intent_compiler.compile_intent("查询库存明细。然后把它发布到公开平台")
        self.assertTrue(chained["cross_lane_violation"])
        self.assertEqual([it["risk_light"] for it in chained["intents"]], ["green", "red"])

    def test_qa_07_decision_card_rejects_unicode_line_separators(self) -> None:
        separators = ("\u2028", "\u2029", "\x85", "\v", "\f")
        self.assertGreater(len(separators), 0)
        for sep in separators:
            with self.subTest(sep=repr(sep)):
                card = decision_card.DecisionCard(
                    recommendation=f"第一段{sep}第二段",
                    counterfactual="不执行则滞后",
                    scope_as_of="work_ops｜快照",
                    evidence_ptr="local_ref",
                    unverified="无额外未核项",
                    red_light_verdict="绿灯只读",
                    one_click_action="确认归档",
                )
                verdict = decision_card.validate_decision_card(card)
                self.assertFalse(verdict.valid)
                self.assertEqual(verdict.status, decision_card.CARD_INVALID)
                with self.assertRaises(decision_card.DecisionCardError):
                    cockpit_ui.render_cockpit_html(deliverable={}, decision_card=card)

    def test_qa_08_cli_corrupt_db_manifest_and_file_state_dir_fail_cleanly(self) -> None:
        # 1. Corrupt non-SQLite brain.db
        corrupt_state = self.root / "corrupt_db_state"
        corrupt_state.mkdir()
        bad_db = corrupt_state / "brain.db"
        bad_db.write_bytes(b"not a valid sqlite3 header")
        for subcmd_args in (["status"], ["init-db"], ["intent", "查看库存周报"]):
            with self.subTest(case="corrupt_db", subcmd=subcmd_args[0]):
                proc = _run_cli(["--state-dir", str(corrupt_state), *subcmd_args, "--json"])
                self.assertEqual(proc.returncode, 1, msg=proc.stderr or proc.stdout)
                self.assertNotIn("Traceback", proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertFalse(payload["ok"])
                self.assertEqual(bad_db.read_bytes(), b"not a valid sqlite3 header")

        # 2. --state-dir pointing to a regular file instead of directory
        file_state = self.root / "state_is_a_file"
        file_state.write_bytes(b"regular file")
        for subcmd_args in (["status"], ["init-db"], ["intent", "查看库存周报"], ["undo", "list"]):
            with self.subTest(case="file_state_stateful", subcmd=subcmd_args[0]):
                proc = _run_cli(["--state-dir", str(file_state), *subcmd_args, "--json"])
                self.assertEqual(proc.returncode, 1)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertFalse(json.loads(proc.stdout)["ok"])

        for stateless_cmd in ("doctor", "privacy-lint"):
            with self.subTest(case="file_state_stateless", subcmd=stateless_cmd):
                proc = _run_cli(["--state-dir", str(file_state), stateless_cmd, "--json"])
                self.assertEqual(proc.returncode, 0)
                self.assertTrue(json.loads(proc.stdout)["ok"])

        # 3. Corrupt undo_journal/manifest.json
        bad_manifest_state = self.root / "bad_manifest_state"
        manifest_file = bad_manifest_state / "undo_journal" / "manifest.json"
        manifest_file.parent.mkdir(parents=True)
        for bad_json in ("{", "{}", '[{"expires_at": null}]'):
            with self.subTest(case="bad_manifest", payload=bad_json):
                manifest_file.write_text(bad_json, encoding="utf-8")
                p_status = _run_cli(["--state-dir", str(bad_manifest_state), "status", "--json"])
                self.assertEqual(p_status.returncode, 1)
                self.assertNotIn("Traceback", p_status.stderr)
                self.assertFalse(json.loads(p_status.stdout)["ok"])
                self.assertEqual(manifest_file.read_text(encoding="utf-8"), bad_json)

        manifest_file.write_text("{", encoding="utf-8")
        p_ulist = _run_cli(["--state-dir", str(bad_manifest_state), "undo", "list", "--json"])
        self.assertEqual(p_ulist.returncode, 1)
        self.assertFalse(json.loads(p_ulist.stdout)["ok"])

    def test_qa_09_cli_argument_parser_errors_emit_json_when_requested(self) -> None:
        bad_invocations = (
            ["doctor", "--unknown-flag", "--json"],
            ["--json", "status", "--unknown-flag"],
            ["init-db", "--db", "--json"],
            ["intent", "--json"],
            ["undo", "restore", "--action-id", "--json"],
            ["privacy-lint", "--root", "--json"],
        )
        self.assertGreater(len(bad_invocations), 0)
        for argv in bad_invocations:
            with self.subTest(argv=argv):
                proc = _run_cli(argv)
                self.assertEqual(proc.returncode, 2, msg=proc.stderr or proc.stdout)
                self.assertNotIn("Traceback", proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error_type"], "ArgumentError")

    def test_qa_10_undo_expire_rejects_swapped_clones_root_symlink(self) -> None:
        journal = undo_journal.UndoJournal(self.root / "journal_q10")
        src = self.root / "business_doc.txt"
        src.write_bytes(b"important business data")
        snap = journal.snapshot(src, ttl_seconds=5.0, now=100.0)

        # Swap journal/clones directory with a symlink pointing to an external sibling directory
        orig_clones = self.root / "moved_clones"
        journal.clones_dir.rename(orig_clones)
        external_dir = self.root / "external_sibling"
        external_dir.mkdir()
        external_victim = external_dir / Path(snap["backup_rel"]).name
        external_victim.write_bytes(b"innocent external file")
        journal.clones_dir.symlink_to(external_dir, target_is_directory=True)

        with self.assertRaises(undo_journal.UndoSecurityViolationError):
            journal.expire(now=200.0)
        with self.assertRaises(undo_journal.UndoSecurityViolationError):
            journal.restore(snap["action_id"], force=True)
        with self.assertRaises(undo_journal.UndoSecurityViolationError):
            journal.snapshot(src, ttl_seconds=5.0, now=200.0)

        self.assertEqual(external_victim.read_bytes(), b"innocent external file")
        self.assertEqual(src.read_bytes(), b"important business data")

    def test_qa_11_worktree_creation_failure_cleans_branch_worktree_and_temp_dir(self) -> None:
        repo = self.root / "hook_fail_repo"
        repo.mkdir()

        def _git(*g_args: str) -> str:
            return subprocess.check_output(
                ["git", *g_args],
                cwd=str(repo),
                stderr=subprocess.STDOUT,
                text=True,
            )

        _git("init", "-q")
        (repo / "seed.txt").write_text("seed\n", encoding="utf-8")
        _git("add", "seed.txt")
        _git(
            "-c",
            "user.name=vesper-qa",
            "-c",
            "user.email=qa@vesper-os.local",
            "commit",
            "-qm",
            "seed",
        )

        hooks_dir = repo / ".git" / "custom_hooks"
        hooks_dir.mkdir()
        marker = repo / ".git" / "failed_wt_pwd"
        post_checkout = hooks_dir / "post-checkout"
        post_checkout.write_text(
            f"#!/bin/sh\npwd > {shlex.quote(str(marker))}\nexit 19\n",
            encoding="utf-8",
        )
        post_checkout.chmod(0o700)
        _git("config", "core.hooksPath", str(hooks_dir))

        branches_before = _git("branch", "--format=%(refname)").splitlines()
        vcs = adapters_mod.GitVcsUndoAdapter()
        with self.assertRaises(RuntimeError):
            vcs.create_isolated_workspace(repo)

        self.assertTrue(marker.is_file())
        branches_after = _git("branch", "--format=%(refname)").splitlines()
        wt_count = _git("worktree", "list", "--porcelain").count("worktree ")
        leaked_parent = Path(marker.read_text(encoding="utf-8").strip()).parent.exists()

        self.assertEqual(branches_after, branches_before)
        self.assertEqual(wt_count, 1)
        self.assertFalse(leaked_parent)


if __name__ == "__main__":
    unittest.main()
