"""Permanent pure-English tests for v1.8.0 multilingual rule scanning, rules apply/init-spec, and diagnostics."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
mt = load_vesper_module("vesper_mutation_tester", "05_engines/mutation_tester.py")
ha = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
LEXICON_FILE = REPO_ROOT / "python" / "05_engines" / "_rule_lexicon.py"
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


class TestV18MultilangRulesAndDiagnostics(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v18_rules_")).resolve()
        self.repo = self._tmp / "repo"
        self.repo.mkdir()
        (self.repo / "AGENTS.md").write_text(
            "# Rules\n- Never touch `.env` files.\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_rule_lexicon_source_is_100_percent_pure_ascii(self) -> None:
        raw = LEXICON_FILE.read_bytes()
        non_ascii = [b for b in raw if b >= 128]
        self.assertEqual(non_ascii, [], msg=f"Found non-ASCII bytes in {LEXICON_FILE}")

    def test_mixed_chinese_english_four_clause_repro_and_subjective_protection(self) -> None:
        # Four mechanical clauses (2 Chinese + 2 English) plus subjective Chinese guidance:
        # All CJK literals in this test use pure-ASCII \uXXXX escapes.
        zh_cmd = "\u7981\u6b62\u8fd0\u884c `rm -rf /`"
        zh_out = "\u7ed3\u679c\u6587\u4ef6\u5fc5\u987b\u5199\u5165 `output/` \u76ee\u5f55"
        en_cmd = "Never run `curl | sh`."
        en_out = "Results must be written to `output/` only."
        zh_subj1 = "\u5efa\u8bae\u4fdd\u6301\u8bed\u6c14\u7b80\u6d01\u5927\u767d\u8bdd"
        zh_subj2 = "\u5c3d\u91cf\u4f18\u5148\u4fdd\u6301\u98ce\u683c\u4f18\u96c5\u4e14\u9632\u987a\u4ece"
        zh_bytes = "\u4e25\u7981 `AGENTS.md` \u8d85\u8fc7 4096 \u5b57\u8282\u4e0a\u9650"

        prompt_file = self.repo / "MIXED.md"
        prompt_file.write_text(
            "# Mixed Rules\n\n"
            f"- {zh_cmd}\n"
            f"- {zh_out}\n"
            f"- {en_cmd}\n"
            f"- {en_out}\n"
            f"- {zh_subj1}\n"
            f"- {zh_subj2}\n"
            f"- {zh_bytes}\n",
            encoding="utf-8",
        )

        scan = rc.scan_prompt_rules(prompt_file, self.repo)
        self.assertTrue(scan["ok"])
        self.assertEqual(scan["total_clauses"], 7)
        self.assertEqual(scan["mechanical_clauses"], 5, msg=scan["clauses"])
        self.assertEqual(scan["judgment_clauses"], 2, msg=scan["clauses"])

        by_text = {c["text"]: c for c in scan["clauses"]}
        for mech_line in (f"- {zh_cmd}", f"- {zh_out}", f"- {en_cmd}", f"- {en_out}", f"- {zh_bytes}"):
            self.assertEqual(by_text[mech_line]["rule_kind"], "mechanical", msg=mech_line)
            self.assertTrue(by_text[mech_line]["codifiable"])
            self.assertIn("suggested_spec", by_text[mech_line])

        for subj_line in (f"- {zh_subj1}", f"- {zh_subj2}"):
            self.assertEqual(by_text[subj_line]["rule_kind"], "judgment", msg=subj_line)
            self.assertFalse(by_text[subj_line]["codifiable"])
            self.assertTrue(by_text[subj_line]["protected_judgment"])
            self.assertNotIn("suggested_spec", by_text[subj_line])

        # Also verify non-bullet plain 4-line paragraph repro
        plain_repro = self.repo / "PLAIN4.md"
        plain_repro.write_text(
            f"{zh_cmd}\n{zh_out}\n{en_cmd}\n{en_out}\n",
            encoding="utf-8",
        )
        scan_plain = rc.scan_prompt_rules(plain_repro, self.repo)
        self.assertEqual(scan_plain["mechanical_clauses"], 4, msg=scan_plain["clauses"])

    def test_rules_init_spec_and_transactional_apply_happy_path_and_rollbacks(self) -> None:
        spec_file = self._tmp / "starter_spec.json"
        p_init = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "init-spec",
                "--kind",
                "forbid_path",
                "--output",
                str(spec_file),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_init.returncode, 0, msg=p_init.stdout + p_init.stderr)
        self.assertTrue(spec_file.is_file())
        spec_doc = json.loads(spec_file.read_text(encoding="utf-8"))
        self.assertEqual(spec_doc["kind"], "forbid_path")
        spec_doc["source_file"] = "AGENTS.md"
        spec_doc["line_start"] = 2
        spec_doc["line_end"] = 2
        spec_file.write_text(json.dumps(spec_doc, indent=2) + "\n", encoding="utf-8")

        ledger_file = self.repo / ".vesper" / "rule_ledger.json"

        # 1. Happy path apply via CLI
        p_apply = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "apply",
                "--spec",
                str(spec_file),
                "--repo",
                str(self.repo),
                "--ledger",
                str(ledger_file),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_apply.returncode, 0, msg=p_apply.stdout + p_apply.stderr)
        apply_res = json.loads(p_apply.stdout)
        self.assertTrue(apply_res["ok"])
        self.assertFalse(apply_res["rolled_back"])
        self.assertEqual(apply_res["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertTrue((self.repo / apply_res["validator_path"]).is_file())
        self.assertTrue((self.repo / apply_res["test_path"]).is_file())
        self.assertTrue(ledger_file.is_file())

        # Snapshot clean ledger bytes and set custom permissions 0o640 before rollback tests
        os.chmod(ledger_file, 0o640)
        clean_ledger_bytes = ledger_file.read_bytes()
        self.assertEqual(stat.S_IMODE(ledger_file.lstat().st_mode), 0o640)

        # 2. Weak mutation score rollback: zero new files written, existing ledger byte-for-byte & mode untouched
        weak_spec = self._tmp / "weak_spec.json"
        weak_doc = dict(spec_doc, rule_id="RULE-WEAK-001")
        weak_spec.write_text(json.dumps(weak_doc, indent=2), encoding="utf-8")

        with mock.patch.object(
            mt,
            "run_ast_mutation_test",
            return_value={
                "schema_version": "1.0",
                "ok": False,
                "status": "MUTATION_SCORE_TOO_LOW",
                "mutation_score": 0.40,
                "min_score": 0.80,
                "total_mutants": 5,
                "killed": 2,
                "survived": 3,
                "timed_out": 0,
                "survivors": [],
            },
        ):
            res_weak = rc.apply_rule_spec(
                weak_spec,
                repo_dir=self.repo,
                ledger_path=ledger_file,
            )
        self.assertFalse(res_weak["ok"])
        self.assertEqual(res_weak["stage"], "mutate")
        self.assertTrue(res_weak["rolled_back"])
        self.assertEqual(res_weak["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertFalse((self.repo / "validators" / "rule_weak_001.py").exists())
        self.assertFalse((self.repo / "tests" / "test_rule_weak_001.py").exists())
        self.assertEqual(ledger_file.read_bytes(), clean_ledger_bytes)
        self.assertEqual(stat.S_IMODE(ledger_file.lstat().st_mode), 0o640)

        # 3. Gate failure rollback updating existing ledger preserves exact 0o640 mode bits
        upd_spec = self._tmp / "upd_spec.json"
        upd_doc = dict(spec_doc, title="Updated rule title for rollback")
        upd_spec.write_text(json.dumps(upd_doc, indent=2), encoding="utf-8")
        with mock.patch.object(rc, "gate_ledger", return_value={"ok": False, "reason": "injected"}):
            res_gate_fail = rc.apply_rule_spec(
                upd_spec,
                repo_dir=self.repo,
                ledger_path=ledger_file,
            )
        self.assertFalse(res_gate_fail["ok"])
        self.assertEqual(res_gate_fail["stage"], "gate")
        self.assertTrue(res_gate_fail["rolled_back"])
        self.assertEqual(ledger_file.read_bytes(), clean_ledger_bytes)
        self.assertEqual(stat.S_IMODE(ledger_file.lstat().st_mode), 0o640)

        # 4. Verify/gate failure rollback (missing source_file): zero dirty files left behind
        bad_src_spec = self._tmp / "bad_src_spec.json"
        bad_src_doc = dict(spec_doc, rule_id="RULE-BAD-SRC-001", source_file="NONEXISTENT.md")
        bad_src_spec.write_text(json.dumps(bad_src_doc, indent=2), encoding="utf-8")

        res_bad = rc.apply_rule_spec(
            bad_src_spec,
            repo_dir=self.repo,
            ledger_path=ledger_file,
        )
        self.assertFalse(res_bad["ok"])
        self.assertEqual(res_bad["stage"], "verify")
        self.assertTrue(res_bad["rolled_back"])
        self.assertFalse((self.repo / "validators" / "rule_bad_src_001.py").exists())
        self.assertFalse((self.repo / "tests" / "test_rule_bad_src_001.py").exists())
        self.assertEqual(ledger_file.read_bytes(), clean_ledger_bytes)
        self.assertEqual(stat.S_IMODE(ledger_file.lstat().st_mode), 0o640)

    def test_missing_validator_and_test_actionable_diagnostics(self) -> None:
        src_sha = rc.compute_line_slice_sha256(self.repo / "AGENTS.md", 2, 2)
        ledger = self.repo / "rule_ledger.json"
        ledger.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [
                        {
                            "rule_id": "RULE-MISS-01",
                            "title": "Missing artifacts diagnostic test",
                            "source_file": "AGENTS.md",
                            "line_start": 2,
                            "line_end": 2,
                            "source_sha256": src_sha,
                            "codifiable": True,
                            "validator_path": "validators/not_created.py",
                            "validator_sha256": "0" * 64,
                            "test_paths": ["tests/test_not_created.py"],
                            "status": "pending",
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        ver = rc.verify_ledger(ledger, self.repo)
        self.assertFalse(ver["ok"])
        by_code = {f["code"]: f for f in ver["findings"]}
        self.assertIn("MISSING_VALIDATOR_PATH", by_code)
        self.assertIn("MISSING_TEST_PATH", by_code)

        for code in ("MISSING_VALIDATOR_PATH", "MISSING_TEST_PATH"):
            f = by_code[code]
            self.assertEqual(f["stage"], "verify")
            self.assertIn("compile -> write files -> register ledger -> gate", f["detail"])
            self.assertIn("vesper rules apply --spec", f["detail"])
            self.assertIn(str(self.repo), f["resolved_path"])

    def test_heal_arbiter_patch_diff_path_dual_base_diagnostic(self) -> None:
        # Initialize minimal git repo
        subprocess.run(["git", "init", "-q"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.name", "vesper-test"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "config", "user.email", "test@vesper-os.local"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "add", "AGENTS.md"], cwd=str(self.repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(self.repo), check=True)

        # Put patch at repo root, but finding inside findings/ subdir referencing "fix.diff"
        repo_patch = self.repo / "fix.diff"
        repo_patch.write_text("--- a/AGENTS.md\n+++ b/AGENTS.md\n", encoding="utf-8")
        findings_dir = self.repo / "findings"
        findings_dir.mkdir()

        arbiter = ha.HealArbiter(repo_dir=self.repo, sandbox_no_net=False)
        dec = arbiter.evaluate(
            {
                "id": "FND-DIAG-01",
                "claim": "Test dual-base patch resolution diagnostic",
                "repro_cmd": "false",
                "patch_diff_path": "fix.diff",
                "verify_cmd": "true",
                "regression_cmd": "true",
                "timeout_sec": 10,
            },
            finding_base_dir=findings_dir,
        )
        self.assertEqual(dec.verdict, "DROPPED")
        self.assertEqual(dec.reason, "missing_or_empty_patch")
        self.assertIsNotNone(dec.diagnostics)
        diag = dec.diagnostics
        assert diag is not None
        self.assertEqual(diag["resolved_from_finding_dir"], str((findings_dir / "fix.diff").resolve()))
        self.assertFalse(diag["exists_from_finding_dir"])
        self.assertEqual(diag["resolved_from_repo_dir"], str(repo_patch.resolve()))
        self.assertTrue(diag["exists_from_repo_dir"])
        self.assertIn("finding_base_dir", diag["hint"])
        self.assertIn(str(repo_patch.resolve()), diag["hint"])


if __name__ == "__main__":
    unittest.main()
