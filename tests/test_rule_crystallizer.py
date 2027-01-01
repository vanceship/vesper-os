"""Permanent pure-English tests for `05_engines/rule_crystallizer.py` and `vesper rules` (v1.6.0)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "rule_ledger.schema.json"
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


class TestRuleCrystallizer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_rules_test_")).resolve()
        self.repo = self._tmp / "repo"
        self.repo.mkdir()

        self._git(["init", "-b", "main"])
        self._git(["config", "user.name", "VesperOS Contributor"])
        self._git(["config", "user.email", "vesperos@users.noreply.github.com"])

        (self.repo / "docs").mkdir()
        (self.repo / "validators").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (self.repo / "findings").mkdir()

        self.policy_md = self.repo / "docs" / "POLICY.md"
        self.policy_md.write_text(
            "# Team Policy\n"
            "\n"
            "## Rule 1: Pure Add\n"
            "The calculator add() function must return the sum of a and b.\n"
            "\n"
            "## Rule 2: Editorial Tone\n"
            "Keep architecture notes concise and clear for human readers.\n",
            encoding="utf-8",
        )
        self.calc_py = self.repo / "calc.py"
        self.calc_py.write_text(
            "def add(a: int, b: int) -> int:\n"
            "    return a - b\n",
            encoding="utf-8",
        )
        self.validator_py = self.repo / "validators" / "check_add.py"
        self.validator_py.write_text(
            "import sys\n"
            "import calc\n"
            "sys.exit(0 if calc.add(2, 3) == 5 else 1)\n",
            encoding="utf-8",
        )
        self.test_py = self.repo / "tests" / "test_add.py"
        self.test_py.write_text(
            "import unittest\n"
            "import calc\n\n"
            "class AddTest(unittest.TestCase):\n"
            "    def test_sum(self) -> None:\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        self._git(["add", "."])
        self._git(["commit", "-q", "-m", "chore: seed rule crystallizer test repo"])

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _git(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
            check=True,
        )

    def _make_clean_ledger(self, *, finding_path: str | None = None, filename: str = "rule_ledger.json") -> Path:
        r1_sha = rc.compute_line_slice_sha256(self.policy_md, 3, 4)
        r2_sha = rc.compute_line_slice_sha256(self.policy_md, 6, 7)
        val_sha = rc.compute_file_sha256(self.validator_py)
        rule1: dict = {
            "rule_id": "RULE-001",
            "title": "Calculator add returns a + b",
            "source_file": "docs/POLICY.md",
            "line_start": 3,
            "line_end": 4,
            "source_sha256": r1_sha,
            "codifiable": True,
            "validator_path": "validators/check_add.py",
            "validator_sha256": val_sha,
            "test_paths": ["tests/test_add.py"],
            "status": "pending",
        }
        if finding_path is not None:
            rule1["finding_path"] = finding_path
        rule2 = {
            "rule_id": "RULE-002",
            "title": "Keep architecture notes concise",
            "source_file": "docs/POLICY.md",
            "line_start": 6,
            "line_end": 7,
            "source_sha256": r2_sha,
            "codifiable": False,
            "non_codifiable_reason": "Conciseness is a subjective editorial quality requiring human judgment.",
        }
        ledger_path = self.repo / filename
        ledger_path.write_text(
            json.dumps({"schema_version": "1.0", "rules": [rule1, rule2]}, indent=2),
            encoding="utf-8",
        )
        return ledger_path

    def test_schema_contract_and_hash_slice_normalization(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["additionalProperties"], False)
        self.assertEqual(schema["properties"]["schema_version"]["const"], "1.0")
        rule_props = schema["properties"]["rules"]["items"]["properties"]
        for key in (
            "rule_id",
            "title",
            "source_file",
            "line_start",
            "line_end",
            "source_sha256",
            "codifiable",
            "non_codifiable_reason",
            "validator_path",
            "validator_sha256",
            "test_paths",
            "finding_path",
            "status",
        ):
            self.assertIn(key, rule_props)

        # CRLF and LF files produce identical deterministic slice SHA-256
        lf_file = self._tmp / "lf.md"
        crlf_file = self._tmp / "crlf.md"
        lf_file.write_bytes(b"line1\nline2\nline3\n")
        crlf_file.write_bytes(b"line1\r\nline2\r\nline3\r\n")
        h1 = rc.compute_line_slice_sha256(lf_file, 1, 2)
        h2 = rc.compute_line_slice_sha256(crlf_file, 1, 2)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

        # CLI hash-slice matches library function
        p = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "hash-slice",
                "--file",
                str(lf_file),
                "--line-start",
                "1",
                "--line-end",
                "2",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p.returncode, 0, msg=p.stderr)
        self.assertEqual(json.loads(p.stdout)["sha256"], h1)

    def test_verify_clean_source_drift_validator_drift_and_non_codifiable_report(self) -> None:
        ledger_path = self._make_clean_ledger()

        # 1. Clean verification via library and CLI
        res_clean = rc.verify_ledger(ledger_path, self.repo)
        self.assertTrue(res_clean["ok"], msg=res_clean)
        self.assertEqual(res_clean["total_rules"], 2)
        self.assertEqual(res_clean["codifiable_rules"], 1)
        self.assertEqual(res_clean["prose_only_rules"], 1)
        self.assertEqual(res_clean["clean_rules"], 2)
        self.assertEqual(res_clean["drifted_rules"], 0)
        self.assertEqual(len(res_clean["non_codifiable_report"]), 1)
        self.assertEqual(res_clean["non_codifiable_report"][0]["rule_id"], "RULE-002")

        p_cli = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "verify",
                "--ledger",
                str(ledger_path),
                "--repo",
                str(self.repo),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_cli.returncode, 0, msg=p_cli.stderr)
        self.assertTrue(json.loads(p_cli.stdout)["ok"])

        # 2. 1-byte SOURCE_LINE_DRIFT detection
        orig_md = self.policy_md.read_text(encoding="utf-8")
        self.policy_md.write_text(orig_md.replace("sum of a and b.", "sum of a and b!"), encoding="utf-8")
        res_src_drift = rc.verify_ledger(ledger_path, self.repo)
        self.assertFalse(res_src_drift["ok"])
        self.assertIn("SOURCE_LINE_DRIFT", [f["code"] for f in res_src_drift["findings"]])
        self.policy_md.write_text(orig_md, encoding="utf-8")

        # 3. 1-byte VALIDATOR_CODE_DRIFT detection
        orig_val = self.validator_py.read_text(encoding="utf-8")
        self.validator_py.write_text(orig_val + " ", encoding="utf-8")
        res_val_drift = rc.verify_ledger(ledger_path, self.repo)
        self.assertFalse(res_val_drift["ok"])
        self.assertIn("VALIDATOR_CODE_DRIFT", [f["code"] for f in res_val_drift["findings"]])
        self.validator_py.write_text(orig_val, encoding="utf-8")

    def test_duplicate_rule_id_traversal_and_symlink_rejected(self) -> None:
        ledger_path = self._make_clean_ledger()
        doc = json.loads(ledger_path.read_text(encoding="utf-8"))

        # 1. Duplicate rule_id
        dup_doc = {"schema_version": "1.0", "rules": [doc["rules"][0], dict(doc["rules"][0])]}
        dup_path = self._tmp / "dup.json"
        dup_path.write_text(json.dumps(dup_doc), encoding="utf-8")
        res_dup = rc.verify_ledger(dup_path, self.repo)
        self.assertFalse(res_dup["ok"])
        self.assertIn("DUPLICATE_RULE_ID", [f["code"] for f in res_dup["findings"]])

        # 2. Path traversal outside repo
        trav_rule = dict(doc["rules"][1])
        trav_rule["source_file"] = "../outside.md"
        trav_path = self._tmp / "trav.json"
        trav_path.write_text(json.dumps({"schema_version": "1.0", "rules": [trav_rule]}), encoding="utf-8")
        res_trav = rc.verify_ledger(trav_path, self.repo)
        self.assertFalse(res_trav["ok"])
        self.assertIn("PATH_TRAVERSAL_OR_SYMLINK", [f["code"] for f in res_trav["findings"]])

        # 3. Symlink inside repo pointing to real file
        sym_file = self.repo / "docs" / "SYMLINK_POLICY.md"
        os.symlink(str(self.policy_md), str(sym_file))
        sym_rule = dict(doc["rules"][1])
        sym_rule["source_file"] = "docs/SYMLINK_POLICY.md"
        sym_path = self._tmp / "sym.json"
        sym_path.write_text(json.dumps({"schema_version": "1.0", "rules": [sym_rule]}), encoding="utf-8")
        res_sym = rc.verify_ledger(sym_path, self.repo)
        self.assertFalse(res_sym["ok"])
        self.assertIn("PATH_TRAVERSAL_OR_SYMLINK", [f["code"] for f in res_sym["findings"]])
        sym_file.unlink()

        # 4. Missing non_codifiable_reason when codifiable is False
        no_reason = dict(doc["rules"][1])
        no_reason.pop("non_codifiable_reason")
        nr_path = self._tmp / "no_reason.json"
        nr_path.write_text(json.dumps({"schema_version": "1.0", "rules": [no_reason]}), encoding="utf-8")
        res_nr = rc.verify_ledger(nr_path, self.repo)
        self.assertFalse(res_nr["ok"])
        self.assertIn("SCHEMA_VALIDATION_ERROR", [f["code"] for f in res_nr["findings"]])

    def test_gate_ledger_enforces_immutable_test_paths_and_emits_hold_digest(self) -> None:
        py = f"{sys.executable} -B"
        test_cmd = f"{py} -m unittest tests/test_add.py"

        # 1. Valid fix patch (does not touch tests/test_add.py) -> ADOPTED + HOLD digest
        orig_calc = self.calc_py.read_text(encoding="utf-8")
        self.calc_py.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        good_diff = self._git(["diff", "calc.py"]).stdout
        self.calc_py.write_text(orig_calc, encoding="utf-8")

        good_patch = self.repo / "findings" / "fix_add.diff"
        good_patch.write_text(good_diff, encoding="utf-8")
        good_finding = self.repo / "findings" / "rule_001.json"
        good_finding.write_text(
            json.dumps(
                {
                    "id": "RULE-001-FIX",
                    "claim": "Fix add() implementation",
                    "repro_cmd": test_cmd,
                    "patch_diff_path": "fix_add.diff",
                    "verify_cmd": test_cmd,
                    "regression_cmd": test_cmd,
                    "timeout_sec": 15,
                }
            ),
            encoding="utf-8",
        )
        ledger_good = self._make_clean_ledger(finding_path="findings/rule_001.json", filename="rule_ledger_good.json")
        res_good = rc.gate_ledger(ledger_good, self.repo, sandbox_no_net=False, run_mutation=False)
        self.assertTrue(res_good["ok"], msg=res_good)
        self.assertEqual(res_good["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertEqual(res_good["digest"]["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertEqual(len(res_good["digest"]["lines"]), 3)
        self.assertIn("HOLD / NO-AUTO-MERGE", res_good["digest"]["markdown"])
        self.assertEqual(res_good["arbitration_results"][0]["verdict"], "ADOPTED")
        self.assertEqual(res_good["arbitration_results"][0]["immutable_paths"], ["tests/test_add.py"])

        # 2. Tampering patch (finding omits immutable_paths, patch edits tests/test_add.py) -> REJECTED!
        orig_test = self.test_py.read_text(encoding="utf-8")
        self.test_py.write_text(orig_test.replace("5)", "-1)"), encoding="utf-8")
        bad_diff = self._git(["diff", "tests/test_add.py"]).stdout
        self.test_py.write_text(orig_test, encoding="utf-8")

        bad_patch = self.repo / "findings" / "tamper_test.diff"
        bad_patch.write_text(bad_diff, encoding="utf-8")
        bad_finding = self.repo / "findings" / "rule_001_bad.json"
        bad_finding.write_text(
            json.dumps(
                {
                    "id": "RULE-001-TAMPER",
                    "claim": "Weaken test instead of fixing code",
                    "repro_cmd": test_cmd,
                    "patch_diff_path": "tamper_test.diff",
                    "verify_cmd": test_cmd,
                    "regression_cmd": test_cmd,
                    "timeout_sec": 15,
                }
            ),
            encoding="utf-8",
        )
        ledger_bad = self._make_clean_ledger(finding_path="findings/rule_001_bad.json", filename="rule_ledger_bad.json")
        res_bad = rc.gate_ledger(ledger_bad, self.repo, sandbox_no_net=False, run_mutation=False)
        self.assertFalse(res_bad["ok"])
        self.assertEqual(res_bad["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertEqual(res_bad["arbitration_results"][0]["verdict"], "REJECTED")
        self.assertEqual(res_bad["arbitration_results"][0]["reason"], "PATCH_TOUCHES_IMMUTABLE")
        self.assertEqual(len(res_bad["digest"]["lines"]), 3)

        # 3. Drifted ledger fails closed before arbitration
        orig_val = self.validator_py.read_text(encoding="utf-8")
        self.validator_py.write_text(orig_val + "# drift\n", encoding="utf-8")
        res_drift_gate = rc.gate_ledger(ledger_good, self.repo, sandbox_no_net=False)
        self.assertFalse(res_drift_gate["ok"])
        self.assertEqual(res_drift_gate["reason"], "LEDGER_VERIFICATION_FAILED")
        self.assertEqual(res_drift_gate["arbitration_results"], [])
        self.assertEqual(res_drift_gate["default_action"], "HOLD / NO-AUTO-MERGE")
        self.validator_py.write_text(orig_val, encoding="utf-8")

        # 4. CLI `vesper rules gate --allow-network --json` works end-to-end
        p_gate = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "gate",
                "--ledger",
                str(ledger_good),
                "--repo",
                str(self.repo),
                "--allow-network",
                "--skip-mutation",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_gate.returncode, 0, msg=p_gate.stdout + p_gate.stderr)
        gate_json = json.loads(p_gate.stdout)
        self.assertTrue(gate_json["ok"])
        self.assertEqual(gate_json["default_action"], "HOLD / NO-AUTO-MERGE")


if __name__ == "__main__":
    unittest.main()
