"""Permanent pure-English tests for `05_engines/mutation_tester.py` and mutation-gated `gate_ledger()` (v1.7.0)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

mt = load_vesper_module("vesper_mutation_tester", "05_engines/mutation_tester.py")
rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


class TestMutationTester(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_mut_test_")).resolve()
        self.repo = self._tmp / "repo"
        self.repo.mkdir()
        (self.repo / "validators").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "docs").mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_strong_validator_and_strong_tests_pass_above_threshold(self) -> None:
        val = self.repo / "validators" / "check_limit.py"
        val.write_text(
            "def validate(size: int, limit: int = 100) -> bool:\n"
            "    if size < 0 or size > limit:\n"
            "        return False\n"
            "    return True\n",
            encoding="utf-8",
        )
        tst = self.repo / "tests" / "test_check_limit.py"
        tst.write_text(
            "import unittest\n"
            "from validators.check_limit import validate\n\n"
            "class LimitTest(unittest.TestCase):\n"
            "    def test_bounds(self) -> None:\n"
            "        self.assertTrue(validate(0, 100))\n"
            "        self.assertTrue(validate(50, 100))\n"
            "        self.assertTrue(validate(100, 100))\n"
            "        self.assertFalse(validate(-1, 100))\n"
            "        self.assertFalse(validate(101, 100))\n",
            encoding="utf-8",
        )
        res = mt.run_ast_mutation_test("validators/check_limit.py", ["tests/test_check_limit.py"], self.repo, min_score=0.80)
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(res["status"], "PASS")
        self.assertGreaterEqual(res["total_mutants"], 5)
        self.assertGreaterEqual(res["mutation_score"], 0.80)
        self.assertEqual(res["hollow_reasons"], [])

        # CLI `vesper rules mutate --json` passes cleanly
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "mutate",
                "--validator",
                "validators/check_limit.py",
                "--test",
                "tests/test_check_limit.py",
                "--min-score",
                "0.80",
                "--repo",
                str(self.repo),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        cli_data = json.loads(proc.stdout)
        self.assertTrue(cli_data["ok"])
        self.assertEqual(cli_data["status"], "PASS")

    def test_hollow_validators_and_swallowed_exceptions_rejected(self) -> None:
        hollow_cases = {
            "pass_stub.py": "def validate(x):\n    pass\n",
            "ellipsis_stub.py": "def validate(x):\n    '''doc'''\n    ...\n",
            "const_true.py": "def validate(x):\n    return True\n",
            "const_tuple.py": "def validate(x):\n    return (True, 'ok')\n",
            "bare_except.py": (
                "def validate(x):\n"
                "    try:\n"
                "        return x > 0\n"
                "    except:\n"
                "        pass\n"
            ),
            "broad_except.py": (
                "def validate(x):\n"
                "    try:\n"
                "        return x > 0\n"
                "    except Exception:\n"
                "        return True\n"
            ),
        }
        tst = self.repo / "tests" / "test_dummy.py"
        tst.write_text("assert True\n", encoding="utf-8")

        for fname, code in hollow_cases.items():
            with self.subTest(fname=fname):
                vp = self.repo / "validators" / fname
                vp.write_text(code, encoding="utf-8")
                lint_res = mt.lint_validator_ast(vp)
                self.assertFalse(lint_res["ok"], msg=f"Expected HOLLOW_VALIDATOR for {fname}")
                self.assertEqual(lint_res["status"], "HOLLOW_VALIDATOR")
                self.assertTrue(lint_res["reasons"])

                mut_res = mt.run_ast_mutation_test(f"validators/{fname}", ["tests/test_dummy.py"], self.repo)
                self.assertFalse(mut_res["ok"])
                self.assertEqual(mut_res["status"], "HOLLOW_VALIDATOR")
                self.assertTrue(mut_res["hollow_reasons"])

    def test_weak_test_suite_fails_mutation_score_and_blocks_gate_ledger(self) -> None:
        policy = self.repo / "docs" / "RULES.md"
        policy.write_text("# Rules\n- Size must be within [0, 100].\n", encoding="utf-8")

        val = self.repo / "validators" / "check_limit.py"
        val.write_text(
            "def validate(size: int, limit: int = 100) -> bool:\n"
            "    if size < 0 or size > limit:\n"
            "        return False\n"
            "    return True\n",
            encoding="utf-8",
        )
        weak_tst = self.repo / "tests" / "test_weak.py"
        # Weak test only calls validate(50) and never asserts the return value!
        weak_tst.write_text(
            "import unittest\n"
            "from validators.check_limit import validate\n\n"
            "class WeakTest(unittest.TestCase):\n"
            "    def test_smoke(self) -> None:\n"
            "        validate(50, 100)\n",
            encoding="utf-8",
        )
        res = mt.run_ast_mutation_test("validators/check_limit.py", ["tests/test_weak.py"], self.repo, min_score=0.80)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "MUTATION_SCORE_TOO_LOW")
        self.assertLess(res["mutation_score"], 0.80)
        self.assertGreater(res["survived"], 0)
        self.assertTrue(res["survivors"])

        # Integrated gate_ledger MUST reject weak validator and keep HOLD / NO-AUTO-MERGE
        ledger = self.repo / "rule_ledger.json"
        ledger.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [
                        {
                            "rule_id": "RULE-WEAK",
                            "title": "Limit check",
                            "source_file": "docs/RULES.md",
                            "line_start": 2,
                            "line_end": 2,
                            "source_sha256": rc.compute_line_slice_sha256(policy, 2, 2),
                            "codifiable": True,
                            "validator_path": "validators/check_limit.py",
                            "validator_sha256": rc.compute_file_sha256(val),
                            "test_paths": ["tests/test_weak.py"],
                            "status": "pending",
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        gate_res = rc.gate_ledger(ledger, self.repo)
        self.assertFalse(gate_res["ok"], msg=gate_res)
        self.assertEqual(gate_res["reason"], "MUTATION_GATE_FAILED")
        self.assertEqual(gate_res["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertEqual(len(gate_res["digest"]["lines"]), 3)
        self.assertEqual(gate_res["mutation_results"][0]["status"], "MUTATION_SCORE_TOO_LOW")

    def test_baseline_failure_reported_cleanly(self) -> None:
        val = self.repo / "validators" / "check_ok.py"
        val.write_text("def validate(x: int) -> bool:\n    return x == 1\n", encoding="utf-8")
        bad_tst = self.repo / "tests" / "test_fail.py"
        bad_tst.write_text(
            "from validators.check_ok import validate\n"
            "assert validate(2) is True\n",
            encoding="utf-8",
        )
        res = mt.run_ast_mutation_test("validators/check_ok.py", ["tests/test_fail.py"], self.repo)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "BASELINE_FAILED")


if __name__ == "__main__":
    unittest.main()
