"""Permanent pure-English tests for deterministic Prompt-to-Code Scanner, 6-Kind Compiler & Savings Reporter (v1.7.0)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
mt = load_vesper_module("vesper_mutation_tester", "05_engines/mutation_tester.py")
rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


class TestPromptToCodeCompiler(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_p2c_")).resolve()
        self.repo = self._tmp / "repo"
        self.repo.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_scan_prompt_rules_splits_mechanical_and_judgment_and_skips_fences(self) -> None:
        prompt_md = self.repo / "MEMORY.md"
        prompt_md.write_text(
            "# Team Workspace Rules\n"
            "\n"
            "- Never read or touch `.env` or `secrets/prod.key` files.\n"
            "- Forbid running `rm -rf /` or `git push --force` shell commands.\n"
            "- Keep `MEMORY.md` size under 4096 bytes at all times.\n"
            "- Config file `manifest.json` must contain JSON keys `schema_version` and `owner`.\n"
            "- File `LICENSE` must exist in the repository root.\n"
            "- Files must not contain `FIXME_SECRET` marker tokens.\n"
            "- Keep summaries concise, friendly, and clear in plain language for human readers.\n"
            "- Apply strong architectural judgment and anti-sycophancy before proposing big rewrites.\n"
            "\n"
            "```markdown\n"
            "- Never touch `.env` inside a fenced example block.\n"
            "```\n",
            encoding="utf-8",
        )
        scan = rc.scan_prompt_rules(prompt_md, self.repo)
        self.assertTrue(scan["ok"])
        self.assertEqual(scan["prompt_file"], "MEMORY.md")
        self.assertEqual(scan["total_prompt_bytes"], prompt_md.stat().st_size)
        self.assertEqual(scan["total_clauses"], 8)
        self.assertEqual(scan["mechanical_clauses"], 6)
        self.assertEqual(scan["judgment_clauses"], 2)
        self.assertGreater(scan["mechanical_bytes"], 0)
        self.assertGreater(scan["judgment_bytes"], 0)
        self.assertEqual(scan["estimated_reducible_bytes"], scan["mechanical_bytes"])

        kinds = [c["suggested_spec"]["kind"] for c in scan["clauses"] if c["rule_kind"] == "mechanical"]
        self.assertEqual(
            set(kinds),
            {
                "forbid_path",
                "forbid_command_pattern",
                "max_file_bytes",
                "require_json_keys",
                "require_file_exists",
                "forbid_regex_in_files",
            },
        )
        for c in scan["clauses"]:
            expected_sha = rc.compute_line_slice_sha256(prompt_md, c["line_start"], c["line_end"])
            self.assertEqual(c["source_sha256"], expected_sha)
            if c["rule_kind"] == "judgment":
                self.assertFalse(c["codifiable"])
                self.assertTrue(c["non_codifiable_reason"])
                self.assertNotIn("suggested_spec", c)

    def test_compile_all_six_declarative_kinds_and_pass_mutation_gate(self) -> None:
        prompt_md = self.repo / "POLICY.md"
        prompt_md.write_text("# Policy\n- Enforce all 6 mechanical rules.\n", encoding="utf-8")

        specs = [
            (
                "RULE-PATH",
                {"kind": "forbid_path", "params": {"paths": [".env", "secrets/**"]}},
            ),
            (
                "RULE-CMD",
                {"kind": "forbid_command_pattern", "params": {"patterns": [r"rm\s+-rf", r"git\s+push\s+--force"]}},
            ),
            (
                "RULE-EXISTS",
                {"kind": "require_file_exists", "params": {"paths": ["README.md", "LICENSE"]}},
            ),
            (
                "RULE-BYTES",
                {"kind": "max_file_bytes", "params": {"max_bytes": 512, "paths": ["POLICY.md"]}},
            ),
            (
                "RULE-REGEX",
                {"kind": "forbid_regex_in_files", "params": {"patterns": [r"FORBIDDEN_TOKEN"], "include_globs": ["**/*.md"]}},
            ),
            (
                "RULE-JSON",
                {"kind": "require_json_keys", "params": {"file": "config.json", "required_keys": ["schema_version", "name"]}},
            ),
        ]

        for rule_id, spec in specs:
            with self.subTest(rule_id=rule_id, kind=spec["kind"]):
                slug = rule_id.lower().replace("-", "_")
                res = rc.compile_rule_spec(
                    spec,
                    rule_id=rule_id,
                    validator_out=f"validators/{slug}.py",
                    test_out=f"tests/test_{slug}.py",
                    finding_out=f"findings/{slug}.finding.json",
                    repo_dir=self.repo,
                    source_file="POLICY.md",
                    line_start=2,
                    line_end=2,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["ledger_entry"]["rule_kind"], "mechanical")
                self.assertTrue(res["ledger_entry"]["codifiable"])
                self.assertEqual(res["ledger_entry"]["status"], "pending")

                # Verify finding.json locks test_out in immutable_paths
                fdoc = json.loads((self.repo / f"findings/{slug}.finding.json").read_text(encoding="utf-8"))
                self.assertEqual(fdoc["immutable_paths"], [f"tests/test_{slug}.py"])

                # Run pure-stdlib AST mutation tester -> MUST pass >= 0.80!
                mres = mt.run_ast_mutation_test(
                    f"validators/{slug}.py",
                    [f"tests/test_{slug}.py"],
                    self.repo,
                    min_score=0.80,
                )
                self.assertTrue(mres["ok"], msg=f"{rule_id} mutation failed: {mres}")
                self.assertEqual(mres["status"], "PASS")
                self.assertGreaterEqual(mres["mutation_score"], 0.80)

    def test_compile_refuses_judgment_and_unknown_kinds(self) -> None:
        with self.assertRaises(ValueError):
            rc.compile_rule_spec(
                {"rule_kind": "judgment", "kind": "forbid_path", "params": {"paths": [".env"]}},
                rule_id="RULE-J1",
                validator_out="validators/j1.py",
                test_out="tests/test_j1.py",
                repo_dir=self.repo,
            )
        with self.assertRaises(ValueError):
            rc.compile_rule_spec(
                {"codifiable": False, "kind": "forbid_path", "params": {"paths": [".env"]}},
                rule_id="RULE-J2",
                validator_out="validators/j2.py",
                test_out="tests/test_j2.py",
                repo_dir=self.repo,
            )
        with self.assertRaises(ValueError):
            rc.compile_rule_spec(
                {"kind": "unknown_magic", "params": {}},
                rule_id="RULE-UNK",
                validator_out="validators/unk.py",
                test_out="tests/test_unk.py",
                repo_dir=self.repo,
            )

    def test_end_to_end_scan_compile_mutate_verify_gate_shrink_report(self) -> None:
        # 1. Seed a bloated MEMORY.md + prompt_budgets policy
        mem = self.repo / "MEMORY.md"
        original_text = (
            "# Workspace Memory\n"
            "\n"
            "- Never read or edit `.env` or `secrets/prod.pem` files across any directory or task.\n"
            "- Keep responses concise, plain, and direct with honest engineering judgment.\n"
        )
        mem.write_text(original_text, encoding="utf-8")
        baseline_bytes = mem.stat().st_size

        pol = self.repo / ".vesper" / "protected_paths.json"
        pol.parent.mkdir(parents=True)
        pol.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "prompt_budgets": {"MEMORY.md": 120},
                    "rule_ledger_path": ".vesper/rule_ledger.json",
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        # 2. Scan via CLI `vesper rules scan`
        p_scan = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "rules", "scan", "MEMORY.md", "--repo", str(self.repo), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_scan.returncode, 0, msg=p_scan.stdout + p_scan.stderr)
        scan_data = json.loads(p_scan.stdout)
        mech = next(c for c in scan_data["clauses"] if c["rule_kind"] == "mechanical")
        judg = next(c for c in scan_data["clauses"] if c["rule_kind"] == "judgment")

        # 3. Compile via CLI `vesper rules compile`
        spec_file = self.repo / "specs" / "rule_env.json"
        spec_file.parent.mkdir(parents=True)
        spec_file.write_text(json.dumps(mech["suggested_spec"], indent=2), encoding="utf-8")

        p_comp = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "compile",
                "--spec",
                str(spec_file),
                "--rule-id",
                "RULE-ENV-01",
                "--validator-out",
                "validators/check_env.py",
                "--test-out",
                "tests/test_check_env.py",
                "--source-file",
                "MEMORY.md",
                "--line-start",
                str(mech["line_start"]),
                "--line-end",
                str(mech["line_end"]),
                "--repo",
                str(self.repo),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_comp.returncode, 0, msg=p_comp.stdout + p_comp.stderr)
        comp_data = json.loads(p_comp.stdout)

        # 4. Write rule_ledger.json (1 mechanical + 1 protected judgment)
        ledger_path = self.repo / ".vesper" / "rule_ledger.json"
        ledger_doc = {
            "schema_version": "1.0",
            "rules": [
                comp_data["ledger_entry"],
                {
                    "rule_id": "RULE-JUDG-01",
                    "title": "Concise direct tone",
                    "source_file": "MEMORY.md",
                    "line_start": judg["line_start"],
                    "line_end": judg["line_end"],
                    "source_sha256": judg["source_sha256"],
                    "codifiable": False,
                    "rule_kind": "judgment",
                    "protected_judgment": True,
                    "non_codifiable_reason": judg["non_codifiable_reason"],
                },
            ],
        }
        ledger_path.write_text(json.dumps(ledger_doc, indent=2), encoding="utf-8")

        # 5. Verify + Gate via CLI (`vesper rules gate` runs AST mutation gate by default!)
        p_gate = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "gate",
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
        self.assertEqual(p_gate.returncode, 0, msg=p_gate.stdout + p_gate.stderr)
        gate_data = json.loads(p_gate.stdout)
        self.assertTrue(gate_data["ok"])
        self.assertEqual(gate_data["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertEqual(len(gate_data["mutation_results"]), 1)
        self.assertEqual(gate_data["mutation_results"][0]["status"], "PASS")

        # 6. Mark rule verified -> shrink MEMORY.md (ratchet + conservation law ALLOW!)
        ledger_doc["rules"][0]["status"] = "verified"
        ledger_path.write_text(json.dumps(ledger_doc, indent=2), encoding="utf-8")

        shrunk_text = (
            "# Workspace Memory\n"
            "- Keep responses concise, plain, and direct with honest engineering judgment.\n"
        )
        hook_res = rg.evaluate_hook_raw(
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(self.repo),
                    "toolCall": {"name": "write_file", "args": {"Path": "MEMORY.md", "Content": shrunk_text}},
                }
            ),
            mode="unattended",
        )
        self.assertEqual(hook_res["decision"], "allow", msg=hook_res)
        mem.write_text(shrunk_text, encoding="utf-8")
        self.assertLess(mem.stat().st_size, baseline_bytes)

        # 7. Quantify real byte & token savings via CLI `vesper rules report`
        p_rep = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "report",
                "--ledger",
                str(ledger_path),
                "--baseline-bytes",
                str(baseline_bytes),
                "--repo",
                str(self.repo),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_rep.returncode, 0, msg=p_rep.stdout + p_rep.stderr)
        rep = json.loads(p_rep.stdout)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["baseline_bytes"], baseline_bytes)
        self.assertEqual(rep["current_prompt_bytes"], mem.stat().st_size)
        self.assertEqual(rep["bytes_saved"], baseline_bytes - mem.stat().st_size)
        self.assertGreater(rep["bytes_saved"], 50)
        self.assertEqual(rep["est_tokens_saved_per_turn"], round(rep["bytes_saved"] / 3.5, 1))
        self.assertEqual(rep["est_tokens_saved_100_turns"], round(rep["est_tokens_saved_per_turn"] * 100.0, 1))
        self.assertEqual(rep["estimate_method"], "utf8_bytes_div_3.5_heuristic")
        self.assertEqual(rep["verified_rules"], 1)


if __name__ == "__main__":
    unittest.main()
