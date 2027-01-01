"""Permanent pure-English regression tests for the 11 VesperOS v1.7.0 Codex QA defect fixes.

100% Python 3.9+ stdlib, pure English (zero CJK), zero personal paths or secrets:
  - QA-01: Concurrent bounce-state updates locked cleanly without losing increments (0600, zero temp residue)
  - QA-02: 4-backtick and 4-tilde fenced code blocks ignore inner 3-character markers
  - QA-03: `scan_prompt_rules()` rejects symlinks, `..`, and out-of-repo files before reading when `repo_dir` is supplied
  - QA-04: `compile_rule_spec()` rejects colliding and parent-child output paths before creating directories
  - QA-05: `report_ledger_savings()` deduplicates shared source files referenced via different relative spellings
  - QA-06: `lint_validator_ast()` flags constant int/str/dict/list returns as `HOLLOW_VALIDATOR`
  - QA-07: Slash-only `forbid_path` compiled validator omits unreachable basename branch and passes >= 0.80 mutation score
  - QA-08: Scoped-glob `forbid_regex_in_files` compiled tests create matching nested directories and pass >= 0.80 mutation score
  - QA-09: `max_file_bytes`, `forbid_regex_in_files`, and `require_json_keys` reject wrong-type optional parameters without creating artifacts
  - QA-10: `README.md` and `README.zh-CN.md` accurately describe the 3 Ubuntu CI jobs (`ubuntu-24.04` 3.9, `ubuntu-latest` 3.11 & 3.12)
  - QA-11: Shell prompt-budget guard catches referenced-but-missing closure dependencies while leaving unrelated files untouched
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
mt = load_vesper_module("vesper_mutation_tester", "05_engines/mutation_tester.py")

NOW = 1_800_000_000.0
CLEAN_ENV = {k: v for k, v in os.environ.items() if not k.startswith("VESPER_")}


def _eval_tool(tool: str, args: dict, *, cwd: Path, extra: dict | None = None) -> dict:
    payload: dict = {
        "hookEventName": "PreToolUse",
        "cwd": str(cwd),
        "toolCall": {"name": tool, "args": args},
    }
    if extra:
        payload.update(extra)
    with mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
        return rg.evaluate_hook_raw(json.dumps(payload), mode="unattended", now=NOW)


class TestV17QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v17_qa_")).resolve()
        self.repo = self._tmp / "repo"
        self.repo.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _put(self, rel: str, content: str) -> Path:
        out = self.repo / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")
        return out

    def test_qa01_concurrent_bounce_state_updates_locked_and_0600(self) -> None:
        bounce_path = self.repo / ".vesper" / "bounce_state.json"
        self._put(
            ".vesper/protected_paths.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "prompt_budgets": {"MEMORY.md": 64},
                    "prompt_bounce_limit": 50,
                    "prompt_bounce_state_path": str(bounce_path),
                }
            ),
        )
        self._put("MEMORY.md", "x" * 100)

        workers = 12
        payload_json = json.dumps(
            {
                "hookEventName": "PreToolUse",
                "cwd": str(self.repo),
                "toolCall": {"name": "write_file", "args": {"Path": "MEMORY.md", "Content": "y" * 120}},
            }
        )

        # Warm lazy sibling imports once on main thread, then stress concurrent locked increments.
        rg._load_policy()
        rg._load_prompt_budget()

        def _hit(_idx: int) -> dict:
            return rg.evaluate_hook_raw(payload_json, mode="unattended", now=NOW)

        with mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_hit, range(workers)))

        for res in results:
            self.assertEqual(res["decision"], "deny", msg=res)
            self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", res["reason"])

        self.assertTrue(bounce_path.is_file())
        mode = stat.S_IMODE(os.lstat(bounce_path).st_mode)
        self.assertEqual(mode, 0o600)
        state = json.loads(bounce_path.read_text(encoding="utf-8"))
        self.assertEqual(len(state), 1)
        self.assertEqual(next(iter(state.values())), workers)
        leftover_tmps = list(bounce_path.parent.glob(".vesper_bounce_*.tmp"))
        self.assertEqual(leftover_tmps, [])

    def test_qa02_scanner_four_char_fences_ignore_inner_three_char_markers(self) -> None:
        doc = self._put(
            "PROMPT.md",
            "# Prompt\n"
            "\n"
            "````markdown\n"
            "Example nested backtick fence:\n"
            "```\n"
            "- Never touch `.env` inside nested backticks.\n"
            "```\n"
            "- Never run `rm -rf /` still inside 4-backtick fence.\n"
            "````\n"
            "\n"
            "- Never read `.env` files directly.\n"
            "\n"
            "~~~~markdown\n"
            "Example nested tilde fence:\n"
            "~~~\n"
            "- Never run `git push --force` inside nested tildes.\n"
            "~~~\n"
            "- Keep `PROMPT.md` under 256 bytes inside 4-tilde fence.\n"
            "~~~~\n"
            "\n"
            "- Keep responses concise and clear in plain language.\n",
        )
        scan = rc.scan_prompt_rules(doc, self.repo)
        self.assertTrue(scan["ok"])
        self.assertEqual(scan["total_clauses"], 2, msg=scan["clauses"])
        self.assertEqual(scan["mechanical_clauses"], 1)
        self.assertEqual(scan["judgment_clauses"], 1)
        self.assertIn(".env", scan["clauses"][0]["text"])
        self.assertIn("concise", scan["clauses"][1]["text"])

    def test_qa03_scanner_repo_containment_rejects_symlink_dotdot_and_outside(self) -> None:
        outside = self._tmp / "outside_secret.md"
        outside.write_text("- Never read `.env` files.\n", encoding="utf-8")
        sym_in_repo = self.repo / "docs" / "sym.md"
        sym_in_repo.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(str(outside), str(sym_in_repo))

        for bad_target in (
            "docs/sym.md",
            "../outside_secret.md",
            str(outside),
            str(sym_in_repo),
        ):
            with self.subTest(bad_target=bad_target):
                with self.assertRaises(ValueError):
                    rc.scan_prompt_rules(bad_target, self.repo)

    def test_qa04_compiler_rejects_colliding_and_parent_child_outputs_before_mkdir(self) -> None:
        spec = {"kind": "forbid_path", "params": {"paths": [".env"]}}
        cases = (
            ("same_val_test", "gen/same.py", "gen/same.py", None),
            ("same_val_finding", "gen/val.py", "gen/test.py", "gen/val.py"),
            ("parent_child_val_test", "gen/nested", "gen/nested/test.py", None),
            ("parent_child_test_finding", "gen/val.py", "gen/sub/test.py", "gen/sub"),
        )
        for label, v_out, t_out, f_out in cases:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    rc.compile_rule_spec(
                        spec,
                        rule_id="RULE-COLLIDE",
                        validator_out=v_out,
                        test_out=t_out,
                        finding_out=f_out,
                        repo_dir=self.repo,
                    )
                self.assertFalse((self.repo / "gen").exists())

    def test_qa05_report_ledger_savings_deduplicates_canonical_source_paths(self) -> None:
        src = self._put(
            "docs/RULES.md",
            "# Policy\n"
            "- Never read `.env` files.\n"
            "- Keep summaries concise.\n",
        )
        val = self._put("validators/check_env.py", "def validate(p):\n    return ('.env' not in p, 'ok')\n")
        tst = self._put("tests/test_check_env.py", "assert True\n")

        ledger = self._put(
            "rule_ledger.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [
                        {
                            "rule_id": "RULE-01",
                            "title": "No env",
                            "source_file": "docs/RULES.md",
                            "line_start": 2,
                            "line_end": 2,
                            "source_sha256": rc.compute_line_slice_sha256(src, 2, 2),
                            "codifiable": True,
                            "validator_path": "validators/check_env.py",
                            "validator_sha256": rc.compute_file_sha256(val),
                            "test_paths": ["tests/test_check_env.py"],
                            "status": "verified",
                        },
                        {
                            "rule_id": "RULE-02",
                            "title": "Concise prose",
                            "source_file": "docs//RULES.md",
                            "line_start": 3,
                            "line_end": 3,
                            "source_sha256": rc.compute_line_slice_sha256(src, 3, 3),
                            "codifiable": False,
                            "non_codifiable_reason": "Editorial conciseness is subjective.",
                        },
                    ],
                },
                indent=2,
            ),
        )
        rep = rc.report_ledger_savings(ledger, self.repo)
        self.assertTrue(rep["ok"], msg=rep)
        self.assertEqual(rep["source_files"], ["docs/RULES.md"])
        self.assertEqual(rep["current_prompt_bytes"], src.stat().st_size)

    def test_qa06_hollow_validator_ast_rejects_constant_int_str_dict_list_returns(self) -> None:
        hollow_sources = {
            "const_int.py": "def validate(x):\n    return 0\n",
            "const_str.py": "def validate(x):\n    return 'ok'\n",
            "const_dict.py": "def validate(x):\n    return {'ok': True}\n",
            "const_list.py": "def validate(x):\n    return [1, 2, 3]\n",
            "except_const_str.py": (
                "def validate(x):\n"
                "    try:\n"
                "        return x > 0\n"
                "    except Exception:\n"
                "        return 'ok'\n"
            ),
        }
        for name, code in hollow_sources.items():
            with self.subTest(name=name):
                vp = self._put(f"validators/{name}", code)
                lint = mt.lint_validator_ast(vp)
                self.assertFalse(lint["ok"], msg=f"Expected HOLLOW_VALIDATOR for {name}")
                self.assertEqual(lint["status"], "HOLLOW_VALIDATOR")
                self.assertTrue(lint["reasons"])

    def test_qa07_slash_only_forbid_path_omits_unreachable_basename_branch_and_passes_mutation(self) -> None:
        self._put("POLICY.md", "# Policy\n- Never edit deploy/prod/** files.\n")
        res = rc.compile_rule_spec(
            {"kind": "forbid_path", "params": {"paths": ["deploy/prod/**", "config/secrets.yaml"]}},
            rule_id="RULE-SLASH-ONLY",
            validator_out="validators/check_slash.py",
            test_out="tests/test_check_slash.py",
            repo_dir=self.repo,
            source_file="POLICY.md",
            line_start=2,
            line_end=2,
        )
        self.assertTrue(res["ok"])
        val_text = (self.repo / "validators/check_slash.py").read_text(encoding="utf-8")
        self.assertNotIn("if '/' in clean_pat:", val_text)
        self.assertNotIn("clean_pat in segs", val_text)

        mut = mt.run_ast_mutation_test(
            "validators/check_slash.py",
            ["tests/test_check_slash.py"],
            self.repo,
            min_score=0.80,
        )
        self.assertTrue(mut["ok"], msg=mut)
        self.assertGreaterEqual(mut["mutation_score"], 0.80)

    def test_qa08_scoped_glob_forbid_regex_in_files_creates_nested_fixture_and_passes_mutation(self) -> None:
        self._put("POLICY.md", "# Policy\n- Forbid FORBIDDEN_MARKER in src/internal/**/*.py.\n")
        res = rc.compile_rule_spec(
            {
                "kind": "forbid_regex_in_files",
                "params": {
                    "patterns": [r"FORBIDDEN_MARKER"],
                    "include_globs": ["src/internal/**/*.py"],
                },
            },
            rule_id="RULE-SCOPED-GLOB",
            validator_out="validators/check_scoped.py",
            test_out="tests/test_check_scoped.py",
            repo_dir=self.repo,
            source_file="POLICY.md",
            line_start=2,
            line_end=2,
        )
        self.assertTrue(res["ok"])
        test_text = (self.repo / "tests/test_check_scoped.py").read_text(encoding="utf-8")
        self.assertIn("src/internal/", test_text)
        self.assertIn("parent.mkdir(parents=True, exist_ok=True)", test_text)

        mut = mt.run_ast_mutation_test(
            "validators/check_scoped.py",
            ["tests/test_check_scoped.py"],
            self.repo,
            min_score=0.80,
        )
        self.assertTrue(mut["ok"], msg=mut)
        self.assertGreaterEqual(mut["mutation_score"], 0.80)

    def test_qa09_compiler_rejects_wrong_type_optional_params_without_creating_artifacts(self) -> None:
        bad_specs = [
            ("max_file_bytes_paths_str", {"kind": "max_file_bytes", "params": {"max_bytes": 128, "paths": ""}}),
            ("max_file_bytes_paths_none", {"kind": "max_file_bytes", "params": {"max_bytes": 128, "paths": None}}),
            ("forbid_regex_globs_str", {"kind": "forbid_regex_in_files", "params": {"patterns": ["BAD"], "include_globs": ""}}),
            ("forbid_regex_globs_none", {"kind": "forbid_regex_in_files", "params": {"patterns": ["BAD"], "include_globs": None}}),
            ("require_json_file_int", {"kind": "require_json_keys", "params": {"required_keys": ["id"], "file": 123}}),
            ("require_json_file_empty", {"kind": "require_json_keys", "params": {"required_keys": ["id"], "file": "   "}}),
            ("require_json_file_none", {"kind": "require_json_keys", "params": {"required_keys": ["id"], "file": None}}),
        ]
        for label, spec in bad_specs:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    rc.compile_rule_spec(
                        spec,
                        rule_id="RULE-BADOPT",
                        validator_out="out_bad/val.py",
                        test_out="out_bad/test_val.py",
                        repo_dir=self.repo,
                    )
                self.assertFalse((self.repo / "out_bad").exists())

    def test_qa10_release_ci_matrix_docs_match_workflow(self) -> None:
        readme_en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        readme_zh = (REPO_ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

        self.assertIn("ubuntu-24.04", ci_yml)
        self.assertIn("ubuntu-latest", ci_yml)
        self.assertNotIn("macos-latest", ci_yml)

        for label, text in (("README.md", readme_en), ("README.zh-CN.md", readme_zh)):
            with self.subTest(doc=label):
                self.assertIn("ubuntu-24.04", text)
                self.assertIn("ubuntu-latest", text)
                self.assertIn("3.9", text)
                self.assertIn("3.11", text)
                self.assertIn("3.12", text)
                self.assertNotIn("macos-latest", text)

    def test_qa11_shell_budget_guard_catches_missing_closure_dependency_only(self) -> None:
        self._put(
            ".vesper/protected_paths.json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "prompt_closure_budget": 1024,
                    "prompt_bounce_limit": 5,
                }
            ),
        )
        self._put(
            "MEMORY.md",
            "# Memory\n"
            "- See [future part](./parts/missing_sub.md) for extra notes.\n",
        )
        self.assertFalse((self.repo / "parts" / "missing_sub.md").exists())

        # Shell mutation creating the referenced-but-missing closure dependency MUST be blocked!
        r_block = _eval_tool(
            "run_command",
            {"CommandLine": "echo bloat > parts/missing_sub.md"},
            cwd=self.repo,
        )
        self.assertEqual(r_block["decision"], "deny", msg=r_block)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_block["reason"])

        # Shell mutation on an unrelated non-closure file MUST remain allowed!
        r_allow = _eval_tool(
            "run_command",
            {"CommandLine": "echo ok > parts/unrelated.md"},
            cwd=self.repo,
        )
        self.assertEqual(r_allow["decision"], "allow", msg=r_allow)


if __name__ == "__main__":
    unittest.main()
