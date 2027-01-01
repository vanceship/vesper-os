"""Permanent pure-English regression suite for all 11 Codex R2 QA patches and lazy-import fast-path (v1.8.0)."""

from __future__ import annotations

import argparse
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

am = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")
rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
g3 = load_vesper_module("vesper_redline_g3", "03_guards/_redline_g3.py")
rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
lex = rc._load_rule_lexicon()
ha = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
vesper_mod = load_vesper_module("vesper_cli_r2_qa", "vesper.py")

GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"


class TestV18R2QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v18_r2_qa_", dir="/tmp")).resolve()
        self.home = self._tmp / "home"
        self.home.mkdir()
        self.env = dict(os.environ)
        self.env["HOME"] = str(self.home)
        self.env["SHELL"] = "/bin/sh"
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.env["PATH"] = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        self.env.pop("VESPER_REQUIRE_ACTIVE", None)
        self.env.pop("VESPER_PROTECTED_PATHS_FILE", None)
        self.env.pop("VESPER_RUN_MODE", None)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_r2_01_g1_unicode_prefilter_matches_unicode_casefold_equivalents(self) -> None:
        # Unicode IGNORECASE letters: long-s (\u017f), Kelvin (\u212a), dotted-I (\u0130)
        for sample in (
            ".\u017fsh/config",
            "dummy.\u212aey",
            "\u0130d_rsa",
            "client_\u017fecret_sample.json",
        ):
            with self.subTest(sample=sample):
                self.assertTrue(rg._is_secret_path(sample), msg=sample)
        self.assertFalse(rg._is_secret_path("README.md"))

    def test_r2_02_dockerfile_env_escapes_literal_dollar_sign(self) -> None:
        special = self._tmp / 'bin $HOME "quoted" \\slash'
        pol_file = self._tmp / 'pol $HOME "quoted".json'
        pol_file.write_text('{"schema_version":"1.0"}\n', encoding="utf-8")
        res = am.activate(
            policy_path=pol_file,
            commands=["rm"],
            bin_dir=special,
            state_file=self._tmp / "state.json",
            no_profile=True,
            persist_hint=True,
            dry_run=True,
            guard_path=GUARD_SCRIPT,
            env=self.env,
        )
        lines = res["persist_hint"]["dockerfile_env_snippet"].splitlines()
        self.assertIn("\\$HOME", lines[0])
        self.assertTrue(lines[0].endswith(':$PATH"'))
        self.assertIn("\\$HOME", lines[1])

    def test_r2_03_activation_rollback_preflight_fifo_and_nested_parent_dirs(self) -> None:
        # 1. Nested newly created parent directories are cleaned up on rollback
        nested_bin = self._tmp / "new_a" / "new_b" / "shims"
        nested_prof = self._tmp / "prof_a" / "prof_b" / ".profile"
        nested_state = self._tmp / "state_a" / "activation.json"
        with mock.patch.object(am, "run_live_probe", return_value={"ok": False, "detail": "injected"}):
            with self.assertRaises(RuntimeError):
                am.activate(
                    commands=["rm"],
                    bin_dir=nested_bin,
                    profile_path=nested_prof,
                    state_file=nested_state,
                    guard_path=GUARD_SCRIPT,
                    env=self.env,
                )
        self.assertFalse((self._tmp / "new_a").exists())
        self.assertFalse((self._tmp / "prof_a").exists())
        self.assertFalse((self._tmp / "state_a").exists())

        # 2. Non-regular entry (FIFO) is refused even with --force and stays untouched
        fifo_dir = self._tmp / "fifo_bin"
        fifo_dir.mkdir()
        fifo_path = fifo_dir / "rm"
        os.mkfifo(fifo_path, 0o640)
        with self.assertRaises(OSError):
            am.activate(
                commands=["rm"],
                bin_dir=fifo_dir,
                state_file=self._tmp / "fifo_state.json",
                no_profile=True,
                force=True,
                guard_path=GUARD_SCRIPT,
                env=self.env,
            )
        self.assertTrue(stat.S_ISFIFO(fifo_path.lstat().st_mode))

    def test_r2_04_shim_mode_drift_and_tampered_header_preserved_on_deactivate(self) -> None:
        bin_dir = self._tmp / "shims_r204"
        state_file = self._tmp / "state_r204.json"
        am.activate(
            commands=["rm", "mv"],
            bin_dir=bin_dir,
            state_file=state_file,
            no_profile=True,
            guard_path=GUARD_SCRIPT,
            env=self.env,
        )
        rm_shim = bin_dir / "rm"
        # Non-executable shim must trigger DRIFT and L0_INACTIVE
        rm_shim.chmod(0o644)
        st_mode = am.inspect_activation_status(
            state_file=state_file,
            env=dict(self.env, PATH=str(bin_dir)),
            cwd=self._tmp,
        )
        self.assertEqual(st_mode["activation_status"], "DRIFT")
        self.assertTrue(st_mode["coverage"]["shim_drift"])
        self.assertEqual(st_mode["protection_level"], "L0_INACTIVE")

        # Tampered shim that retains header marker is preserved (skipped) on non-force deactivate
        rm_shim.chmod(0o755)
        tampered = b"".join(rm_shim.read_bytes().splitlines(keepends=True)[:3]) + b"# user modified\n"
        rm_shim.write_bytes(tampered)
        deact = am.deactivate(state_file=state_file, force=False, env=self.env)
        self.assertIn(str(rm_shim), deact["skipped_shims"])
        self.assertEqual(rm_shim.read_bytes(), tampered)

    def test_r2_05_relative_path_coverage_scoped_to_cwd(self) -> None:
        bin_dir = self._tmp / "bin"
        shadow_dir = self._tmp / "shadow"
        shadow_dir.mkdir()
        fake_rm = shadow_dir / "rm"
        fake_rm.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_rm.chmod(0o755)
        state_file = self._tmp / "state_r205.json"

        am.activate(
            commands=["rm", "mv"],
            bin_dir=bin_dir,
            state_file=state_file,
            no_profile=True,
            guard_path=GUARD_SCRIPT,
            env=self.env,
        )
        st_rel_ok = am.inspect_activation_status(
            state_file=state_file,
            env=dict(self.env, PATH="bin"),
            cwd=self._tmp,
        )
        self.assertEqual(st_rel_ok["activation_status"], "ACTIVE")

        st_rel_shadow = am.inspect_activation_status(
            state_file=state_file,
            env=dict(self.env, PATH="shadow:bin"),
            cwd=self._tmp,
        )
        self.assertEqual(st_rel_shadow["activation_status"], "PARTIAL")
        self.assertEqual(st_rel_shadow["coverage"]["path_shadowed_commands"], ["rm"])

    def test_r2_06_g3_cross_device_intermediate_for_missing_leaf(self) -> None:
        parent = self._tmp / "dev_parent"
        parent.mkdir()
        real_lstat = os.lstat

        def changed_dev(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if Path(path) == parent:
                return mock.Mock(st_mode=st.st_mode, st_dev=st.st_dev + 42)
            return st

        with mock.patch.object(g3.os, "lstat", side_effect=changed_dev):
            verdict, _ = g3.classify_recursive_delete_target(
                str(parent / "nonexistent_leaf"),
                mode="interactive",
            )
        self.assertEqual(verdict, "deny")

    def test_r2_07_g3_rmtree_dir_fd_rejected_in_ast(self) -> None:
        ast_mod = rg._load_ast()
        classify = mock.Mock(return_value=("force_ask", "should_not_be_called"))
        callbacks = rg._ast_callbacks()
        callbacks["classify_g3_recursive_delete"] = classify
        finding = ast_mod.analyze_inline_python_ast(
            "import shutil; shutil.rmtree(path='/tmp/demo', dir_fd=fd)",
            callbacks,
        )
        self.assertIsNotNone(finding["g3_reason"])
        classify.assert_not_called()

    def test_r2_08_rule_rollback_restores_read_only_ledger_mode_0440(self) -> None:
        repo = self._tmp / "repo_r208"
        repo.mkdir()
        (repo / "AGENTS.md").write_text("Never touch `.env` files.\n", encoding="utf-8")
        spec_file = self._tmp / "spec_r208.json"
        spec_file.write_text(
            json.dumps(
                {
                    "rule_id": "R2-RO-01",
                    "kind": "forbid_path",
                    "params": {"paths": [".env"]},
                    "examples": {"valid": ["README.md"], "invalid": [".env"]},
                    "source_file": "AGENTS.md",
                    "line_start": 1,
                    "line_end": 1,
                }
            ),
            encoding="utf-8",
        )
        ledger = repo / ".vesper" / "rules.json"
        ok_res = rc.apply_rule_spec(spec_file, repo_dir=repo, ledger_path=ledger)
        self.assertTrue(ok_res["ok"])
        ledger.chmod(0o440)
        orig_bytes = ledger.read_bytes()

        with mock.patch.object(rc, "gate_ledger", return_value={"ok": False, "reason": "injected"}):
            fail_res = rc.apply_rule_spec(spec_file, repo_dir=repo, ledger_path=ledger)
        self.assertFalse(fail_res["ok"])
        self.assertTrue(fail_res["rolled_back"])
        self.assertEqual(ledger.read_bytes(), orig_bytes)
        self.assertEqual(stat.S_IMODE(ledger.lstat().st_mode), 0o440)

    def test_r2_09_multilingual_quoted_literals_small_byte_limits_and_subjective_examples(self) -> None:
        # Quoted literal with internal semicolon is not split, and JSON key is extracted verbatim
        first = 'The JSON file "sample.json" must contain the key "release; mode".'
        second = "Don't change the tone."
        self.assertEqual(lex.split_clauses(f"{first} {second}"), [first, second])
        spec = rc._classify_prompt_clause(first)[2]
        self.assertEqual(
            spec,
            {"kind": "require_json_keys", "params": {"file": "sample.json", "required_keys": ["release; mode"]}},
        )

        # Literal small byte limit (< 64) is preserved rather than inflated
        small = rc._classify_prompt_clause("README.md must be at most 20 bytes.")[2]
        self.assertEqual(small["params"]["max_bytes"], 20)

        # Subjective clause quoting a mechanical phrase stays judgment (never compiled)
        subj = rc._classify_prompt_clause("Prefer a friendly tone such as `must stay under 20 bytes`.")
        self.assertEqual(subj[0:3], ("judgment", False, None))

    def test_r2_10_heal_finding_object_and_empty_patch_dual_base_diagnostics(self) -> None:
        repo = self._tmp / "repo_r210"
        repo.mkdir()
        finding_dir = repo / "findings"
        finding_dir.mkdir()
        (finding_dir / "empty.diff").write_bytes(b"")

        vcs = mock.Mock()
        vcs.current_revision.return_value = "fixture"
        arbiter = ha.HealArbiter(repo, sandbox_no_net=False, vcs_adapter=vcs, runner_adapter=mock.Mock())
        raw = {
            "id": "R2-EMPTY",
            "claim": "Empty patch diagnostic check",
            "repro_cmd": "false",
            "verify_cmd": "true",
            "regression_cmd": "true",
            "patch_diff_path": "./empty.diff",
            "timeout_sec": 3,
        }
        for inp in (raw, ha.Finding.from_dict(raw)):
            with self.subTest(kind=type(inp).__name__):
                dec = arbiter.evaluate(inp, finding_base_dir=finding_dir)
                self.assertEqual(dec.verdict, "DROPPED")
                self.assertEqual(dec.reason, "missing_or_empty_patch")
                self.assertIsNotNone(dec.diagnostics)
                assert dec.diagnostics is not None
                self.assertTrue(dec.diagnostics["exists_from_finding_dir"])
                self.assertFalse(dec.diagnostics["exists_from_repo_dir"])

    def test_r2_11_ci_workflow_discovers_all_cli_subcommand_help(self) -> None:
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("def command_paths(parser", ci_text)
        self.assertIn("command_paths(vesper.build_parser())", ci_text)

        def _walk(parser: argparse.ArgumentParser, prefix: tuple[str, ...] = ()):
            yield prefix
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for name, child in action.choices.items():
                        yield from _walk(child, prefix + (name,))

        discovered = list(_walk(vesper_mod.build_parser()))
        self.assertIn(("policy", "validate"), discovered)
        self.assertIn(("rules", "apply"), discovered)
        self.assertIn(("rules", "init-spec"), discovered)
        self.assertIn(("activate",), discovered)
        self.assertIn(("deactivate",), discovered)

    def test_r2_fast_path_does_not_import_re_or_g3(self) -> None:
        probe = (
            "import sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r}); "
            "import redline_guard as rg; "
            "r1 = rg.evaluate_hook_raw('{\"protocol\":\"generic\",\"event\":\"PreToolUse\",\"tool\":\"read_file\",\"tool_input\":{\"path\":\"README.md\"}}', protocol='generic'); "
            "r2 = rg.evaluate_hook_raw('{\"protocol\":\"generic\",\"event\":\"PreToolUse\",\"tool\":\"shell\",\"tool_input\":{\"command\":\"git status\"}}', protocol='generic'); "
            "assert r1['decision'] == 'allow' and r2['decision'] == 'allow', (r1, r2); "
            "loaded = [m for m in ('re', 'json', 'vesper_redline_g3', '_redline_g3', 'vesper_redline_ast', 'vesper_redline_policy', 'vesper_redline_crypto') if m in sys.modules]; "
            "assert not loaded, f'Unexpected imports on fast path: {loaded}'; "
            "print('FAST_PATH_CLEAN')"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe],
            capture_output=True,
            text=True,
            env=self.env,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "FAST_PATH_CLEAN")

    def test_r3_01_transcript_value_error_fails_closed(self) -> None:
        # Non-JSONDecodeError ValueError during transcript parsing must fail closed on Stop and PreInvocation.
        limit_getter = getattr(sys, "get_int_max_str_digits", None)
        limit = limit_getter() if limit_getter else 0
        if limit:
            oversized = self._tmp / "oversized-int.jsonl"
            oversized.write_text('{"number":' + ("9" * (limit + 1)) + "}\n", encoding="ascii")
            for event in ("Stop", "PreInvocation"):
                with self.subTest(case="int_max_str_digits", event=event):
                    payload = json.dumps(
                        {
                            "protocol": "generic",
                            "schema_version": "1.0",
                            "event": event,
                            "transcript_path": str(oversized),
                        }
                    )
                    res = rg.evaluate_hook_raw(payload, protocol="generic", event_override=event)
                    self.assertEqual(res["decision"], "deny", res)
                    self.assertIn("ValueError", res["reason"])

        # Controlled non-JSONDecodeError ValueError path (runs on both Python 3.9 and 3.12).
        controlled = self._tmp / "controlled-value-error.jsonl"
        controlled.write_text('{"number":42}\n', encoding="ascii")
        real_loads = json.loads

        def _fail_record(raw: str, *args, **kwargs):
            if raw.rstrip() == '{"number":42}':
                raise ValueError("controlled transcript conversion error")
            return real_loads(raw, *args, **kwargs)

        with mock.patch.object(json, "loads", side_effect=_fail_record):
            for event in ("Stop", "PreInvocation"):
                with self.subTest(case="controlled_value_error", event=event):
                    payload = json.dumps(
                        {
                            "protocol": "generic",
                            "schema_version": "1.0",
                            "event": event,
                            "transcript_path": str(controlled),
                        }
                    )
                    res = rg.evaluate_hook_raw(payload, protocol="generic", event_override=event)
                    self.assertEqual(res["decision"], "deny", res)
                    self.assertIn("ValueError", res["reason"])

    def test_r3_02_json_syntax_diagnostics_preserved(self) -> None:
        # Fast-path JSON syntax errors must preserve stdlib JSONDecodeError type, position, and message.
        samples = ("", " \t\n", "\ufeff{}", "{} x", "{}[]", "[1,]")
        for raw in samples:
            with self.subTest(raw=raw):
                with self.assertRaises(json.JSONDecodeError) as expected:
                    json.loads(raw)
                with self.assertRaises(json.JSONDecodeError) as actual:
                    rg._json_loads(raw)
                self.assertEqual(actual.exception.pos, expected.exception.pos)
                self.assertEqual(str(actual.exception), str(expected.exception))

        res = rg.evaluate_hook_raw("{} trailing", protocol="generic")
        self.assertEqual(res["decision"], "deny")
        self.assertIn("JSONDecodeError", res["reason"])


if __name__ == "__main__":
    unittest.main()
