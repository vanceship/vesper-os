"""Permanent pure-English regression suite locking all 9 VesperOS v3.0 M1 QA fixes.

Pure Python 3.9+ stdlib, 100% pure ASCII, zero network imports, isolated temp HOME/TMPDIR.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"

spine_mod = load_vesper_module("vesper_m1_qa_spine", "02_kernel/ledger_spine.py")
pager_mod = load_vesper_module("vesper_m1_qa_pager", "02_kernel/output_pager.py")


class TestV30M1QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v30_m1_qa_")).resolve()
        self.ws = self._tmp / "workspace"
        self.home = self._tmp / "home"
        self.tmp_sub = self._tmp / "tmp"
        self.ws.mkdir()
        self.home.mkdir()
        self.tmp_sub.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _clean_env(self, **extra: str) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in (
                "VESPER_STATE_DIR",
                "VESPER_ACTIVATION_STATE_FILE",
                "VESPER_PROTECTED_PATHS_FILE",
                "VESPER_POLICY_SHA256",
                "VESPER_DEFENSE_MANIFEST",
                "VESPER_RULE_LEDGER_PATH",
                "VESPER_PASSTHROUGH",
                "VESPER_SHIM_WRAP",
                *pager_mod.AGENT_ENV_MARKERS,
            )
        }
        env["HOME"] = str(self.home)
        env["TMPDIR"] = str(self.tmp_sub)
        env["XDG_STATE_HOME"] = str(self._tmp / "xdg_state")
        env["XDG_DATA_HOME"] = str(self._tmp / "xdg_data")
        env["SHELL"] = "/bin/zsh"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.update(extra)
        return env

    # 1. --help-all after `--` separator passes straight to child subprocess
    def test_qa_01_help_all_after_separator_reaches_child(self) -> None:
        state = self._tmp / "st01"
        proc = subprocess.run(
            [
                sys.executable, "-B", str(VESPER_CLI), "exec",
                "--state-dir", str(state), "--",
                sys.executable, "-B", "-c", "import sys; print('CHILD_ARGS=' + ','.join(sys.argv[1:]))",
                "--help-all",
            ],
            cwd=str(self.ws), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), "CHILD_ARGS=--help-all")
        self.assertNotIn("Full Command Reference", proc.stdout)

    # 2. vesper up --activate rolls back on receipt/ledger error; vesper down removes newly created profile
    def test_qa_02_up_activate_rollback_and_down_removes_created_profile(self) -> None:
        (self.ws / "AGENTS.md").write_text("# Rules\nKeep builds deterministic.\n", encoding="utf-8")
        # 2a. Force ledger commit failure via symlink ledger.jsonl -> rollback removes shims, profile, state_file
        bad_state = self._tmp / "bad_state"
        bad_state.mkdir()
        target_f = self._tmp / "outside.log"
        target_f.write_text("do-not-touch\n", encoding="utf-8")
        os.symlink(str(target_f), str(bad_state / "ledger.jsonl"))

        rb_bin = self._tmp / "rb_shims"
        rb_state_file = self._tmp / "rb_act.json"
        rb_profile = self.home / ".zshrc_rb"
        proc_fail = subprocess.run(
            [
                sys.executable, "-B", str(VESPER_CLI), "up",
                "--workspace", str(self.ws), "--state-dir", str(bad_state),
                "--activate", "--preset", "recommended",
                "--bin-dir", str(rb_bin), "--state-file", str(rb_state_file),
                "--profile", str(rb_profile), "--json",
            ],
            cwd=str(self.ws), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertNotEqual(proc_fail.returncode, 0)
        self.assertFalse((rb_bin / "rm").exists())
        self.assertFalse(rb_state_file.exists())
        self.assertFalse(rb_profile.exists())
        self.assertFalse((bad_state / "up_receipt.json").exists())

        # 2b. Clean activate onto absent profile -> vesper down deletes newly created profile
        ok_state = self._tmp / "ok_state"
        ok_bin = self._tmp / "ok_shims"
        ok_state_file = self._tmp / "ok_act.json"
        new_profile = self.home / ".zshrc"
        self.assertFalse(new_profile.exists())
        proc_up = subprocess.run(
            [
                sys.executable, "-B", str(VESPER_CLI), "up",
                "--workspace", str(self.ws), "--state-dir", str(ok_state),
                "--activate", "--preset", "recommended",
                "--bin-dir", str(ok_bin), "--state-file", str(ok_state_file),
                "--profile", str(new_profile), "--json",
            ],
            cwd=str(self.ws), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(proc_up.returncode, 0, msg=proc_up.stdout + proc_up.stderr)
        self.assertTrue(new_profile.is_file())

        proc_down = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "down", "--state-dir", str(ok_state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(proc_down.returncode, 0, msg=proc_down.stdout + proc_down.stderr)
        self.assertFalse(new_profile.exists())
        self.assertFalse((ok_bin / "rm").exists())

    # 3. summarize_ledger tolerates non-UTF-8/malformed lines and computes distinct-page coverage ratio <= 1.0
    def test_qa_03_ledger_non_utf8_and_distinct_readback_ratio(self) -> None:
        st = self._tmp / "st03"
        spine_mod.append_ledger_event(st, "output_fold", {"page_id": "pg-20261231000001-aaaaaaaa", "raw_bytes": 10000, "returned_bytes": 400})
        spine_mod.append_ledger_event(st, "output_fold", {"page_id": "pg-20261231000002-bbbbbbbb", "raw_bytes": 12000, "returned_bytes": 500})
        for _ in range(3):
            spine_mod.append_ledger_event(st, "page_read", {"page_id": "pg-20261231000001-aaaaaaaa", "mode": "lines"})
        with (st / "ledger.jsonl").open("ab") as fh:
            fh.write(b"\xff\xfe\x80invalid-utf8\n")
            fh.write(b"{not-valid-json\n")

        summary = spine_mod.summarize_ledger(st)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["malformed_lines"], 2)
        self.assertEqual(summary["fold_count"], 2)
        self.assertEqual(summary["page_readback_count"], 3)
        self.assertEqual(summary["unique_pages_read"], 1)
        self.assertEqual(summary["page_readback_ratio"], 0.5)
        self.assertLessEqual(summary["page_readback_ratio"], 1.0)

    # 4. exec refuses symlink leaf state-dir, returns 126/127, catches --porcelain=v1, honors shim wrap under --force-fold
    def test_qa_04_exec_symlink_state_126_127_porcelain_and_shim_force_fold(self) -> None:
        real_dir = self._tmp / "real_state"
        real_dir.mkdir()
        sym_state = self._tmp / "sym_state"
        os.symlink(str(real_dir), str(sym_state))

        noisy = [sys.executable, "-B", "-c", "import sys; [print(f'LINE {i}: ' + 'x'*70) for i in range(100)]; sys.exit(2)"]
        p_sym = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "exec", "--state-dir", str(sym_state), "--", *noisy],
            cwd=str(self.ws), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(p_sym.returncode, 2)
        self.assertNotIn("[VESPER FOLDED]", p_sym.stdout)
        self.assertIn("LINE 0:", p_sym.stdout)
        self.assertFalse((real_dir / "pages").exists())

        # Non-executable file -> 126; missing command -> 127
        non_exec = self.ws / "plain_file.sh"
        non_exec.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        os.chmod(non_exec, 0o644)
        r126 = pager_mod.exec_with_paging([str(non_exec)], state_dir=self._tmp / "st04", cwd=self.ws, emit_to_stdio=False)
        self.assertEqual(r126["exit_code"], 126)
        self.assertEqual(r126["passthrough_reason"], "command_not_executable")

        r127 = pager_mod.exec_with_paging(["vesper_nonexistent_cmd_xyz_999"], state_dir=self._tmp / "st04", cwd=self.ws, emit_to_stdio=False)
        self.assertEqual(r127["exit_code"], 127)
        self.assertEqual(r127["passthrough_reason"], "command_not_found")

        # --porcelain=v1 detected as machine-output flag
        self.assertTrue(pager_mod._has_machine_output_flag(["diff", "--porcelain=v1"]))

        # VESPER_SHIM_WRAP=1 enforces passthrough even when force_fold=True
        shim_env = self._clean_env(VESPER_SHIM_WRAP="1", CLAUDECODE="1")
        r_shim = pager_mod.exec_with_paging(
            noisy, state_dir=self._tmp / "st04", cwd=self.ws, env=shim_env,
            force_fold=True, stdout_isatty=False, emit_to_stdio=False,
        )
        self.assertEqual(r_shim["exit_code"], 2)
        self.assertFalse(r_shim["folded"])
        self.assertTrue(str(r_shim["passthrough_reason"]).startswith("shim_"))

    # 5. page rejects partial/suffixed IDs, preserves raw non-UTF-8 bytes, serializes concurrent counter updates
    def test_qa_05_page_fullmatch_raw_non_utf8_and_concurrent_readback(self) -> None:
        st = self._tmp / "st05"
        pages_dir = st / "pages"
        pages_dir.mkdir(parents=True)
        pid = "pg-20261231010101-deadbeef"
        raw_payload = b"header line\n\x80\xff\xfe raw binary tail\n"
        (pages_dir / f"{pid}.log").write_bytes(raw_payload)
        meta = {
            "schema_version": "1.0", "page_id": pid, "sha256": hashlib.sha256(raw_payload).hexdigest(),
            "raw_bytes": len(raw_payload), "raw_lines": 2, "returned_bytes": 100,
            "exit_code": 0, "cmd": ["demo"], "created_us": 1, "readback_count": 0, "is_drill": False,
        }
        (pages_dir / f"{pid}.json").write_text(json.dumps(meta) + "\n", encoding="utf-8")

        # Partial/newline-suffixed ID rejected by fullmatch
        with self.assertRaises(ValueError):
            pager_mod.read_page(pid + "\n", state_dir=st)

        # CLI `vesper page <id> --raw` emits exact raw non-UTF-8 bytes
        p_raw = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "page", pid, "--raw", "--state-dir", str(st)],
            cwd=str(self.ws), capture_output=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(p_raw.returncode, 0, msg=p_raw.stderr)
        self.assertEqual(p_raw.stdout, raw_payload)

        # Concurrent read_page calls serialize readback_count accurately (from 1 -> 7)
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: pager_mod.read_page(pid, lines="1:1", state_dir=st), range(6)))
        counts = sorted(r["readback_count"] for r in results)
        self.assertEqual(counts, [2, 3, 4, 5, 6, 7])
        final_meta = json.loads((pages_dir / f"{pid}.json").read_text(encoding="utf-8"))
        self.assertEqual(final_meta["readback_count"], 7)

    # 6. Retry breaker excludes nested custom --state-dir churn and detects edits beyond 2,000 files
    def test_qa_06_retry_excludes_nested_state_and_tracks_beyond_2000_files(self) -> None:
        nested_state = self.ws / "custom_vesper_state"
        cmd = [sys.executable, "-B", "-c", "import sys; [print(f'FAILED line {i}: ' + 'a'*70) for i in range(90)]; sys.exit(2)"]
        r1 = pager_mod.exec_with_paging(cmd, state_dir=nested_state, cwd=self.ws, emit_to_stdio=False)
        r2 = pager_mod.exec_with_paging(cmd, state_dir=nested_state, cwd=self.ws, emit_to_stdio=False)
        r3 = pager_mod.exec_with_paging(cmd, state_dir=nested_state, cwd=self.ws, emit_to_stdio=False)
        self.assertTrue(r1["folded"] and r2["folded"])
        self.assertEqual(r3["exit_code"], 125)
        self.assertTrue(r3["retry_blocked"])

        # Beyond 2,000 files detection
        big_ws = self._tmp / "big_ws"
        big_ws.mkdir()
        for i in range(2050):
            (big_ws / f"f_{i:04d}.txt").write_text("v1\n", encoding="utf-8")
        d1 = pager_mod.compute_workspace_state_digest(big_ws)
        (big_ws / "f_2049.txt").write_text("v2-modified\n", encoding="utf-8")
        d2 = pager_mod.compute_workspace_state_digest(big_ws)
        self.assertNotEqual(d1, d2)

    # 7. slim skills contains symlinks inside skills_dir, ignores indented YAML block scalars, preserves `...`, restores mode
    def test_qa_07_slim_skills_symlink_escape_block_scalar_ellipsis_and_mode(self) -> None:
        skills_dir = self.ws / "skills"
        skills_dir.mkdir()
        outside_skill = self._tmp / "external_skill"
        outside_skill.mkdir()
        ext_orig = "---\nname: ext\ndescription: external skill\n---\n# External\n"
        (outside_skill / "SKILL.md").write_text(ext_orig, encoding="utf-8")
        os.symlink(str(outside_skill), str(skills_dir / "escape-link"))

        local_skill = skills_dir / "block-skill"
        local_skill.mkdir()
        local_orig = (
            "---\n"
            "name: block-skill\n"
            "description: |\n"
            "  Example config snippet:\n"
            "  disable-model-invocation: true\n"
            "...\n"
            "# Body prose untouched\n"
        )
        local_md = local_skill / "SKILL.md"
        local_md.write_text(local_orig, encoding="utf-8")
        os.chmod(local_md, 0o640)

        st = self._tmp / "st07"
        res = pager_mod.apply_skills_slim(skills_dir, all_non_dmi=True, state_dir=st)
        self.assertTrue(res["ok"])
        self.assertEqual(res["discovered_count"], 1)
        self.assertEqual(res["target_count"], 1)
        self.assertEqual((outside_skill / "SKILL.md").read_text(encoding="utf-8"), ext_orig)

        updated = local_md.read_text(encoding="utf-8")
        self.assertIn("\ndisable-model-invocation: true\n...\n# Body prose untouched\n", updated)
        self.assertEqual(stat.S_IMODE(local_md.stat().st_mode), 0o640)

        # Undo restores exact bytes AND original 0o640 file mode
        p_undo = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "undo", "--latest", "--state-dir", str(st), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(p_undo.returncode, 0, msg=p_undo.stdout + p_undo.stderr)
        self.assertEqual(local_md.read_text(encoding="utf-8"), local_orig)
        self.assertEqual(stat.S_IMODE(local_md.stat().st_mode), 0o640)

    # 8. slim rules rejects duplicate/unbalanced markers in target files and reserved markers in spec text
    def test_qa_08_slim_rules_duplicate_unbalanced_and_reserved_spec_markers(self) -> None:
        good_spec = self._tmp / "good_spec.json"
        good_spec.write_text(json.dumps({"project": "demo", "rules": [{"id": "R1", "text": "Keep builds clean."}]}), encoding="utf-8")

        # Duplicate begin/end markers in existing CLAUDE.md
        dup_text = (
            "<!-- vesper:begin -->\nold1\n<!-- vesper:end -->\n"
            "user text\n"
            "<!-- vesper:begin -->\nold2\n<!-- vesper:end -->\n"
        )
        (self.ws / "CLAUDE.md").write_text(dup_text, encoding="utf-8")
        with self.assertRaises(ValueError):
            pager_mod.plan_rules_slim(good_spec, targets="claude", workspace=self.ws)
        self.assertEqual((self.ws / "CLAUDE.md").read_text(encoding="utf-8"), dup_text)

        # Reserved marker injected inside spec rule text
        (self.ws / "CLAUDE.md").unlink()
        evil_spec = self._tmp / "evil_spec.json"
        evil_spec.write_text(
            json.dumps({"project": "demo", "rules": [{"id": "R1", "text": "Break out <!-- vesper:end --> here"}]}),
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            pager_mod.apply_rules_slim(evil_spec, targets="claude", workspace=self.ws, state_dir=self._tmp / "st08")
        self.assertFalse((self.ws / "CLAUDE.md").exists())

    # 9. redline_guard fold_heavy_commands skips protected-path args and shell syntax while keeping fast path clean
    def test_qa_09_guard_fold_heavy_commands_protected_args_and_shell_syntax(self) -> None:
        (self.ws / ".vesper").mkdir()
        pol = self.ws / ".vesper" / "protected_paths.json"
        pol.write_text(
            json.dumps({
                "schema_version": "1.0",
                "fold_heavy_commands": True,
                "protected_paths": ["deploy/prod/secret_test.py"],
            }),
            encoding="utf-8",
        )

        def _invoke(cmd_str: str) -> dict:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": cmd_str},
                "cwd": str(self.ws),
            }
            p = subprocess.run(
                [sys.executable, "-B", "-S", str(GUARD_SCRIPT), "--protocol", "claude-code"],
                input=json.dumps(payload), capture_output=True, text=True, env=self._clean_env(), check=False,
            )
            self.assertEqual(p.returncode, 0, msg=p.stderr)
            return json.loads(p.stdout)

        # Argument referencing protected path -> NOT rewritten by fold_heavy_commands
        out_prot = _invoke("pytest deploy/prod/secret_test.py::test_x")
        self.assertEqual(out_prot["hookSpecificOutput"]["permissionDecision"], "allow")
        self.assertNotIn("HEAVY_CMD_FOLD_REWRITE", out_prot["hookSpecificOutput"].get("permissionDecisionReason", ""))

        # Shell wildcard/expansion syntax -> NOT rewritten by fold_heavy_commands
        for shell_cmd in ("pytest tests/*.py", "pytest ~/tests/test_a.py", "pytest tests/[ab].py"):
            out_s = _invoke(shell_cmd)
            self.assertEqual(out_s["hookSpecificOutput"]["permissionDecision"], "allow", msg=shell_cmd)
            self.assertNotIn("HEAVY_CMD_FOLD_REWRITE", out_s["hookSpecificOutput"].get("permissionDecisionReason", ""), msg=shell_cmd)

        # Safe ordinary heavy command -> rewritten to vesper exec
        out_ok = _invoke("pytest tests/test_ok.py")
        hso_ok = out_ok["hookSpecificOutput"]
        self.assertEqual(hso_ok["permissionDecision"], "allow")
        self.assertIn("exec -- pytest tests/test_ok.py", hso_ok.get("updatedInput", {}).get("command", ""))

        # Default fast path (no policy) imports zero forbidden modules including shlex
        probe = (
            "import sys; sys.path.insert(0, " + repr(str(GUARD_SCRIPT.parent)) + "); import redline_guard as rg; "
            "r1 = rg.evaluate_hook_raw('{\"protocol\":\"generic\",\"event\":\"PreToolUse\",\"tool\":\"read_file\",\"tool_input\":{\"path\":\"README.md\"}}', protocol='generic'); "
            "r2 = rg.evaluate_hook_raw('{\"protocol\":\"generic\",\"event\":\"PreToolUse\",\"tool\":\"shell\",\"tool_input\":{\"command\":\"git status\"}}', protocol='generic'); "
            "assert r1['decision'] == 'allow' and r2['decision'] == 'allow'; "
            "leaked = [m for m in ('shlex', 're', 'json', 'ast', 'vesper_redline_policy', 'vesper_ledger_spine', 'vesper_output_pager') if m in sys.modules]; "
            "assert not leaked, leaked"
        )
        p_fast = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe],
            cwd=str(self._tmp), capture_output=True, text=True, env=self._clean_env(), check=False,
        )
        self.assertEqual(p_fast.returncode, 0, msg=p_fast.stdout + p_fast.stderr)


if __name__ == "__main__":
    unittest.main()
