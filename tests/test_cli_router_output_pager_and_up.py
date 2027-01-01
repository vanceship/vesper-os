"""Permanent pure-English regression suite for VesperOS v3.0 Milestone 1 (M1).

Covers:
  1. Static guarantees: `vesper.py <= 280` LOC, `ledger_spine.py <= 550` LOC,
     `output_pager.py <= 900` LOC, `07_context/*.py <= 1500` LOC, pure ASCII, zero network imports.
  2. Thin lazy router: PEP 562 `__getattr__`, bare `vesper` 12-line welcome card (exit 0, zero write),
     7-verb porcelain `--help`, and `--help-all` complete command reference.
  3. Event spine & `vesper up` / `vesper down`: atomic writes, 0700/0600 permissions, real-vs-drill
     exclusion in `summarize_ledger`, non-invasive 2 live drills, fail-closed drill failure, and
     clean `--activate` / `vesper down` roundtrip.
  4. Process-boundary output pager (`vesper exec` / `vesper run` & `vesper page`): physical stdout
     reduction, exact exit-code preservation, all 4 unconditional passthrough locks (env, shim
     TTY/marker/flags/allowlist, small/binary, storage fallback), `--lines`/`--grep`/`--raw`,
     path-traversal & SHA-256 tamper refusal, and `page_readback_ratio`.
  5. Same-failure no-progress retry-loop breaker: blocks 3rd identical failure (exit 125),
     logs `retry_trip`, `--allow-retry` bypass, and reset on workspace modification or pass.
  6. Optional `PreToolUse` `fold_heavy_commands` rewrite in `redline_guard.py` + zero hot-path cost.
  7. `vesper slim skills` (symlink dedup, frontmatter DMI insertion, byte-exact body preservation,
     host_support note, conflict-safe undo) and `vesper slim rules` (4-client managed blocks,
     constitution JSON compatibility, user-prose preservation, symlink refusal, conflict-safe undo).
"""

from __future__ import annotations

import ast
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

spine_mod = load_vesper_module("vesper_m1_ledger_spine_test", "02_kernel/ledger_spine.py")
pager_mod = load_vesper_module("vesper_m1_output_pager_test", "02_kernel/output_pager.py")
slim_mod = load_vesper_module("vesper_m1_memory_slimmer_test", "07_context/memory_slimmer.py")

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "socket", "ssl", "ftplib", "smtplib", "xmlrpc", "asyncio"})


def _tree_snapshot(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for fn in sorted(fns):
            p = Path(dp) / fn
            if p.is_symlink():
                snap[p.relative_to(root).as_posix()] = (-1, os.readlink(p))
            else:
                raw = p.read_bytes()
                snap[p.relative_to(root).as_posix()] = (len(raw), hashlib.sha256(raw).hexdigest())
    return snap


class TestV30M1StaticAndRouter(unittest.TestCase):
    def test_m1_loc_ascii_and_zero_network_ast_guarantees(self) -> None:
        budgets = {
            "python/vesper.py": 280,
            "python/02_kernel/ledger_spine.py": 550,
            "python/02_kernel/output_pager.py": 900,
        }
        for rel, max_loc in budgets.items():
            p = REPO_ROOT / rel
            raw = p.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")
            loc = len(raw.splitlines())
            self.assertLessEqual(loc, max_loc, msg=f"{rel} LOC {loc} exceeded {max_loc}")
            tree = ast.parse(raw.decode("ascii"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, msg=f"{rel}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, msg=f"{rel}: {node.module}")

        ctx_loc = sum(len(p.read_bytes().splitlines()) for p in sorted((REPO_ROOT / "python" / "07_context").glob("*.py")))
        self.assertLessEqual(ctx_loc, 1500)

    def test_pep562_lazy_getattr_welcome_card_and_help_modes(self) -> None:
        vesper_mod = load_vesper_module("vesper_m1_lazy_router_probe", "vesper.py")
        self.assertEqual(vesper_mod.__version__, "0.0.15")
        parser = vesper_mod.build_parser()
        self.assertIsNotNone(parser)
        self.assertTrue(callable(vesper_mod.cmd_status))
        self.assertTrue(callable(vesper_mod.cmd_up))
        self.assertTrue(callable(vesper_mod.cmd_exec))

        with tempfile.TemporaryDirectory(prefix="vesper_m1_welcome_") as tmp:
            ws = Path(tmp).resolve()
            (ws / "AGENTS.md").write_text("# Workspace rules\nKeep builds clean.\n", encoding="utf-8")
            before = _tree_snapshot(ws)
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XDG_STATE_HOME": str(ws / "empty_xdg")}
            env.pop("VESPER_ACTIVATION_STATE_FILE", None)

            # Bare `vesper` welcome card: exit 0, zero writes, 12-line pure-English card
            w_proc = subprocess.run(
                [sys.executable, "-B", str(VESPER_CLI)],
                cwd=str(ws), capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(w_proc.returncode, 0, msg=w_proc.stderr)
            self.assertEqual(before, _tree_snapshot(ws))
            lines = w_proc.stdout.strip().splitlines()
            self.assertEqual(len(lines), 12, msg=w_proc.stdout)
            self.assertIn("VesperOS v0.0.15", w_proc.stdout)
            self.assertIn("1. vesper up", w_proc.stdout)
            self.assertIn("2. vesper exec -- <cmd>", w_proc.stdout)
            self.assertIn("3. vesper xray --share", w_proc.stdout)
            self.assertIn("vesper --help-all", w_proc.stdout)
            self.assertIn("Guardrails: INACTIVE", w_proc.stdout)

            # 7-verb porcelain --help
            h_proc = subprocess.run(
                [sys.executable, "-B", str(VESPER_CLI), "--help"],
                cwd=str(ws), capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(h_proc.returncode, 0)
            for token in ("Core Porcelain Workflows:", "vesper up", "vesper exec", "vesper xray", "vesper slim memory", "vesper activate", "vesper rules", "vesper harden", "--help-all"):
                self.assertIn(token, h_proc.stdout)

            # --help-all includes full plumbing commands
            ha_proc = subprocess.run(
                [sys.executable, "-B", str(VESPER_CLI), "--help-all"],
                cwd=str(ws), capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(ha_proc.returncode, 0)
            for token in ("init-db", "event-tick", "sign-envelope", "tournament", "up", "down", "exec", "page"):
                self.assertIn(token, ha_proc.stdout)


class TestV30M1LedgerSpineAndUpDown(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m1_up_")).resolve()
        self.ws = self._tmp / "workspace"
        self.home = self._tmp / "home"
        self.state = self._tmp / "state"
        self.ws.mkdir()
        self.home.mkdir()
        (self.ws / "AGENTS.md").write_text("# Rules\nKeep tests deterministic.\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_ledger_spine_permissions_symlink_refusal_and_drill_exclusion(self) -> None:
        spine_mod.append_ledger_event(
            self.state, "output_fold", {"page_id": "pg-drill-1", "raw_bytes": 50000, "returned_bytes": 500}, is_drill=True,
        )
        spine_mod.append_ledger_event(
            self.state, "output_fold", {"page_id": "pg-real-1", "raw_bytes": 20000, "returned_bytes": 600}, is_drill=False,
        )
        spine_mod.append_ledger_event(
            self.state, "page_read", {"page_id": "pg-real-1", "mode": "lines"}, is_drill=False,
        )
        spine_mod.append_ledger_event(
            self.state, "guard_block", {"rule": "G3"}, is_drill=False,
        )
        spine_mod.append_ledger_event(
            self.state, "retry_trip", {"last_exit_code": 1}, is_drill=False,
        )

        ledger_file = self.state / "ledger.jsonl"
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(ledger_file.stat().st_mode), 0o600)

        summary = spine_mod.summarize_ledger(self.state)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["drill_event_count"], 1)
        self.assertEqual(summary["real_event_count"], 4)
        self.assertEqual(summary["fold_count"], 1)
        self.assertEqual(summary["total_raw_bytes"], 20000)
        self.assertEqual(summary["total_returned_bytes"], 600)
        self.assertEqual(summary["net_bytes_saved"], 19400)
        self.assertEqual(summary["page_readback_count"], 1)
        self.assertEqual(summary["page_readback_ratio"], 1.0)
        self.assertEqual(summary["guard_block_count"], 1)
        self.assertEqual(summary["retry_trip_count"], 1)

        # Symlink target refusal in atomic_write_bytes
        real_f = self._tmp / "real.txt"
        real_f.write_text("keep", encoding="utf-8")
        sym_f = self._tmp / "sym.txt"
        os.symlink(str(real_f), str(sym_f))
        with self.assertRaises(ValueError):
            spine_mod.atomic_write_bytes(sym_f, b"overwrite")
        self.assertEqual(real_f.read_text(encoding="utf-8"), "keep")

    def test_vesper_up_default_non_invasive_two_live_drills_and_fail_closed(self) -> None:
        before_ws = _tree_snapshot(self.ws)
        before_home = _tree_snapshot(self.home)
        env = {
            **os.environ, "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.home), "XDG_STATE_HOME": str(self._tmp / "xdg_state"),
            "XDG_DATA_HOME": str(self._tmp / "xdg_data"),
        }
        proc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "up", "--workspace", str(self.ws), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertFalse(data["activated"])
        self.assertTrue(data["drills"]["guard"]["ok"])
        self.assertEqual(data["drills"]["guard"]["decision"], "deny")
        self.assertTrue(data["drills"]["guard"]["decoy_intact"])
        self.assertGreater(data["drill_guard_ms"], 0.0)
        self.assertTrue(data["drills"]["pager"]["ok"])
        self.assertEqual(data["drills"]["pager"]["exit_code"], 1)
        self.assertLessEqual(data["drills"]["pager"]["returned_bytes"], 1500)
        self.assertTrue(data["drills"]["pager"]["sha256_verified"])
        self.assertEqual(before_ws, _tree_snapshot(self.ws))
        self.assertEqual(before_home, _tree_snapshot(self.home))

        # Fail-closed check: a broken guard that allows rm -rf MUST fail `vesper up`!
        fake_guard = self._tmp / "allow_all_guard.py"
        fake_guard.write_text(
            'import json, sys\nprint(json.dumps({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}))\n',
            encoding="utf-8",
        )
        bad_res = spine_mod.run_vesper_up(workspace=self.ws, guard_path=fake_guard)
        self.assertFalse(bad_res["ok"])
        self.assertFalse(bad_res["drills"]["guard"]["ok"])

    def test_vesper_up_activate_and_vesper_down_byte_exact_uninstall(self) -> None:
        profile = self.home / ".zshrc"
        orig_profile = "# User existing shell config\nexport EDITOR=vim\n"
        profile.write_text(orig_profile, encoding="utf-8")
        bin_dir = self._tmp / "shims"
        state_file = self._tmp / "act_state.json"

        env = {
            **os.environ, "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.home), "SHELL": "/bin/zsh",
            "XDG_STATE_HOME": str(self._tmp / "xdg_state"),
            "XDG_DATA_HOME": str(self._tmp / "xdg_data"),
        }
        up_proc = subprocess.run(
            [
                sys.executable, "-B", str(VESPER_CLI), "up",
                "--workspace", str(self.ws), "--state-dir", str(self.state),
                "--activate", "--preset", "recommended",
                "--bin-dir", str(bin_dir), "--state-file", str(state_file),
                "--profile", str(profile), "--json",
            ],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(up_proc.returncode, 0, msg=up_proc.stdout + up_proc.stderr)
        up_data = json.loads(up_proc.stdout)
        self.assertTrue(up_data["ok"] and up_data["activated"])
        self.assertTrue((self.state / "up_receipt.json").is_file())
        self.assertTrue((bin_dir / "rm").is_file())
        self.assertIn("vesper-activate", profile.read_text(encoding="utf-8"))

        down_proc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "down", "--state-dir", str(self.state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(down_proc.returncode, 0, msg=down_proc.stdout + down_proc.stderr)
        down_data = json.loads(down_proc.stdout)
        self.assertTrue(down_data["ok"])
        self.assertTrue(down_data["receipt_removed"])
        self.assertFalse((bin_dir / "rm").exists())
        self.assertEqual(profile.read_text(encoding="utf-8"), orig_profile)


class TestV30M1OutputPagerAndRetryBreaker(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m1_pager_")).resolve()
        self.ws = self._tmp / "ws"
        self.state = self._tmp / "state"
        self.ws.mkdir()
        (self.ws / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _noisy_fail_cmd(self, rc: int = 3) -> list[str]:
        script = (
            "import sys\n"
            "for i in range(1, 221):\n"
            "    if i == 77:\n"
            "        print('FAILED tests/test_core.py::test_math - AssertionError: 2 != 3')\n"
            "    elif i == 150:\n"
            "        print('ERROR [unclosed-bracket-literal] detail at app.py:12')\n"
            "    else:\n"
            "        print(f'ok line {i:03d}: ' + ('a' * 80))\n"
            f"sys.exit({rc})\n"
        )
        return [sys.executable, "-B", "-c", script]

    def test_exec_fold_exit_code_page_readback_sha_and_ratio(self) -> None:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "exec", "--state-dir", str(self.state), "--", *self._noisy_fail_cmd(rc=3)],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 3, msg=proc.stderr)
        self.assertLessEqual(len(proc.stdout.encode("utf-8")), 1400)
        self.assertIn("[VESPER FOLDED]", proc.stdout)
        self.assertIn("[VESPER PAGE]", proc.stdout)
        self.assertIn("FAILED tests/test_core.py::test_math", proc.stdout)

        # Extract page_id from header
        page_id = proc.stdout.splitlines()[0].split("page=")[1].strip()
        self.assertRegex(page_id, r"^pg-\d{14}-[0-9a-f]{8}$")

        # `vesper page --lines`
        p_lines = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "page", page_id, "--lines", "1:5", "--state-dir", str(self.state)],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_lines.returncode, 0, msg=p_lines.stderr)
        self.assertIn("ok line 001:", p_lines.stdout)
        self.assertNotIn("ok line 006:", p_lines.stdout)

        # `vesper page --grep` including invalid-regex literal fallback
        p_grep = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "page", page_id, "--grep", "[unclosed", "--state-dir", str(self.state)],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_grep.returncode, 0, msg=p_grep.stderr)
        self.assertIn("150: ERROR [unclosed-bracket-literal]", p_grep.stdout)

        # `vesper page --raw --max-bytes 200` truncates cleanly
        p_raw = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "page", page_id, "--raw", "--max-bytes", "200", "--state-dir", str(self.state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_raw.returncode, 0, msg=p_raw.stderr)
        raw_doc = json.loads(p_raw.stdout)
        self.assertTrue(raw_doc["truncated"] and raw_doc["sha256_verified"])
        self.assertEqual(raw_doc["readback_count"], 3)

        # Verify ledger readback ratio
        summary = spine_mod.summarize_ledger(self.state)
        self.assertEqual(summary["fold_count"], 1)
        self.assertEqual(summary["page_readback_count"], 3)
        self.assertEqual(summary["page_readback_ratio"], 1.0)

        # Path traversal refusal
        with self.assertRaises(ValueError):
            pager_mod.read_page("../escape", state_dir=self.state)

        # SHA-256 tamper refusal
        log_file = self.state / "pages" / f"{page_id}.log"
        log_file.write_bytes(log_file.read_bytes() + b"tampered")
        with self.assertRaises(ValueError):
            pager_mod.read_page(page_id, state_dir=self.state)

    def test_four_unconditional_passthrough_locks(self) -> None:
        # Lock 1: VESPER_PASSTHROUGH=1
        res1 = pager_mod.exec_with_paging(
            self._noisy_fail_cmd(rc=2),
            state_dir=self.state, cwd=self.ws,
            env={**os.environ, "VESPER_PASSTHROUGH": "1"},
            emit_to_stdio=False,
        )
        self.assertEqual(res1["exit_code"], 2)
        self.assertFalse(res1["folded"])
        self.assertEqual(res1["passthrough_reason"], "env_passthrough")
        self.assertGreater(len(res1["stdout_bytes"]), 15000)

        # Lock 2: VESPER_SHIM_WRAP=1 checks (TTY, missing marker, machine flag, non-allowlist like cat)
        for label, cmd, env_extra, isatty in (
            ("tty", ["pytest", "-q"], {"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, True),
            ("no_marker", ["pytest", "-q"], {"VESPER_SHIM_WRAP": "1"}, False),
            ("quiet_flag", ["pytest", "-q"], {"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, False),
            ("json_flag", ["pytest", "--json"], {"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, False),
            ("porcelain_flag", ["git", "diff", "--porcelain"], {"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, False),
            ("never_cat", ["cat", "app.py"], {"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, False),
            ("git_status_not_allow", ["git", "status"], {"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, False),
        ):
            clean_env = {k: v for k, v in os.environ.items() if k not in pager_mod.AGENT_ENV_MARKERS}
            clean_env.update(env_extra)
            reason = pager_mod._shim_wrap_passthrough_reason(cmd, env=clean_env, stdout_isatty=isatty)
            self.assertIsNotNone(reason, msg=f"Lock 2 should passthrough for {label}")

        # Allowlisted shim wrap (pytest or git diff, non-TTY, agent marker, no machine/quiet flag) -> allowed to fold
        clean_env = {k: v for k, v in os.environ.items() if k not in pager_mod.AGENT_ENV_MARKERS}
        clean_env.update({"VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"})
        self.assertIsNone(pager_mod._shim_wrap_passthrough_reason(["pytest", "-v"], env=clean_env, stdout_isatty=False))
        self.assertIsNone(pager_mod._shim_wrap_passthrough_reason(["git", "diff", "HEAD"], env=clean_env, stdout_isatty=False))

        # Lock 3a: Small output passthrough
        small = pager_mod.exec_with_paging(
            [sys.executable, "-B", "-c", "print('tiny output')"],
            state_dir=self.state, cwd=self.ws, emit_to_stdio=False,
        )
        self.assertEqual(small["exit_code"], 0)
        self.assertFalse(small["folded"])
        self.assertEqual(small["passthrough_reason"], "below_threshold")
        self.assertEqual(small["stdout_bytes"], b"tiny output\n")

        # Lock 3b: Binary NUL output passthrough even > 10 KB and with force_fold=True
        binary = pager_mod.exec_with_paging(
            [sys.executable, "-B", "-c", "import sys; sys.stdout.buffer.write(b'PNG\\x00' + b'X' * 10000)"],
            state_dir=self.state, cwd=self.ws, force_fold=True, emit_to_stdio=False,
        )
        self.assertFalse(binary["folded"])
        self.assertEqual(binary["passthrough_reason"], "binary_output")
        self.assertIn(b"\x00", binary["stdout_bytes"])

        # Lock 4: Storage failure fallback (symlink state dir refused -> verbatim output returned)
        bad_state = self._tmp / "sym_state"
        os.symlink(str(self._tmp), str(bad_state))
        fb = pager_mod.exec_with_paging(
            self._noisy_fail_cmd(rc=4),
            state_dir=bad_state, cwd=self.ws, emit_to_stdio=False,
        )
        self.assertEqual(fb["exit_code"], 4)
        self.assertFalse(fb["folded"])
        self.assertEqual(fb["passthrough_reason"], "storage_fallback")
        self.assertGreater(len(fb["stdout_bytes"]), 15000)

    def test_retry_breaker_blocks_3rd_identical_run_and_resets_on_change(self) -> None:
        cmd = [sys.executable, "-B", "-c", "import sys; print('AssertionError: boom 0.12s'); sys.exit(2)"]
        r1 = pager_mod.exec_with_paging(cmd, state_dir=self.state, cwd=self.ws, emit_to_stdio=False)
        r2 = pager_mod.exec_with_paging(cmd, state_dir=self.state, cwd=self.ws, emit_to_stdio=False)
        r3 = pager_mod.exec_with_paging(cmd, state_dir=self.state, cwd=self.ws, emit_to_stdio=False)
        self.assertEqual(r1["exit_code"], 2)
        self.assertFalse(r1["retry_blocked"])
        self.assertEqual(r2["exit_code"], 2)
        self.assertFalse(r2["retry_blocked"])
        self.assertEqual(r3["exit_code"], 125)
        self.assertTrue(r3["retry_blocked"])
        self.assertIn("[VESPER RETRY BREAKER]", r3["message"])

        summary = spine_mod.summarize_ledger(self.state)
        self.assertEqual(summary["retry_trip_count"], 1)

        # `--allow-retry` bypasses once
        r_bypass = pager_mod.exec_with_paging(cmd, state_dir=self.state, cwd=self.ws, allow_retry=True, emit_to_stdio=False)
        self.assertFalse(r_bypass["retry_blocked"])
        self.assertEqual(r_bypass["exit_code"], 2)

        # Modifying a workspace file resets the breaker immediately
        (self.ws / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        r_after_edit = pager_mod.exec_with_paging(cmd, state_dir=self.state, cwd=self.ws, emit_to_stdio=False)
        self.assertFalse(r_after_edit["retry_blocked"])
        self.assertEqual(r_after_edit["exit_code"], 2)

        # Passing run resets streak completely
        pass_cmd = [sys.executable, "-B", "-c", "import sys; print('AssertionError: boom 0.12s' if False else 'ok'); sys.exit(0)"]
        r_ok = pager_mod.exec_with_paging(pass_cmd, state_dir=self.state, cwd=self.ws, emit_to_stdio=False)
        self.assertEqual(r_ok["exit_code"], 0)


class TestV30M1GuardRewriteAndSlimmers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m1_slim_")).resolve()
        self.ws = self._tmp / "ws"
        self.state = self._tmp / "state"
        self.ws.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_pretooluse_fold_heavy_commands_policy_rewrite(self) -> None:
        (self.ws / ".vesper").mkdir()
        pol = self.ws / ".vesper" / "protected_paths.json"
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

        def _invoke(cmd_str: str) -> dict:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": cmd_str},
                "cwd": str(self.ws),
            }
            p = subprocess.run(
                [sys.executable, "-B", "-S", str(GUARD_SCRIPT), "--protocol", "claude-code"],
                input=json.dumps(payload), capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(p.returncode, 0, msg=p.stderr)
            return json.loads(p.stdout)

        # 1. Default (fold_heavy_commands false) -> allow WITHOUT vesper exec rewrite
        pol.write_text(json.dumps({"schema_version": "1.0", "fold_heavy_commands": False}), encoding="utf-8")
        out_off = _invoke("pytest -q")
        self.assertEqual(out_off["hookSpecificOutput"]["permissionDecision"], "allow")
        upd_off = out_off["hookSpecificOutput"].get("updatedInput", {}).get("command", "")
        self.assertNotIn("vesper.py", upd_off)
        self.assertNotIn("exec --", upd_off)

        # 2. Enabled (fold_heavy_commands true) -> rewrites simple heavy test commands
        pol.write_text(json.dumps({"schema_version": "1.0", "fold_heavy_commands": True}), encoding="utf-8")
        for simple_cmd in ("pytest -q", "cargo test --workspace", "npm test", "go test ./..."):
            out_on = _invoke(simple_cmd)
            hso = out_on["hookSpecificOutput"]
            self.assertEqual(hso["permissionDecision"], "allow", msg=simple_cmd)
            upd = hso.get("updatedInput", {}).get("command", "")
            self.assertIn("vesper.py", upd, msg=simple_cmd)
            self.assertIn(f"exec -- {simple_cmd}", upd, msg=simple_cmd)

        # 3. Commands with shell operators or already wrapped -> NOT rewritten to vesper exec
        for complex_cmd in ("pytest -q | head -n 5", "pytest -q && echo ok", "python3 -B vesper.py exec -- pytest -q"):
            out_c = _invoke(complex_cmd)
            self.assertEqual(out_c["hookSpecificOutput"]["permissionDecision"], "allow", msg=complex_cmd)
            upd_c = out_c["hookSpecificOutput"].get("updatedInput", {}).get("command", "")
            self.assertNotIn("HEAVY_CMD_FOLD_REWRITE", out_c["hookSpecificOutput"].get("permissionDecisionReason", ""), msg=complex_cmd)
            if "vesper.py exec" in complex_cmd:
                self.assertNotIn("updatedInput", out_c["hookSpecificOutput"], msg=complex_cmd)

        # 4. Non-boolean fold_heavy_commands fails closed
        pol.write_text(json.dumps({"schema_version": "1.0", "fold_heavy_commands": "yes"}), encoding="utf-8")
        out_bad = _invoke("pytest -q")
        self.assertEqual(out_bad["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_slim_skills_dmi_symlink_dedup_and_conflict_safe_undo(self) -> None:
        skills_dir = self.ws / "skills"
        s1 = skills_dir / "deploy-audit"
        s2 = skills_dir / "already-dmi"
        s1.mkdir(parents=True)
        s2.mkdir(parents=True)

        body_prose = "\n# Deploy Audit\nExact body prose line 1.\nExact body prose line 2.\n"
        orig_s1 = "---\nname: deploy-audit\ndescription: Heavy deployment checklist skill.\n---" + body_prose
        (s1 / "SKILL.md").write_text(orig_s1, encoding="utf-8")
        (s2 / "SKILL.md").write_text("---\nname: already-dmi\ndisable-model-invocation: true\n---\n# Keep\n", encoding="utf-8")
        os.symlink(str(s1), str(skills_dir / "deploy-audit-alias"))

        # Plan is 100% read-only
        before_sha = hashlib.sha256((s1 / "SKILL.md").read_bytes()).hexdigest()
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        p_plan = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "skills", str(skills_dir), "--all-non-dmi", "--plan", "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_plan.returncode, 0, msg=p_plan.stdout + p_plan.stderr)
        plan_doc = json.loads(p_plan.stdout)
        self.assertEqual(plan_doc["symlink_dedup_count"], 1)
        self.assertEqual(plan_doc["target_count"], 1)
        self.assertEqual(plan_doc["host_support"], "claude-code_confirmed (other hosts: check docs)")
        self.assertEqual(hashlib.sha256((s1 / "SKILL.md").read_bytes()).hexdigest(), before_sha)

        # Apply
        p_app = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "skills", str(skills_dir), "--all-non-dmi", "--apply", "--state-dir", str(self.state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_app.returncode, 0, msg=p_app.stdout + p_app.stderr)
        app_doc = json.loads(p_app.stdout)
        self.assertTrue(app_doc["ok"] and app_doc["conservation_verified"])
        updated_txt = (s1 / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("disable-model-invocation: true", updated_txt)
        self.assertTrue(updated_txt.endswith(body_prose))

        # Conflict-safe undo: editing after apply causes CONFLICT_POST_EDIT unless --force
        (s1 / "SKILL.md").write_text(updated_txt + "\nuser manual edit\n", encoding="utf-8")
        p_conflict = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "undo", "--latest", "--state-dir", str(self.state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_conflict.returncode, 1)
        self.assertEqual(json.loads(p_conflict.stdout)["reason"], "CONFLICT_POST_EDIT")

        # Undo with --force restores exact pre-SHA-256
        p_force = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "undo", "--latest", "--force", "--state-dir", str(self.state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_force.returncode, 0, msg=p_force.stdout + p_force.stderr)
        self.assertEqual(hashlib.sha256((s1 / "SKILL.md").read_bytes()).hexdigest(), before_sha)

    def test_slim_rules_four_clients_preserves_user_prose_and_conflict_safe_undo(self) -> None:
        spec = self._tmp / "rules_spec.json"
        spec.write_text(
            json.dumps({
                "project": "demo-app",
                "rules": [
                    {"id": "R1", "text": "Never commit secrets or .env files."},
                    {"id": "R2", "text": "Run deterministic unit tests before finalizing."},
                ],
            }),
            encoding="utf-8",
        )
        # Pre-existing CLAUDE.md with user prose BEFORE and AFTER an existing managed block
        claude_orig = (
            "# My Hand-Written Header\nDo not touch this top paragraph.\n\n"
            "<!-- vesper:begin -->\nold generated line\n<!-- vesper:end -->\n\n"
            "## My Footer Notes\nKeep this bottom section intact.\n"
        )
        (self.ws / "CLAUDE.md").write_text(claude_orig, encoding="utf-8")

        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        p_app = subprocess.run(
            [
                sys.executable, "-B", str(VESPER_CLI), "slim", "rules",
                "--spec", str(spec), "--targets", "claude,codex,cursor,gemini",
                "--workspace", str(self.ws), "--apply", "--state-dir", str(self.state), "--json",
            ],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_app.returncode, 0, msg=p_app.stdout + p_app.stderr)
        app_doc = json.loads(p_app.stdout)
        self.assertTrue(app_doc["ok"])
        self.assertEqual(len(app_doc["updated_files"]), 1)
        self.assertEqual(len(app_doc["created_files"]), 3)

        # Verify CLAUDE.md kept user prose before & after 100% verbatim
        claude_new = (self.ws / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertTrue(claude_new.startswith("# My Hand-Written Header\nDo not touch this top paragraph.\n\n<!-- vesper:begin -->"))
        self.assertTrue(claude_new.endswith("<!-- vesper:end -->\n\n## My Footer Notes\nKeep this bottom section intact.\n"))
        self.assertIn("[R1] Never commit secrets or .env files.", claude_new)
        for fname in ("AGENTS.md", ".cursorrules", "GEMINI.md"):
            txt = (self.ws / fname).read_text(encoding="utf-8")
            self.assertIn("<!-- vesper:begin -->", txt)
            self.assertIn("[R2] Run deterministic unit tests before finalizing.", txt)
            self.assertIn("<!-- vesper:end -->", txt)

        # Undo restores CLAUDE.md byte-for-byte AND unlinks newly created AGENTS.md, .cursorrules, GEMINI.md
        p_undo = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "undo", "--latest", "--state-dir", str(self.state), "--json"],
            cwd=str(self.ws), capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_undo.returncode, 0, msg=p_undo.stdout + p_undo.stderr)
        self.assertEqual((self.ws / "CLAUDE.md").read_text(encoding="utf-8"), claude_orig)
        for fname in ("AGENTS.md", ".cursorrules", "GEMINI.md"):
            self.assertFalse((self.ws / fname).exists())

        # Symlink target refusal
        outside = self._tmp / "outside.md"
        outside.write_text("outside", encoding="utf-8")
        os.symlink(str(outside), str(self.ws / "GEMINI.md"))
        with self.assertRaises(ValueError):
            pager_mod.plan_rules_slim(spec, targets="gemini", workspace=self.ws)
        (self.ws / "GEMINI.md").unlink()

        # Compatibility with constitution_compiler.py JSON (`invariants`)
        const_spec = self._tmp / "constitution.json"
        const_spec.write_text(
            json.dumps({
                "schema_version": "1.2.0",
                "constitution_id": "core-const",
                "invariants": ["Never exfiltrate credentials.", "Keep scripts zero-dependency."],
            }),
            encoding="utf-8",
        )
        c_plan = pager_mod.plan_rules_slim(const_spec, targets="codex", workspace=self.ws)
        self.assertTrue(c_plan["ok"])
        self.assertEqual(c_plan["project"], "core-const")
        self.assertEqual(c_plan["rule_count"], 2)


if __name__ == "__main__":
    unittest.main()
