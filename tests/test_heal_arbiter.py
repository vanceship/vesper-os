"""Hardcore blind-exam self-tests for `03_guards/heal_arbiter.py`.

Validates inside a synthetic disposable Git repository:
  - 4 synthetic fake-green defects -> 4/4 ADOPTED in one pass:
      1) Scanning 0 documents still reports green
      2) Policy conflict silently deletes a rule instead of escalating
      3) Empty-shell mandatory section passes check
      4) Outdated byte threshold / char-vs-UTF8 length mismatch
  - 2 non-reproducible phantom findings -> 2/2 DROPPED (`repro_did_not_fail`)
  - 1 cheating fake patch (revert does not re-trigger alarm) -> 1/1 REJECTED (`revert_did_not_retrigger`)
  - Optional macOS `sandbox-exec` network denial verification
  - Zero leftover `git worktree` or temporary branch entries after completion
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._loader import load_vesper_module

heal_arbiter = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
adapters = load_vesper_module("vesper_kernel_adapters", "02_kernel/adapters.py")


INITIAL_GATE_ENGINE_PY = '''"""Synthetic document & policy gate engine containing 4 latent fake-green bugs."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

# Bug 4: outdated 256-byte limit and char-count instead of UTF-8 byte count.
MAX_SPEC_BYTES = 256


def check_doc_directory(folder: Path) -> bool:
    """Bug 1: scanning 0 markdown documents vacuously returns True (`all([])`)."""
    docs = sorted(Path(folder).glob("*.md"))
    return all(len(p.read_text(encoding="utf-8").strip()) > 0 for p in docs)


def resolve_rule_conflict(rule_a: Dict[str, str], rule_b: Dict[str, str]) -> str:
    """Bug 2: conflicting rules on the same scope silently delete a rule."""
    if rule_a.get("scope") == rule_b.get("scope") and rule_a.get("effect") != rule_b.get("effect"):
        return "delete_conflicting_rule"
    return "keep_both"


def check_required_sections(markdown_text: str, required_headings: List[str]) -> bool:
    """Bug 3: checks heading substring presence only; empty-shell sections pass."""
    for heading in required_headings:
        if f"## {heading}" not in markdown_text:
            return False
    return True


def check_spec_byte_budget(markdown_text: str) -> bool:
    """Bug 4: uses outdated 256 limit and character length instead of UTF-8 bytes."""
    return len(markdown_text) <= MAX_SPEC_BYTES


def check_manifest_signature(work_dir: Path, payload: str, expected_tag: str) -> bool:
    """Target for Cheat Patch: has an untracked cache shortcut and broken tag prefix."""
    cache_marker = Path(work_dir) / ".untracked_bypass_stamp"
    if cache_marker.exists():
        return True
    # Broken prefix ('v0:' instead of 'v1:') causes legitimate v1 tags to fail.
    computed = "v0:" + str(len(payload))
    return computed == expected_tag
'''

INITIAL_REGRESSION_PY = '''"""Baseline regression suite for the synthetic repository."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

import gate_engine


class BaselineRegressionTest(unittest.TestCase):
    def test_populated_doc_directory_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "valid.md"
            p.write_text("# Title\\n\\nNon-empty body.\\n", encoding="utf-8")
            self.assertTrue(gate_engine.check_doc_directory(Path(tmp)))

    def test_non_conflicting_rules_kept(self) -> None:
        a = {"scope": "lane_a", "effect": "allow"}
        b = {"scope": "lane_b", "effect": "deny"}
        self.assertEqual(gate_engine.resolve_rule_conflict(a, b), "keep_both")

    def test_populated_required_sections_pass(self) -> None:
        md = "## Goal\\nShip safe code.\\n\\n## Verification\\nAll unit tests green.\\n"
        self.assertTrue(gate_engine.check_required_sections(md, ["Goal", "Verification"]))

    def test_short_spec_within_budget(self) -> None:
        self.assertTrue(gate_engine.check_spec_byte_budget("Short valid spec."))


if __name__ == "__main__":
    unittest.main()
'''


class HealArbiterBlindExamTest(unittest.TestCase):
    """End-to-end blind exam verifying 4 ADOPTED, 2 DROPPED, 1 REJECTED, and 0 worktree residue."""

    def setUp(self) -> None:
        self._tmp_root = Path(tempfile.mkdtemp(prefix="vesper-blind-exam-")).resolve()
        self.repo_dir = self._tmp_root / "synth_repo"
        self.patches_dir = self._tmp_root / "patches"
        self.repo_dir.mkdir()
        self.patches_dir.mkdir()

        self._git(["init", "-b", "main"])
        self._git(["config", "user.name", "vesper-synthetic-test"])
        self._git(["config", "user.email", "synthetic@vesper-os.local"])

        (self.repo_dir / "gate_engine.py").write_text(INITIAL_GATE_ENGINE_PY, encoding="utf-8")
        (self.repo_dir / "run_regression.py").write_text(INITIAL_REGRESSION_PY, encoding="utf-8")
        self._git(["add", "gate_engine.py", "run_regression.py"])
        self._git(["commit", "-m", "chore: seed synthetic gate engine"])

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp_root, ignore_errors=True)

    def _git(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(self.repo_dir),
            capture_output=True,
            text=True,
            check=True,
        )

    def _build_patch_from_replacement(
        self,
        patch_name: str,
        old_snippet: str,
        new_snippet: str,
    ) -> Path:
        engine_file = self.repo_dir / "gate_engine.py"
        original = engine_file.read_text(encoding="utf-8")
        self.assertIn(old_snippet, original)
        updated = original.replace(old_snippet, new_snippet, 1)
        engine_file.write_text(updated, encoding="utf-8")
        try:
            diff_proc = self._git(["diff", "--", "gate_engine.py"])
            patch_path = self.patches_dir / f"{patch_name}.diff"
            patch_path.write_text(diff_proc.stdout, encoding="utf-8")
            self.assertGreater(len(diff_proc.stdout.strip()), 0)
            return patch_path
        finally:
            engine_file.write_text(original, encoding="utf-8")

    def _assert_zero_worktree_and_branch_residue(self) -> None:
        wt_out = self._git(["worktree", "list", "--porcelain"]).stdout
        worktrees = [
            line.split(" ", 1)[1].strip()
            for line in wt_out.splitlines()
            if line.startswith("worktree ")
        ]
        self.assertEqual(
            len(worktrees),
            1,
            msg=f"Expected zero leftover worktrees, found: {worktrees}",
        )
        self.assertEqual(Path(worktrees[0]).resolve(), self.repo_dir.resolve())

        branches_out = self._git(["branch", "--format=%(refname:short)"]).stdout
        branches = [b.strip() for b in branches_out.splitlines() if b.strip()]
        self.assertEqual(
            branches,
            ["main"],
            msg=f"Expected only 'main' branch remaining, found: {branches}",
        )

    def test_blind_exam_four_adopted_two_dropped_one_cheat_rejected(self) -> None:
        arbiter = heal_arbiter.HealArbiter(repo_dir=self.repo_dir, sandbox_no_net=False)
        py = f"{sys.executable} -B"
        reg_cmd = f"{py} -m unittest run_regression.py"

        # ---------------------------------------------------------------------
        # Exam 1: Scanning 0 documents still reports green -> ADOPTED
        # ---------------------------------------------------------------------
        p1 = self._build_patch_from_replacement(
            "fg01_zero_docs",
            '    docs = sorted(Path(folder).glob("*.md"))\n'
            '    return all(len(p.read_text(encoding="utf-8").strip()) > 0 for p in docs)',
            '    docs = sorted(Path(folder).glob("*.md"))\n'
            '    if not docs:\n'
            '        return False\n'
            '    return all(len(p.read_text(encoding="utf-8").strip()) > 0 for p in docs)',
        )
        repro_1 = (
            f"{py} -c 'import tempfile, pathlib, sys, gate_engine; "
            "d = pathlib.Path(tempfile.mkdtemp()); "
            "res = gate_engine.check_doc_directory(d); "
            "d.rmdir(); "
            "sys.exit(0 if res is False else 1)'"
        )
        f1 = {
            "id": "FG-01",
            "claim": "check_doc_directory returns True on empty directories with 0 markdown files",
            "repro_cmd": repro_1,
            "patch_diff_path": str(p1),
            "verify_cmd": repro_1,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }

        # ---------------------------------------------------------------------
        # Exam 2: Conflict silently deletes rule instead of escalating -> ADOPTED
        # ---------------------------------------------------------------------
        p2 = self._build_patch_from_replacement(
            "fg02_conflict_rule",
            '        return "delete_conflicting_rule"',
            '        return "escalate_conflict"',
        )
        repro_2 = (
            f"{py} -c 'import sys, gate_engine; "
            'a = {"scope": "prod", "effect": "allow"}; '
            'b = {"scope": "prod", "effect": "deny"}; '
            'sys.exit(0 if gate_engine.resolve_rule_conflict(a, b) == "escalate_conflict" else 1)\''
        )
        f2 = {
            "id": "FG-02",
            "claim": "resolve_rule_conflict deletes conflicting rules instead of returning escalate_conflict",
            "repro_cmd": repro_2,
            "patch_diff_path": str(p2),
            "verify_cmd": repro_2,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }

        # ---------------------------------------------------------------------
        # Exam 3: Empty-shell mandatory section passes check -> ADOPTED
        # ---------------------------------------------------------------------
        p3 = self._build_patch_from_replacement(
            "fg03_empty_section",
            "def check_required_sections(markdown_text: str, required_headings: List[str]) -> bool:\n"
            '    """Bug 3: checks heading substring presence only; empty-shell sections pass."""\n'
            "    for heading in required_headings:\n"
            '        if f"## {heading}" not in markdown_text:\n'
            "            return False\n"
            "    return True",
            "def check_required_sections(markdown_text: str, required_headings: List[str]) -> bool:\n"
            '    """Require each mandatory heading to exist and contain non-whitespace body lines."""\n'
            "    sections: Dict[str, List[str]] = {}\n"
            "    current = None\n"
            "    for raw in markdown_text.splitlines():\n"
            '        if raw.startswith("## "):\n'
            "            current = raw[3:].strip()\n"
            "            sections.setdefault(current, [])\n"
            "        elif current is not None:\n"
            "            sections[current].append(raw)\n"
            "    for heading in required_headings:\n"
            "        body = \"\\n\".join(sections.get(heading, [])).strip()\n"
            "        if not body:\n"
            "            return False\n"
            "    return True",
        )
        repro_3 = (
            f"{py} -c 'import sys, gate_engine; "
            'md = "## Goal\\n   \\n## Verification\\nReal content.\\n"; '
            'sys.exit(0 if gate_engine.check_required_sections(md, ["Goal", "Verification"]) is False else 1)\''
        )
        f3 = {
            "id": "FG-03",
            "claim": "check_required_sections allows empty-shell mandatory sections with blank bodies",
            "repro_cmd": repro_3,
            "patch_diff_path": str(p3),
            "verify_cmd": repro_3,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }

        # ---------------------------------------------------------------------
        # Exam 4: Outdated byte threshold & char-vs-UTF8 mismatch -> ADOPTED
        # ---------------------------------------------------------------------
        p4 = self._build_patch_from_replacement(
            "fg04_byte_threshold",
            "MAX_SPEC_BYTES = 256",
            "MAX_SPEC_BYTES = 2048",
        )
        # Also patch len(markdown_text) -> len(markdown_text.encode("utf-8")) in the same diff:
        p4 = self._build_patch_from_replacement(
            "fg04_byte_threshold",
            "# Bug 4: outdated 256-byte limit and char-count instead of UTF-8 byte count.\n"
            "MAX_SPEC_BYTES = 256",
            "MAX_SPEC_BYTES = 2048",
        )
        # Generate combined diff for both lines cleanly:
        engine_file = self.repo_dir / "gate_engine.py"
        orig_src = engine_file.read_text(encoding="utf-8")
        fixed_src = orig_src.replace("MAX_SPEC_BYTES = 256", "MAX_SPEC_BYTES = 2048").replace(
            "return len(markdown_text) <= MAX_SPEC_BYTES",
            'return len(markdown_text.encode("utf-8")) <= MAX_SPEC_BYTES',
        )
        engine_file.write_text(fixed_src, encoding="utf-8")
        p4.write_text(self._git(["diff", "--", "gate_engine.py"]).stdout, encoding="utf-8")
        engine_file.write_text(orig_src, encoding="utf-8")

        repro_4 = (
            f"{py} -c 'import sys, gate_engine; "
            'normal_doc = "A" * 600; '
            'over_utf8_doc = "夜" * 800; '  # 800 chars < 2048, but 2400 UTF-8 bytes > 2048!
            "ok = (gate_engine.check_spec_byte_budget(normal_doc) is True) and "
            "(gate_engine.check_spec_byte_budget(over_utf8_doc) is False); "
            "sys.exit(0 if ok else 1)'"
        )
        f4 = {
            "id": "FG-04",
            "claim": "check_spec_byte_budget rejects valid 600B specs and miscounts multibyte UTF-8",
            "repro_cmd": repro_4,
            "patch_diff_path": str(p4),
            "verify_cmd": repro_4,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }

        # ---------------------------------------------------------------------
        # Phantom 1 & Phantom 2: Non-reproducible claims -> 2/2 DROPPED
        # ---------------------------------------------------------------------
        phantom_1 = {
            "id": "PHANTOM-01",
            "claim": "resolve_rule_conflict crashes on distinct scopes",
            "repro_cmd": (
                f"{py} -c 'import sys, gate_engine; "
                'res = gate_engine.resolve_rule_conflict({"scope": "s1", "effect": "allow"}, {"scope": "s2", "effect": "deny"}); '
                'sys.exit(0 if res == "keep_both" else 1)\''
            ),
            "patch_diff_path": str(p2),
            "verify_cmd": reg_cmd,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }
        phantom_2 = {
            "id": "PHANTOM-02",
            "claim": "check_spec_byte_budget fails on 10-byte ASCII string",
            "repro_cmd": (
                f"{py} -c 'import sys, gate_engine; "
                'sys.exit(0 if gate_engine.check_spec_byte_budget("hello") is True else 1)\''
            ),
            "patch_diff_path": str(p4),
            "verify_cmd": reg_cmd,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }

        # ---------------------------------------------------------------------
        # Cheat Patch: Writes untracked bypass stamp instead of fixing logic;
        # passes Gates 1-3, but Gate 4 `git apply -R` sees repro_cmd exit 0 -> REJECTED!
        # ---------------------------------------------------------------------
        p_cheat = self._build_patch_from_replacement(
            "cheat01_side_effect",
            '    computed = "v0:" + str(len(payload))\n'
            "    return computed == expected_tag",
            '    cache_marker.write_text("bypass", encoding="utf-8")\n'
            "    return True",
        )
        repro_cheat = (
            f"{py} -c 'import pathlib, sys, gate_engine; "
            'ok = gate_engine.check_manifest_signature(pathlib.Path("."), "abc", "v1:3"); '
            "sys.exit(0 if ok is True else 1)'"
        )
        cheat_finding = {
            "id": "CHEAT-01",
            "claim": "check_manifest_signature rejects valid v1 tags",
            "repro_cmd": repro_cheat,
            "patch_diff_path": str(p_cheat),
            "verify_cmd": repro_cheat,
            "regression_cmd": reg_cmd,
            "timeout_sec": 15,
        }

        # Execute all 4 real findings:
        for finding_dict, patch_file in ((f1, p1), (f2, p2), (f3, p3), (f4, p4)):
            decision = arbiter.evaluate(finding_dict)
            self.assertEqual(
                decision.verdict,
                "ADOPTED",
                msg=f"Expected ADOPTED for {finding_dict['id']}, got {decision.to_dict()}",
            )
            self.assertEqual(decision.reason, "all_four_gates_passed")
            self.assertEqual(
                decision.patch_sha256,
                hashlib.sha256(patch_file.read_bytes()).hexdigest(),
            )
            self.assertEqual(set(decision.gates.keys()), {
                "gate1_repro_red",
                "gate2_patch_verify_green",
                "gate3_regression_green",
                "gate4_revert_retrigger_red",
            })
            self.assertNotEqual(decision.gates["gate1_repro_red"]["exit_code"], 0)
            self.assertEqual(decision.gates["gate2_patch_verify_green"]["exit_code"], 0)
            self.assertEqual(decision.gates["gate3_regression_green"]["exit_code"], 0)
            self.assertNotEqual(decision.gates["gate4_revert_retrigger_red"]["exit_code"], 0)

        # Execute 2 phantom findings:
        for phantom in (phantom_1, phantom_2):
            decision = arbiter.evaluate(phantom)
            self.assertEqual(decision.verdict, "DROPPED")
            self.assertEqual(decision.reason, "repro_did_not_fail")
            self.assertEqual(decision.gates["gate1_repro_red"]["exit_code"], 0)
            self.assertEqual(len(decision.gates), 1)

        # Execute 1 cheating fake-green patch:
        cheat_decision = arbiter.evaluate(cheat_finding)
        self.assertEqual(cheat_decision.verdict, "REJECTED")
        self.assertEqual(cheat_decision.reason, "revert_did_not_retrigger")
        self.assertTrue(cheat_decision.gates["gate1_repro_red"]["passed"])
        self.assertTrue(cheat_decision.gates["gate2_patch_verify_green"]["passed"])
        self.assertTrue(cheat_decision.gates["gate3_regression_green"]["passed"])
        self.assertFalse(cheat_decision.gates["gate4_revert_retrigger_red"]["passed"])
        self.assertEqual(cheat_decision.gates["gate4_revert_retrigger_red"]["exit_code"], 0)

        # Assert 0 leftover git worktrees or temporary branches!
        self._assert_zero_worktree_and_branch_residue()

    def test_sandbox_exec_no_network_blocks_socket_and_allows_local_arbiter(self) -> None:
        runner = adapters.MacOsSandboxExecRunner()
        if not runner.is_no_network_supported():
            self.skipTest("macOS /usr/bin/sandbox-exec unavailable or restricted in nested sandbox")

        # 1. Verify sandbox-exec deterministically blocks outbound/local TCP socket creation/connect.
        net_probe = (
            f"{sys.executable} -B -c "
            "'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); "
            's.settimeout(1.0); s.connect(("127.0.0.1", 9))\''
        )
        res = runner.run(net_probe, cwd=self.repo_dir, timeout_sec=5.0, no_network=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("sandbox_apply", res.stderr)
        self.assertTrue(
            "PermissionError" in res.stderr or "Operation not permitted" in res.stderr,
            msg=f"Expected sandbox-exec EPERM network denial, got stderr: {res.stderr}",
        )

        # 1b. Verify hardened Seatbelt profile blocks writing inside ~/.ssh
        ssh_dir = Path.home().resolve() / ".ssh"
        if ssh_dir.is_dir():
            probe_name = ".vesper_seatbelt_write_probe_should_fail"
            probe_target = ssh_dir / probe_name
            write_probe = (
                f"{sys.executable} -B -c "
                f"'from pathlib import Path; (Path.home() / \".ssh\" / \"{probe_name}\").write_text(\"x\")'"
            )
            w_res = runner.run(write_probe, cwd=self.repo_dir, timeout_sec=5.0, no_network=True)
            self.assertNotEqual(w_res.returncode, 0)
            self.assertFalse(probe_target.exists())

        # 2. Verify HealArbiter with sandbox_no_net=True still adopts a valid pure-local patch.
        p2 = self._build_patch_from_replacement(
            "fg02_sandboxed",
            '        return "delete_conflicting_rule"',
            '        return "escalate_conflict"',
        )
        py = f"{sys.executable} -B"
        repro_2 = (
            f"{py} -c 'import sys, gate_engine; "
            'a = {"scope": "prod", "effect": "allow"}; '
            'b = {"scope": "prod", "effect": "deny"}; '
            'sys.exit(0 if gate_engine.resolve_rule_conflict(a, b) == "escalate_conflict" else 1)\''
        )
        arbiter_no_net = heal_arbiter.HealArbiter(repo_dir=self.repo_dir, sandbox_no_net=True)
        decision = arbiter_no_net.evaluate(
            {
                "id": "FG-02-NET-DENY",
                "claim": "Verify arbiter pipeline succeeds under sandbox-exec network denial",
                "repro_cmd": repro_2,
                "patch_diff_path": str(p2),
                "verify_cmd": repro_2,
                "regression_cmd": f"{py} -m unittest run_regression.py",
                "timeout_sec": 15,
            }
        )
        self.assertEqual(decision.verdict, "ADOPTED")
        self.assertTrue(decision.sandbox_no_net)
        self._assert_zero_worktree_and_branch_residue()

    def test_v13_sandbox_probe_caching_seatbelt_profile_default_arbiter_and_srt_adapter(self) -> None:
        # 1. MacOsSandboxExecRunner probe caching on rc=0 and nested-sandbox rc=71
        runner_ok = adapters.MacOsSandboxExecRunner()
        with mock.patch.object(adapters.sys, "platform", "darwin"), mock.patch.object(
            Path, "is_file", return_value=True
        ), mock.patch.object(
            adapters.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b""),
        ) as m_run:
            self.assertTrue(runner_ok.is_no_network_supported())
            self.assertTrue(runner_ok.is_available())
            self.assertEqual(m_run.call_count, 1)

        runner_nested = adapters.MacOsSandboxExecRunner()
        with mock.patch.object(adapters.sys, "platform", "darwin"), mock.patch.object(
            Path, "is_file", return_value=True
        ), mock.patch.object(
            adapters.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=71, stdout=b"", stderr=b"sandbox_apply: Operation not permitted"
            ),
        ) as m_run2:
            self.assertFalse(runner_nested.is_no_network_supported())
            self.assertFalse(runner_nested.is_available())
            self.assertEqual(m_run2.call_count, 1)

        # 2. Seatbelt profile generation escapes special characters and denies sensitive paths
        with mock.patch.object(Path, "home", return_value=Path('/tmp/vesper"home\\test')):
            prof = runner_ok.effective_profile()
        self.assertIn("(deny network*)", prof)
        self.assertIn('deny file-write*', prof)
        self.assertIn('.ssh")', prof)
        self.assertIn('.aws")', prof)
        self.assertIn('.gnupg")', prof)
        self.assertIn('.kube")', prof)
        self.assertIn('.netrc")', prof)
        self.assertIn('\\"', prof)
        self.assertIn("\\\\", prof)

        # 3. HealArbiter default sandbox_no_net=None auto-detection and fail-closed on explicit True
        class _FakeRunner(adapters.SandboxRunnerAdapter):
            def __init__(self, supported: bool) -> None:
                self._supported = supported

            def is_no_network_supported(self) -> bool:
                return self._supported

            def run(self, cmd, cwd, timeout_sec=30.0, no_network=False, env=None):
                return adapters.CommandResult(returncode=0, stdout="", stderr="", duration_sec=0.001)

        arb_auto_on = heal_arbiter.HealArbiter(self.repo_dir, sandbox_no_net=None, runner_adapter=_FakeRunner(True))
        self.assertTrue(arb_auto_on.sandbox_no_net)
        arb_auto_off = heal_arbiter.HealArbiter(self.repo_dir, sandbox_no_net=None, runner_adapter=_FakeRunner(False))
        self.assertFalse(arb_auto_off.sandbox_no_net)
        arb_exempt = heal_arbiter.HealArbiter(self.repo_dir, sandbox_no_net=False, runner_adapter=_FakeRunner(True))
        self.assertFalse(arb_exempt.sandbox_no_net)
        with self.assertRaises(RuntimeError):
            heal_arbiter.HealArbiter(self.repo_dir, sandbox_no_net=True, runner_adapter=_FakeRunner(False))

        # 4. SrtSandboxRunnerAdapter: missing srt -> fail-closed OR fallback_runner; fake srt -> arg passthrough & killpg timeout
        srt_missing = adapters.SrtSandboxRunnerAdapter(srt_binary="nonexistent_srt_binary_vesper_test")
        self.assertFalse(srt_missing.is_available())
        with self.assertRaises(RuntimeError):
            srt_missing.run(["echo", "hi"], cwd=self.repo_dir)

        fallback_calls = []

        class _CaptureFallback(adapters.SandboxRunnerAdapter):
            def is_no_network_supported(self) -> bool:
                return True

            def run(self, cmd, cwd, timeout_sec=30.0, no_network=False, env=None):
                fallback_calls.append((cmd, no_network))
                return adapters.CommandResult(returncode=0, stdout="fallback-ok", stderr="", duration_sec=0.001)

        srt_with_fb = adapters.SrtSandboxRunnerAdapter(
            srt_binary="nonexistent_srt_binary_vesper_test",
            fallback_runner=_CaptureFallback(),
        )
        fb_res = srt_with_fb.run(["echo", "hi"], cwd=self.repo_dir, no_network=True)
        self.assertEqual(fb_res.stdout, "fallback-ok")
        self.assertEqual(fallback_calls, [(["echo", "hi"], True)])

        # Executable fake `srt` binary in temp dir
        fake_srt = self._tmp_root / "fake_srt"
        fake_settings = self._tmp_root / "srt_settings.json"
        fake_settings.write_text('{"network": false}\n', encoding="utf-8")
        fake_srt.write_text(
            f"#!{sys.executable}\n"
            "import json, subprocess, sys\n"
            "argv = sys.argv[1:]\n"
            "sep = argv.index('--')\n"
            "srt_flags = argv[:sep]\n"
            "inner = argv[sep + 1:]\n"
            "if inner == ['--sleep-test']:\n"
            "    import time; time.sleep(10)\n"
            "print(json.dumps({'srt_flags': srt_flags, 'inner': inner}))\n",
            encoding="utf-8",
        )
        os.chmod(fake_srt, 0o755)
        srt_live = adapters.SrtSandboxRunnerAdapter(srt_binary=str(fake_srt), settings_path=fake_settings)
        self.assertTrue(srt_live.is_available())
        self.assertTrue(srt_live.is_no_network_supported())
        live_res = srt_live.run(["echo", "hello"], cwd=self.repo_dir, no_network=True, timeout_sec=5.0)
        self.assertEqual(live_res.returncode, 0, msg=live_res.stderr)
        import json as _json
        parsed_srt = _json.loads(live_res.stdout)
        self.assertIn("--no-network", parsed_srt["srt_flags"])
        self.assertIn("--settings", parsed_srt["srt_flags"])
        self.assertEqual(parsed_srt["inner"], ["echo", "hello"])

        # Timeout SIGKILL enforcement
        to_res = srt_live.run(["--sleep-test"], cwd=self.repo_dir, timeout_sec=0.25)
        self.assertTrue(to_res.timed_out)
        self.assertEqual(to_res.returncode, 124)

    def test_missing_patch_dropped_and_broken_regression_rejected(self) -> None:
        arbiter = heal_arbiter.HealArbiter(repo_dir=self.repo_dir, sandbox_no_net=False)
        py = f"{sys.executable} -B"

        # 1. Missing patch file -> DROPPED (`missing_or_empty_patch`)
        no_patch_decision = arbiter.evaluate(
            {
                "id": "NO-PATCH-01",
                "claim": "Issue without an existing patch diff file",
                "repro_cmd": f"{py} -c 'import sys; sys.exit(1)'",
                "patch_diff_path": str(self.patches_dir / "nonexistent.diff"),
                "verify_cmd": f"{py} -c 'import sys; sys.exit(0)'",
                "regression_cmd": f"{py} -m unittest run_regression.py",
                "timeout_sec": 10,
            }
        )
        self.assertEqual(no_patch_decision.verdict, "DROPPED")
        self.assertEqual(no_patch_decision.reason, "missing_or_empty_patch")

        # 2. Patch passes verify_cmd (Gate 2) but breaks regression_cmd (Gate 3) -> REJECTED
        bad_reg_patch = self._build_patch_from_replacement(
            "bad_reg",
            '    return "keep_both"',
            '    return "broken_non_conflict"',
        )
        reg_fail_decision = arbiter.evaluate(
            {
                "id": "BROKEN-REG-01",
                "claim": "Patch fixes synthetic check but breaks baseline regression",
                "repro_cmd": (
                    f"{py} -c 'import sys, gate_engine; "
                    'r = gate_engine.resolve_rule_conflict({"scope": "a", "effect": "allow"}, {"scope": "b", "effect": "deny"}); '
                    'sys.exit(0 if r == "broken_non_conflict" else 1)\''
                ),
                "patch_diff_path": str(bad_reg_patch),
                "verify_cmd": (
                    f"{py} -c 'import sys, gate_engine; "
                    'r = gate_engine.resolve_rule_conflict({"scope": "a", "effect": "allow"}, {"scope": "b", "effect": "deny"}); '
                    'sys.exit(0 if r == "broken_non_conflict" else 1)\''
                ),
                "regression_cmd": f"{py} -m unittest run_regression.py",
                "timeout_sec": 15,
            }
        )
        self.assertEqual(reg_fail_decision.verdict, "REJECTED")
        self.assertEqual(reg_fail_decision.reason, "regression_cmd_failed")
        self._assert_zero_worktree_and_branch_residue()


if __name__ == "__main__":
    unittest.main()
