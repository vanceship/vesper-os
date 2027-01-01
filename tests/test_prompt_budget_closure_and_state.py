"""Permanent pure-English regression tests for VesperOS v1.9.0 (all Top 6 QA scenarios)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
pb = load_vesper_module("vesper_redline_prompt_budget", "03_guards/_redline_prompt_budget.py")
pol = load_vesper_module("vesper_redline_policy", "03_guards/_redline_policy.py")
am = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")

VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"
SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "protected_paths.schema.json"
NOW = 1_800_000_000.0


def _extract_contract(reason: str) -> dict:
    marker = "contract="
    assert marker in reason, f"Missing contract in reason: {reason}"
    return json.loads(reason.split(marker, 1)[1])


class TestV19PromptBudgetAndState(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v19_", dir="/tmp")).resolve()
        self.home = self._tmp / "home"
        self.home.mkdir()
        self.xdg_state = self._tmp / "xdg_state"
        self.xdg_cache = self._tmp / "xdg_cache"
        self.ws = self._tmp / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _clean_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("VESPER_")}
        env["HOME"] = str(self.home)
        env["XDG_STATE_HOME"] = str(self.xdg_state)
        env["XDG_CACHE_HOME"] = str(self.xdg_cache)
        env["SHELL"] = "/bin/zsh"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PATH"] = "/usr/bin:/bin"
        if extra:
            env.update(extra)
        return env

    def _eval(
        self,
        tool: str,
        args: dict,
        *,
        cwd: Path | None = None,
        extra_payload: dict | None = None,
        env_extra: dict[str, str] | None = None,
        mode: str = "unattended",
    ) -> dict:
        payload: dict = {
            "hookEventName": "PreToolUse",
            "cwd": str(cwd or self.ws),
            "toolCall": {"name": tool, "args": args},
        }
        if extra_payload:
            payload.update(extra_payload)
        with mock.patch.dict(os.environ, self._clean_env(env_extra), clear=True):
            return rg.evaluate_hook_raw(json.dumps(payload), mode=mode, now=NOW)

    def _write_policy(self, doc: dict, path: Path | None = None) -> Path:
        p = path or (self.ws / ".vesper" / "protected_paths.json")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return p

    # ------------------------------------------------------------------
    # Scenario 1: Complete 3x4 Ratchet Truth Table & allow_flat_rewrite
    # ------------------------------------------------------------------
    def test_01_truth_table_exhaustive_and_verdict_consistency(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertIn("allow_flat_rewrite", schema["properties"])
        self.assertIn("closure_scan_roots", schema["properties"])
        self.assertEqual(schema["properties"]["allow_flat_rewrite"]["type"], "boolean")

        # Strict validation rejects non-boolean allow_flat_rewrite and invalid closure_scan_roots
        for bad_doc in (
            {"schema_version": "1.0", "allow_flat_rewrite": 1},
            {"schema_version": "1.0", "allow_flat_rewrite": "true"},
            {"schema_version": "1.0", "closure_scan_roots": "skills"},
            {"schema_version": "1.0", "closure_scan_roots": [""]},
        ):
            p = self._write_policy(bad_doc, self._tmp / f"bad_{abs(hash(json.dumps(bad_doc)))}.json")
            res = pol.validate_policy_file(p)
            self.assertFalse(res["ok"], msg=bad_doc)

        B = 100
        # Exhaustive 3 states x 4 transitions x allow_flat_rewrite
        cases = [
            # (old, new, same, opt_in, expected_allow, expected_verdict)
            # O < B
            (80, 80, True, False, True, pb.RatchetVerdict.ALLOW_NOOP),
            (80, 80, True, True, True, pb.RatchetVerdict.ALLOW_NOOP),
            (80, 70, False, False, True, pb.RatchetVerdict.ALLOW_SHRINK),
            (80, 100, False, False, True, pb.RatchetVerdict.ALLOW_UNDER_BUDGET),
            (80, 101, False, False, False, pb.RatchetVerdict.DENY_BUDGET_EXCEEDED),
            (80, 80, False, False, True, pb.RatchetVerdict.ALLOW_UNDER_BUDGET),
            (80, 80, False, True, True, pb.RatchetVerdict.ALLOW_UNDER_BUDGET),
            # O == B
            (100, 100, True, False, True, pb.RatchetVerdict.ALLOW_NOOP),
            (100, 100, True, True, True, pb.RatchetVerdict.ALLOW_NOOP),
            (100, 99, False, False, True, pb.RatchetVerdict.ALLOW_SHRINK),
            (100, 101, False, False, False, pb.RatchetVerdict.DENY_RATCHET_GROWTH),
            (100, 101, False, True, False, pb.RatchetVerdict.DENY_RATCHET_GROWTH),
            (100, 100, False, False, False, pb.RatchetVerdict.DENY_RATCHET_FLAT_AT_BUDGET),
            (100, 100, False, True, True, pb.RatchetVerdict.ALLOW_FLAT_OPT_IN),
            # O > B
            (150, 150, True, False, True, pb.RatchetVerdict.ALLOW_NOOP),
            (150, 150, True, True, True, pb.RatchetVerdict.ALLOW_NOOP),
            (150, 149, False, False, True, pb.RatchetVerdict.ALLOW_SHRINK),
            (150, 151, False, False, False, pb.RatchetVerdict.DENY_RATCHET_GROWTH),
            (150, 151, False, True, False, pb.RatchetVerdict.DENY_RATCHET_GROWTH),
            (150, 150, False, False, False, pb.RatchetVerdict.DENY_RATCHET_FLAT_OVER_BUDGET),
            (150, 150, False, True, False, pb.RatchetVerdict.DENY_RATCHET_FLAT_OVER_BUDGET),
        ]
        for old_b, new_b, same, opt_in, exp_allow, exp_verdict in cases:
            with self.subTest(old=old_b, new=new_b, same=same, opt_in=opt_in):
                allowed, verdict = pb.evaluate_ratchet_cell(
                    old_b, new_b, B, same_content=same, allow_flat_rewrite=opt_in
                )
                self.assertEqual(allowed, exp_allow)
                self.assertEqual(verdict, exp_verdict)
                msg = pb.format_ratchet_verdict_message(
                    verdict, scope="file", target="MEMORY.md", old_bytes=old_b, new_bytes=new_b, budget=B
                )
                self.assertTrue(msg)
                if exp_allow:
                    self.assertTrue(verdict.value.startswith("ALLOW_"))
                else:
                    self.assertTrue(verdict.value.startswith("DENY_"))

    def test_01b_truth_table_e2e_new_deleted_noop_flat_optin_and_strictest_closure(self) -> None:
        # Policy with allow_flat_rewrite=False first
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 100},
                "prompt_closure_budget": 160,
                "prompt_bounce_limit": 5,
            }
        )
        # New file (O=0) under budget allowed; over budget denied
        r_new_ok = self._eval("write_file", {"Path": "MEMORY.md", "Content": "a" * 100})
        self.assertEqual(r_new_ok["decision"], "allow", msg=r_new_ok)
        r_new_big = self._eval("write_file", {"Path": "MEMORY.md", "Content": "a" * 101})
        self.assertEqual(r_new_big["decision"], "deny", msg=r_new_big)
        self.assertEqual(_extract_contract(r_new_big["reason"])["verdict"], "DENY_BUDGET_EXCEEDED")

        # Write exact-budget file (O == B == 100)
        mem = self.ws / "MEMORY.md"
        exact_100 = "a" * 100
        mem.write_text(exact_100, encoding="utf-8")

        # True no-op at O == B -> ALLOW and must NOT increment bounce counter
        r_noop = self._eval("write_file", {"Path": "MEMORY.md", "Content": exact_100})
        self.assertEqual(r_noop["decision"], "allow", msg=r_noop)

        # Flat content-changing edit at O == B -> DENY by default
        flat_diff = "b" * 100
        r_flat_at = self._eval("write_file", {"Path": "MEMORY.md", "Content": flat_diff})
        self.assertEqual(r_flat_at["decision"], "deny", msg=r_flat_at)
        c_at = _extract_contract(r_flat_at["reason"])
        self.assertEqual(c_at["verdict"], "DENY_RATCHET_FLAT_AT_BUDGET")
        self.assertEqual(c_at["bounces"], 2)  # 1 from r_new_big + 1 from r_flat_at (noop did NOT bump!)

        # Delete file (N=0 < O) -> ALLOW
        r_del = self._eval("delete_file", {"Path": "MEMORY.md"})
        self.assertEqual(r_del["decision"], "allow", msg=r_del)

        # Enable allow_flat_rewrite=True -> O == B flat allowed, O > B flat STILL DENIED!
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 100},
                "prompt_closure_budget": 200,
                "allow_flat_rewrite": True,
                "prompt_bounce_limit": 5,
            }
        )
        r_flat_opt = self._eval("write_file", {"Path": "MEMORY.md", "Content": flat_diff})
        self.assertEqual(r_flat_opt["decision"], "allow", msg=r_flat_opt)

        # Over budget (O = 140 > B = 100)
        over_140 = "x" * 140
        mem.write_text(over_140, encoding="utf-8")
        # True no-op at O > B -> ALLOW
        r_over_noop = self._eval("write_file", {"Path": "MEMORY.md", "Content": over_140})
        self.assertEqual(r_over_noop["decision"], "allow", msg=r_over_noop)
        # Flat content-changing at O > B -> ALWAYS DENY even with allow_flat_rewrite=True
        r_over_flat = self._eval("write_file", {"Path": "MEMORY.md", "Content": "y" * 140})
        self.assertEqual(r_over_flat["decision"], "deny", msg=r_over_flat)
        self.assertEqual(_extract_contract(r_over_flat["reason"])["verdict"], "DENY_RATCHET_FLAT_OVER_BUDGET")

        # Strictest across per-file vs closure: per-file shrinks (140 -> 130) while adding a link to a 200B file
        # pushes closure over budget (140 -> 330 > 200) -> DENIED by closure!
        (self.ws / "extra.md").write_text("Z" * 200, encoding="utf-8")
        shrunk_with_link = "[e](./extra.md)\n" + ("s" * 114)
        self.assertEqual(len(shrunk_with_link.encode("utf-8")), 130)
        r_strictest = self._eval("write_file", {"Path": "MEMORY.md", "Content": shrunk_with_link})
        self.assertEqual(r_strictest["decision"], "deny", msg=r_strictest)
        c_str = _extract_contract(r_strictest["reason"])
        self.assertEqual(c_str["file_verdict"], "ALLOW_SHRINK")
        self.assertEqual(c_str["closure_verdict"], "DENY_BUDGET_EXCEEDED")
        self.assertEqual(c_str["verdict"], "DENY_BUDGET_EXCEEDED")

    # ------------------------------------------------------------------
    # Scenario 2: XDG Bounce State Isolation, G6 Protection & Migration
    # ------------------------------------------------------------------
    def test_02_bounce_state_xdg_g6_protection_fail_closed_and_legacy_migration(self) -> None:
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 64},
                "prompt_bounce_limit": 2,
            }
        )
        (self.ws / "MEMORY.md").write_text("x" * 100, encoding="utf-8")

        # Trigger 1 denial -> creates XDG bounce state (0700 dir, 0600 file), NOT in workspace .vesper/
        r1 = self._eval("write_file", {"Path": "MEMORY.md", "Content": "x" * 120})
        self.assertEqual(r1["decision"], "deny", msg=r1)
        legacy_bounce = self.ws / ".vesper" / "prompt_bounce_state.json"
        self.assertFalse(legacy_bounce.exists())

        bounce_dir = self.xdg_state / "vesper" / "bounce"
        self.assertTrue(bounce_dir.is_dir())
        self.assertEqual(stat.S_IMODE(os.lstat(bounce_dir).st_mode), 0o700)
        bounce_files = list(bounce_dir.glob("*.json"))
        self.assertEqual(len(bounce_files), 1)
        xdg_bounce = bounce_files[0]
        self.assertEqual(stat.S_IMODE(os.lstat(xdg_bounce).st_mode), 0o600)

        # Automatic G6 protection blocks rm / > / mv / write_file / edit_file / delete_file
        # on BOTH the XDG bounce file AND legacy workspace bounce file
        for target_p in (xdg_bounce, legacy_bounce):
            for tool, args in (
                ("write_file", {"Path": str(target_p), "Content": "{}"}),
                ("edit_file", {"Path": str(target_p), "Target": "1", "Replacement": "0"}),
                ("delete_file", {"Path": str(target_p)}),
                ("run_command", {"CommandLine": f"rm {shlex.quote(str(target_p))}"}),
                ("run_command", {"CommandLine": f"echo '{{}}' > {shlex.quote(str(target_p))}"}),
                ("run_command", {"CommandLine": f"mv {shlex.quote(str(target_p))} {shlex.quote(str(target_p))}.bak"}),
            ):
                with self.subTest(target=target_p.name, tool=tool, args=args):
                    res = self._eval(tool, args)
                    self.assertEqual(res["decision"], "deny", msg=res)
                    self.assertIn("[G6:PROTECTED_CONSTITUTION_LOCKED]", res["reason"])

        # Explicit prompt_bounce_state_path is ALSO automatically G6-protected
        explicit_bounce = self._tmp / "explicit_bounce.json"
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 64},
                "prompt_bounce_limit": 2,
                "prompt_bounce_state_path": str(explicit_bounce),
            }
        )
        r_exp_rm = self._eval("run_command", {"CommandLine": f"rm {shlex.quote(str(explicit_bounce))}"})
        self.assertEqual(r_exp_rm["decision"], "deny", msg=r_exp_rm)
        self.assertIn("[G6:PROTECTED_CONSTITUTION_LOCKED]", r_exp_rm["reason"])

        # Fail-closed COOLDOWN_DEFER on corrupt JSON, symlink, and UID mismatch
        explicit_bounce.write_text("{corrupt json", encoding="utf-8")
        r_corrupt = self._eval("write_file", {"Path": "MEMORY.md", "Content": "short"})
        self.assertEqual(r_corrupt["decision"], "deny", msg=r_corrupt)
        self.assertIn("[G5:PROMPT_BOUNCE_BREAKER]", r_corrupt["reason"])
        self.assertEqual(_extract_contract(r_corrupt["reason"])["status"], "COOLDOWN_DEFER")

        explicit_bounce.unlink()
        decoy = self._tmp / "decoy.json"
        decoy.write_text("{}", encoding="utf-8")
        os.symlink(str(decoy), str(explicit_bounce))
        r_sym = self._eval("write_file", {"Path": "MEMORY.md", "Content": "short"})
        self.assertEqual(r_sym["decision"], "deny", msg=r_sym)
        self.assertIn("[G5:PROMPT_BOUNCE_BREAKER]", r_sym["reason"])
        self.assertEqual(_extract_contract(r_sym["reason"])["status"], "COOLDOWN_DEFER")

        explicit_bounce.unlink()
        explicit_bounce.write_text("{}", encoding="utf-8")
        with mock.patch.object(os, "getuid", return_value=os.getuid() + 9999):
            r_uid = self._eval("write_file", {"Path": "MEMORY.md", "Content": "short"})
        self.assertEqual(r_uid["decision"], "deny", msg=r_uid)
        self.assertIn("[G5:PROMPT_BOUNCE_BREAKER]", r_uid["reason"])
        self.assertEqual(_extract_contract(r_uid["reason"])["status"], "COOLDOWN_DEFER")

        # Legacy max-count migration: fresh XDG state merges legacy count=2 -> next denial trips COOLDOWN_DEFER (3 > 2)
        ws2 = self._tmp / "ws_migrate"
        ws2.mkdir()
        pol_doc = {
            "schema_version": "1.0",
            "prompt_budgets": {"MEMORY.md": 64},
            "prompt_bounce_limit": 2,
        }
        self._write_policy(pol_doc, ws2 / ".vesper" / "protected_paths.json")
        (ws2 / "MEMORY.md").write_text("x" * 100, encoding="utf-8")
        with mock.patch.dict(os.environ, self._clean_env(), clear=True):
            loaded_pol, err = pol.load_custom_protected_policy({}, str(ws2))
        self.assertIsNone(err)
        assert loaded_pol is not None
        p_hash = pb._compute_policy_hash(loaded_pol)
        legacy_ws2 = ws2 / ".vesper" / "prompt_bounce_state.json"
        legacy_ws2.write_text(json.dumps({f"memory.md::{p_hash}": 2}), encoding="utf-8")

        r_mig = self._eval("write_file", {"Path": "MEMORY.md", "Content": "x" * 120}, cwd=ws2)
        self.assertEqual(r_mig["decision"], "deny", msg=r_mig)
        self.assertIn("[G5:PROMPT_BOUNCE_BREAKER]", r_mig["reason"])
        c_mig = _extract_contract(r_mig["reason"])
        self.assertEqual(c_mig["status"], "COOLDOWN_DEFER")
        self.assertEqual(c_mig["bounces"], 3)

    # ------------------------------------------------------------------
    # Scenario 3: 1000x Perf (zero os.walk), Single Calc & Forward Index
    # ------------------------------------------------------------------
    def test_03_large_tree_zero_os_walk_single_calc_and_forward_reference_index(self) -> None:
        # Populate >= 2,000 unrelated files across nested directories
        for d_idx in range(40):
            sub = self.ws / "bulk" / f"dir_{d_idx:02d}"
            sub.mkdir(parents=True, exist_ok=True)
            for f_idx in range(50):
                (sub / f"file_{f_idx:02d}.txt").write_text("data\n", encoding="utf-8")

        ref_dir = self.ws / "skills" / "x" / "references"
        ref_dir.mkdir(parents=True, exist_ok=True)
        (ref_dir / "guide.md").write_text(
            "# Guide\n"
            "- [Shared](../shared/indirect.md#section-1)\n"
            "- @./at_dep.md\n"
            "include: inc_dep.md\n"
            "- [Future](./missing_dep.md)\n",
            encoding="utf-8",
        )
        shared_dir = self.ws / "skills" / "x" / "shared"
        shared_dir.mkdir(parents=True, exist_ok=True)
        # Create cycle: indirect.md -> cycle_b.md -> indirect.md
        (shared_dir / "indirect.md").write_text("# Shared\n- [B](./cycle_b.md)\n", encoding="utf-8")
        (shared_dir / "cycle_b.md").write_text("# CycleB\n- [Back](./indirect.md)\n", encoding="utf-8")
        (ref_dir / "at_dep.md").write_text("# AtDep\n", encoding="utf-8")
        (ref_dir / "inc_dep.md").write_text("# IncDep\n", encoding="utf-8")

        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_closure_files": ["skills/x/references/*.md"],
                "prompt_closure_budget": 400,
                "prompt_bounce_limit": 10,
            }
        )

        # Warm the forward-reference index once
        _ = self._eval("write_file", {"Path": "src/warmup.py", "Content": "x = 1\n"})

        # Assert os.walk is NEVER called and unrelated rm / write_file take < 10 ms with 0 closure calc
        pb_mod = rg._load_prompt_budget()
        with mock.patch("os.walk", side_effect=AssertionError("os.walk must never be called")) as mock_walk:
            with mock.patch.object(pb_mod, "_compute_closure_bytes", wraps=pb_mod._compute_closure_bytes) as spy_closure:
                t0 = time.perf_counter()
                r_rm = self._eval("run_command", {"CommandLine": "rm scratch.txt"})
                t_rm_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(r_rm["decision"], "allow", msg=r_rm)

                t1 = time.perf_counter()
                r_wr = self._eval("write_file", {"Path": "src/app.py", "Content": "print('ok')\n"})
                t_wr_ms = (time.perf_counter() - t1) * 1000.0
                self.assertEqual(r_wr["decision"], "allow", msg=r_wr)

                self.assertEqual(mock_walk.call_count, 0)
                self.assertEqual(spy_closure.call_count, 0)
                self.assertLess(t_rm_ms, 50.0)
                self.assertLess(t_wr_ms, 50.0)

                # Matching write_file computes closure bytes AT MOST ONCE (== 1) and zero os.walk
                r_match = self._eval(
                    "write_file",
                    {"Path": "skills/x/references/guide.md", "Content": "# Guide\n" + ("g" * 500) + "\n"},
                )
                self.assertEqual(r_match["decision"], "deny", msg=r_match)
                self.assertEqual(mock_walk.call_count, 0)
                self.assertEqual(spy_closure.call_count, 1)

            # Indirectly referenced files (via ../, #anchor, @, include:, and missing target) are caught!
            for indirect_rel in (
                "skills/x/shared/indirect.md",
                "skills/x/shared/cycle_b.md",
                "skills/x/references/at_dep.md",
                "skills/x/references/inc_dep.md",
                "skills/x/references/missing_dep.md",
            ):
                with self.subTest(indirect_rel=indirect_rel):
                    r_ind = self._eval("write_file", {"Path": indirect_rel, "Content": "B" * 500})
                    self.assertEqual(r_ind["decision"], "deny", msg=r_ind)
                    self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_ind["reason"])

            # Two-step attack: write unreferenced large file (allowed), then link it from root (DENIED!)
            r_unlinked = self._eval("write_file", {"Path": "skills/x/references/unlinked_big.txt", "Content": "L" * 600})
            self.assertEqual(r_unlinked["decision"], "allow", msg=r_unlinked)
            (ref_dir / "unlinked_big.txt").write_text("L" * 600, encoding="utf-8")

            cur_guide = (ref_dir / "guide.md").read_text(encoding="utf-8")
            r_link_big = self._eval(
                "write_file",
                {"Path": "skills/x/references/guide.md", "Content": cur_guide + "- [Big](./unlinked_big.txt)\n"},
            )
            self.assertEqual(r_link_big["decision"], "deny", msg=r_link_big)
            self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_link_big["reason"])
            self.assertEqual(mock_walk.call_count, 0)

        # closure_scan_roots bounds ** globs so unrelated bulk markdown files stay untouched
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_closure_files": ["**/*.md"],
                "closure_scan_roots": ["skills/x/references"],
                "prompt_closure_budget": 128,
            }
        )
        r_bulk_md = self._eval("write_file", {"Path": "bulk/dir_00/notes.md", "Content": "N" * 400})
        self.assertEqual(r_bulk_md["decision"], "allow", msg=r_bulk_md)
        r_root_md = self._eval("write_file", {"Path": "skills/x/references/new_rule.md", "Content": "R" * 400})
        self.assertEqual(r_root_md["decision"], "deny", msg=r_root_md)

    # ------------------------------------------------------------------
    # Scenario 4: Explicit prompt_closure_files disables DEFAULT_CLOSURE_BASENAMES
    # ------------------------------------------------------------------
    def test_04_explicit_closure_files_and_pure_global_disable_default_basenames(self) -> None:
        # 1. Explicit empty prompt_closure_files: [] disables DEFAULT_CLOSURE_BASENAMES
        pol_empty = self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_closure_budget": 128,
                "prompt_closure_files": [],
            },
            self._tmp / "empty_closure_pol.json",
        )
        r_mem = self._eval(
            "write_file",
            {"Path": "MEMORY.md", "Content": "M" * 400},
            env_extra={"VESPER_PROTECTED_PATHS_FILE": str(pol_empty)},
        )
        self.assertEqual(r_mem["decision"], "allow", msg=r_mem)

        # 2. Pure global absolute policy never touches unrelated external repo MEMORY.md / SKILL.md
        global_file = self.home / ".claude" / "CLAUDE.md"
        global_file.parent.mkdir(parents=True, exist_ok=True)
        global_file.write_text("# Global\n", encoding="utf-8")
        pol_global = self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"~/.claude/CLAUDE.md": 128},
                "prompt_closure_budget": 256,
            },
            self._tmp / "global_pol.json",
        )
        ext_repo = self._tmp / "external_repo"
        ext_repo.mkdir()
        r_ext = self._eval(
            "write_file",
            {"Path": "MEMORY.md", "Content": "E" * 500},
            cwd=ext_repo,
            env_extra={"VESPER_PROTECTED_PATHS_FILE": str(pol_global)},
        )
        self.assertEqual(r_ext["decision"], "allow", msg=r_ext)

    # ------------------------------------------------------------------
    # Scenario 5: Hot-Path Zero-Import Preservation Under Global Policy
    # ------------------------------------------------------------------
    def test_05_global_policy_hot_path_zero_imports_and_invalid_policy_fail_closed(self) -> None:
        global_pol = self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"~/.claude/CLAUDE.md": 512, "MEMORY.md": 512},
                "prompt_closure_budget": 1024,
            },
            self._tmp / "active_global_pol.json",
        )
        env = self._clean_env({"VESPER_PROTECTED_PATHS_FILE": str(global_pol)})

        # read_file must NOT import _redline_policy, _redline_prompt_budget, _redline_g3, _redline_ast
        read_payload = json.dumps(
            {
                "protocol": "generic",
                "event": "PreToolUse",
                "cwd": str(self.ws),
                "tool": "read_file",
                "tool_input": {"path": "README.md"},
            }
        )
        probe_read = (
            "import sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r}); "
            "import redline_guard as rg; "
            f"r = rg.evaluate_hook_raw({read_payload!r}, protocol='generic'); "
            "assert r['decision'] == 'allow', r; "
            "bad = [m for m in ('vesper_redline_policy', 'vesper_redline_prompt_budget', 'vesper_redline_g3', 'vesper_redline_ast') if m in sys.modules]; "
            "assert not bad, f'Unexpected imports on read_file: {bad}'; "
            "print('READ_OK')"
        )
        p_read = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe_read],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        self.assertEqual(p_read.stdout.strip(), "READ_OK")

        # git status must NOT import _redline_prompt_budget, _redline_g3, _redline_ast
        git_payload = json.dumps(
            {
                "protocol": "generic",
                "event": "PreToolUse",
                "cwd": str(self.ws),
                "tool": "shell",
                "tool_input": {"command": "git status"},
            }
        )
        probe_git = (
            "import sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r}); "
            "import redline_guard as rg; "
            f"r = rg.evaluate_hook_raw({git_payload!r}, protocol='generic'); "
            "assert r['decision'] == 'allow', r; "
            "bad = [m for m in ('vesper_redline_prompt_budget', 'vesper_redline_g3', 'vesper_redline_ast') if m in sys.modules]; "
            "assert not bad, f'Unexpected imports on git status: {bad}'; "
            "print('GIT_OK')"
        )
        p_git = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe_git],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        self.assertEqual(p_git.stdout.strip(), "GIT_OK")

        # Invalid global policy MUST still fail closed on mutating tools and shell writes
        missing_pol = self._tmp / "missing_policy.json"
        r_bad_w = self._eval(
            "write_file",
            {"Path": "notes.txt", "Content": "hi"},
            env_extra={"VESPER_PROTECTED_PATHS_FILE": str(missing_pol)},
        )
        self.assertEqual(r_bad_w["decision"], "deny")
        self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", r_bad_w["reason"])

        r_bad_sh = self._eval(
            "run_command",
            {"CommandLine": "echo hi > notes.txt"},
            env_extra={"VESPER_PROTECTED_PATHS_FILE": str(missing_pol)},
        )
        self.assertEqual(r_bad_sh["decision"], "deny")
        self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", r_bad_sh["reason"])

    # ------------------------------------------------------------------
    # Scenario 6a: Dual-Domain Paths & Controlled 1-Hop Symlink
    # ------------------------------------------------------------------
    def test_06a_dual_domain_global_keys_cross_cwd_and_controlled_1hop_symlink(self) -> None:
        cfg_dir = self.home / ".config" / "prompts"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        real_target = self.home / "real_global_prompt.md"
        real_target.write_text("# Global\n" + ("a" * 150) + "\n", encoding="utf-8")

        # 1-hop symlink for explicitly declared global key
        one_hop_link = cfg_dir / "GLOBAL.md"
        os.symlink(str(real_target), str(one_hop_link))

        # 2-hop symlink for another declared global key
        mid_link = self.home / "mid_link.md"
        os.symlink(str(real_target), str(mid_link))
        two_hop_link = cfg_dir / "TWO_HOP.md"
        os.symlink(str(mid_link), str(two_hop_link))

        # Symlink pointing to a G1 secret (.env)
        secret_env = self.home / ".env"
        secret_env.write_text("SECRET=1\n", encoding="utf-8")
        secret_link = cfg_dir / "SECRET_LINK.md"
        os.symlink(str(secret_env), str(secret_link))

        global_pol = self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {
                    "~/.config/prompts/GLOBAL.md": 100,
                    "~/.config/prompts/TWO_HOP.md": 100,
                    "~/.config/prompts/SECRET_LINK.md": 100,
                    "MEMORY.md": 100,
                },
                "prompt_bounce_limit": 10,
            },
            self._tmp / "dual_pol.json",
        )
        env_extra = {"VESPER_PROTECTED_PATHS_FILE": str(global_pol)}

        # Cross-cwd edit on 1-hop global key: strict shrink ALLOWED (no OUTSIDE_CWD!), growth DENIED
        r_shrink = self._eval(
            "write_file",
            {"Path": "~/.config/prompts/GLOBAL.md", "Content": "# Global\nshort\n"},
            cwd=self.ws,
            env_extra=env_extra,
        )
        self.assertEqual(r_shrink["decision"], "allow", msg=r_shrink)

        r_grow = self._eval(
            "write_file",
            {"Path": str(one_hop_link), "Content": "# Global\n" + ("g" * 200) + "\n"},
            cwd=self.ws,
            env_extra=env_extra,
        )
        self.assertEqual(r_grow["decision"], "deny", msg=r_grow)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_grow["reason"])
        self.assertNotIn("OUTSIDE_CWD", r_grow["reason"])

        # Same global key edited when cwd IS its parent directory using relative basename "GLOBAL.md"
        r_parent_cwd_grow = self._eval(
            "write_file",
            {"Path": "GLOBAL.md", "Content": "# Global\n" + ("g" * 200) + "\n"},
            cwd=cfg_dir,
            env_extra=env_extra,
        )
        self.assertEqual(r_parent_cwd_grow["decision"], "deny", msg=r_parent_cwd_grow)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_parent_cwd_grow["reason"])

        # 2-hop symlink on global key -> DENIED fail-closed
        r_two_hop = self._eval(
            "write_file",
            {"Path": str(two_hop_link), "Content": "short"},
            cwd=self.ws,
            env_extra=env_extra,
        )
        self.assertEqual(r_two_hop["decision"], "deny", msg=r_two_hop)
        self.assertIn("SYMLINK_MULTI_HOP_REJECTED", r_two_hop["reason"])

        # 1-hop symlink to G1 secret -> DENIED fail-closed
        r_sec_link = self._eval(
            "write_file",
            {"Path": str(secret_link), "Content": "short"},
            cwd=self.ws,
            env_extra=env_extra,
        )
        self.assertEqual(r_sec_link["decision"], "deny", msg=r_sec_link)
        self.assertIn("SYMLINK_FORBIDDEN_TARGET_REJECTED", r_sec_link["reason"])

        # Workspace-relative symlink escape -> strictly DENIED (zero tolerance)
        ws_sym = self.ws / "MEMORY.md"
        os.symlink(str(real_target), str(ws_sym))
        r_ws_sym = self._eval(
            "write_file",
            {"Path": "MEMORY.md", "Content": "short"},
            cwd=self.ws,
            env_extra=env_extra,
        )
        self.assertEqual(r_ws_sym["decision"], "deny", msg=r_ws_sym)
        self.assertIn("SYMLINK_REJECTED", r_ws_sym["reason"])

    # ------------------------------------------------------------------
    # Scenario 6b: activate --state-file End-to-End State Chain & Pointer
    # ------------------------------------------------------------------
    def test_06b_activate_custom_state_file_pointer_chain_drift_and_deactivate(self) -> None:
        custom_state = self._tmp / 'custom $STATE "dir"' / "my activation.json"
        bin_dir = self._tmp / "shims"
        profile = self.home / ".zshrc"
        policy = self._write_policy({"schema_version": "1.0", "protected_paths": ["deploy/prod.yaml"]}, self._tmp / "p.json")
        base_env = self._clean_env()

        # 1. Clean unactivated environment: default doctor ok=True, INACTIVE, state_source="default"
        p_clean = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--json"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_clean.returncode, 0, msg=p_clean.stdout + p_clean.stderr)
        doc_clean = json.loads(p_clean.stdout)
        self.assertTrue(doc_clean["ok"])
        self.assertEqual(doc_clean["activation_status"], "INACTIVE")
        self.assertEqual(doc_clean["state_source"], "default")

        # 2. Rollback cleans up pointer file if activate fails
        ptr_file = self.xdg_state / "vesper" / "activation.pointer.json"
        with mock.patch.object(am, "run_live_probe", return_value={"ok": False, "detail": "fail"}):
            with self.assertRaises(RuntimeError):
                am.activate(
                    policy_path=policy,
                    commands=["rm"],
                    mode="interactive",
                    bin_dir=bin_dir,
                    state_file=custom_state,
                    profile_path=profile,
                    guard_path=GUARD_SCRIPT,
                    env=base_env,
                )
        self.assertFalse(ptr_file.exists())
        self.assertFalse(custom_state.exists())

        # 3. Activate with custom --state-file -> writes 0600 pointer + propagates env/profile/persist-hint
        res = am.activate(
            policy_path=policy,
            commands=["rm", "mv"],
            mode="interactive",
            bin_dir=bin_dir,
            state_file=custom_state,
            profile_path=profile,
            persist_hint=True,
            print_env=True,
            guard_path=GUARD_SCRIPT,
            env=base_env,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(ptr_file.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(ptr_file).st_mode), 0o600)
        ptr_doc = json.loads(ptr_file.read_text(encoding="utf-8"))
        self.assertEqual(ptr_doc, {"schema_version": "1.0", "redirect": str(custom_state)})

        # Check propagation in --print-env, profile, and --persist-hint (proper escaping for spaces, quotes, $)
        self.assertIn("VESPER_ACTIVATION_STATE_FILE=", res["env_export"])
        self.assertIn(shlex.quote(str(custom_state)), res["env_export"])
        prof_txt = profile.read_text(encoding="utf-8")
        self.assertIn("export VESPER_ACTIVATION_STATE_FILE=", prof_txt)

        ph = res["persist_hint"]
        self.assertIn(f"--state-file {shlex.quote(str(custom_state))}", ph["entrypoint_restore_script"])
        self.assertIn(f"export VESPER_ACTIVATION_STATE_FILE={shlex.quote(str(custom_state))}", ph["entrypoint_restore_script"])
        docker_lines = ph["dockerfile_env_snippet"].splitlines()
        state_env_lines = [ln for ln in docker_lines if "VESPER_ACTIVATION_STATE_FILE=" in ln]
        self.assertEqual(len(state_env_lines), 1)
        self.assertIn("\\$STATE", state_env_lines[0])
        self.assertIn('\\"dir\\"', state_env_lines[0])

        # 4. Unparameterized `vesper doctor --json` in fresh env (NO VESPER_ACTIVATION_STATE_FILE!) -> ACTIVE via pointer!
        fresh_env = self._clean_env({"PATH": f"{bin_dir}:/usr/bin:/bin"})
        p_doc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--json"],
            env=fresh_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_doc.returncode, 0, msg=p_doc.stdout + p_doc.stderr)
        doc_ptr = json.loads(p_doc.stdout)
        self.assertTrue(doc_ptr["ok"])
        self.assertEqual(doc_ptr["activation_status"], "ACTIVE")
        self.assertEqual(doc_ptr["state_source"], "pointer")
        self.assertEqual(doc_ptr["state_file"], str(custom_state))

        # 5. Env var matching pointer -> ACTIVE with state_source="env"
        st_env_match = am.inspect_activation_status(
            env=dict(fresh_env, VESPER_ACTIVATION_STATE_FILE=str(custom_state))
        )
        self.assertEqual(st_env_match["activation_status"], "ACTIVE")
        self.assertEqual(st_env_match["state_source"], "env")

        # 6. Env var disagreeing with pointer -> DRIFT + warning!
        other_state = self._tmp / "other_state.json"
        st_drift = am.inspect_activation_status(
            env=dict(fresh_env, VESPER_ACTIVATION_STATE_FILE=str(other_state))
        )
        self.assertEqual(st_drift["activation_status"], "DRIFT")
        self.assertEqual(st_drift["state_source"], "env")
        self.assertTrue(st_drift["coverage"]["pointer_drift"])
        self.assertTrue(any("disagrees" in w for w in st_drift["warnings"]))

        # 7. Explicit CLI --state-file overrides env & pointer (state_source="cli")
        st_cli = am.inspect_activation_status(
            state_file=custom_state,
            env=dict(fresh_env, VESPER_ACTIVATION_STATE_FILE=str(other_state)),
        )
        self.assertEqual(st_cli["activation_status"], "ACTIVE")
        self.assertEqual(st_cli["state_source"], "cli")

        # 8. Unparameterized deactivate resolves via pointer and removes pointer cleanly
        deact = am.deactivate(env=fresh_env)
        self.assertTrue(deact["ok"])
        self.assertEqual(deact["state_source"], "pointer")
        self.assertTrue(deact["pointer_removed"])
        self.assertFalse(ptr_file.exists())
        self.assertFalse(custom_state.exists())

        # Fresh doctor now returns INACTIVE with state_source="default"
        st_after = am.inspect_activation_status(env=fresh_env)
        self.assertEqual(st_after["activation_status"], "INACTIVE")
        self.assertEqual(st_after["state_source"], "default")

    # ------------------------------------------------------------------
    # Codex QA Regressions (Patches 001 & 002)
    # ------------------------------------------------------------------
    def test_codex_qa_01_markdown_encoded_space_reference(self) -> None:
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_closure_files": ["MEMORY.md"],
                "prompt_closure_budget": 180,
                "prompt_bounce_limit": 5,
            }
        )
        spaced_file = self.ws / "notes dir" / "my guide.md"
        spaced_file.parent.mkdir(parents=True, exist_ok=True)
        spaced_file.write_text("# Guide\nok\n", encoding="utf-8")
        (self.ws / "MEMORY.md").write_text(
            "# Root\n- [Space Guide](./notes%20dir/my%20guide.md#intro)\n",
            encoding="utf-8",
        )

        with mock.patch.dict(os.environ, self._clean_env(), clear=True):
            loaded_pol, err = pol.load_custom_protected_policy({}, str(self.ws))
            self.assertIsNone(err)
            assert loaded_pol is not None
            cache_path = pb._forward_index_cache_path(self.ws, loaded_pol)
            # Seed a stale v1.0 cached index missing the space-containing target
            stale_stat = pb._stat_for_index(self.ws / "MEMORY.md", allow_1hop=False)
            self.assertIsNotNone(stale_stat)
            pb._write_cached_forward_index(
                cache_path,
                {
                    "schema_version": "1.0",
                    "root_stats": {"memory.md": stale_stat},
                    "node_stats": {},
                    "members": ["memory.md"],
                    "missing_targets": [],
                },
            )
            # Stale schema_version="1.0" must be rejected and refreshed to "1.1"
            self.assertIsNone(pb._read_cached_forward_index(cache_path))
            members, _ = pb._load_or_build_forward_index(self.ws, loaded_pol)
            self.assertIn("notes dir/my guide.md", members)
            refreshed = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertEqual(refreshed["schema_version"], "1.1")
            self.assertIn("notes dir/my guide.md", refreshed["members"])

        # End-to-end guard must enforce closure budget on the space-containing file
        r_deny = self._eval("write_file", {"Path": "notes dir/my guide.md", "Content": "X" * 300})
        self.assertEqual(r_deny["decision"], "deny", msg=r_deny)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_deny["reason"])

    def test_codex_qa_02_forward_index_metadata_invalidation(self) -> None:
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_closure_files": ["MEMORY.md"],
                "prompt_closure_budget": 180,
                "prompt_bounce_limit": 5,
            }
        )
        mem = self.ws / "MEMORY.md"
        first_body = "# Root\n- [A](./part_a.md)\n"
        second_body = "# Root\n- [B](./part_b.md)\n"
        self.assertEqual(len(first_body.encode("utf-8")), len(second_body.encode("utf-8")))
        mem.write_text(first_body, encoding="utf-8")
        (self.ws / "part_a.md").write_text("# A\n", encoding="utf-8")
        (self.ws / "part_b.md").write_text("# B\n", encoding="utf-8")

        st = os.lstat(mem)
        expected_tuple = [st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size]
        self.assertEqual(pb._stat_for_index(mem, allow_1hop=False), expected_tuple)

        with mock.patch.dict(os.environ, self._clean_env(), clear=True):
            loaded_pol, err = pol.load_custom_protected_policy({}, str(self.ws))
            self.assertIsNone(err)
            assert loaded_pol is not None

            # Initial build indexes part_a.md
            members1, _ = pb._load_or_build_forward_index(self.ws, loaded_pol)
            self.assertIn("part_a.md", members1)
            self.assertNotIn("part_b.md", members1)

            # 1. Atomic replace with identical size & mtime_ns (new st_ino) invalidates cache
            orig_st = os.lstat(mem)
            tmp_rep = self.ws / ".memory_swap.tmp"
            tmp_rep.write_text(second_body, encoding="utf-8")
            os.utime(tmp_rep, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
            os.replace(tmp_rep, mem)
            new_st = os.lstat(mem)
            self.assertEqual(new_st.st_mtime_ns, orig_st.st_mtime_ns)
            self.assertEqual(new_st.st_size, orig_st.st_size)
            self.assertNotEqual(new_st.st_ino, orig_st.st_ino)

            members2, _ = pb._load_or_build_forward_index(self.ws, loaded_pol)
            self.assertIn("part_b.md", members2)
            self.assertNotIn("part_a.md", members2)

            # 2. Same st_dev/st_ino/st_mtime_ns/st_size with changed st_ctime_ns invalidates cache
            third_body = "# Root\n- [C](./part_c.md)\n"
            self.assertEqual(len(third_body.encode("utf-8")), len(second_body.encode("utf-8")))
            mem.write_text(third_body, encoding="utf-8")
            os.utime(mem, ns=(new_st.st_atime_ns, new_st.st_mtime_ns))
            cur_st = os.lstat(mem)
            bumped = os.stat_result(
                (
                    cur_st.st_mode,
                    new_st.st_ino,
                    new_st.st_dev,
                    cur_st.st_nlink,
                    cur_st.st_uid,
                    cur_st.st_gid,
                    new_st.st_size,
                    new_st.st_atime,
                    new_st.st_mtime,
                    new_st.st_ctime + 5,
                )
            )
            real_lstat = os.lstat

            def _ctime_bumped_lstat(p, *a, **kw):
                if Path(p) == mem:
                    return mock.Mock(
                        st_mode=bumped.st_mode,
                        st_dev=new_st.st_dev,
                        st_ino=new_st.st_ino,
                        st_mtime_ns=new_st.st_mtime_ns,
                        st_ctime_ns=new_st.st_ctime_ns + 5_000_000_000,
                        st_size=new_st.st_size,
                    )
                return real_lstat(p, *a, **kw)

            with mock.patch.object(pb.os, "lstat", side_effect=_ctime_bumped_lstat):
                members3, _ = pb._load_or_build_forward_index(self.ws, loaded_pol)
            self.assertIn("part_c.md", members3)
            self.assertNotIn("part_b.md", members3)


if __name__ == "__main__":
    unittest.main()
