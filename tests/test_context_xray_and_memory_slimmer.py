"""Permanent pure-English regression suite for VesperOS v2.1.0.

Covers:
  1. Static guarantees on `07_context/` (AST zero-network-import check, pure ASCII, <= 1,500 LOC).
  2. Deliverable 1 (`context_xray.py` / `vesper xray`): zero-write guarantee, secret exclusion,
     three-ledger honesty, symlink skill deduplication, DMI classification, key-only MCP extraction,
     duplicate/cache-breaker/unresolved-link detection, local Claude/Codex JSONL numeric parsing,
     `--share` redaction, valid 16:9 and 4:5 SVG XML + symlink refusal, `--max-files`/`--max-seconds`
     partial reporting, and 600-file performance budget (< 2.0 s).
  3. Deliverable 2 (`memory_slimmer.py` / `vesper slim`): bulleted + sectioned parsing, pin and
     EN/CJK hard-rule lock, plan-first read-only preview, verbatim offload + SHA-256 byte
     conservation, pre-existing cold file backup/restore, NO_SHRINK_POSSIBLE refusal, 0700/0600
     journal permissions, conflict-safe undo (`CONFLICT_POST_EDIT` + `--force`), and `slim status`.
  4. Ratchet escape-hatch hint (`suggested_command` on MEMORY.md denials in `_redline_prompt_budget.py`).
  5. Porcelain CLI facade (`vesper --help`, `vesper xray`, `vesper slim`) and zero hot-path imports.
"""

from __future__ import annotations

import ast
import getpass
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

from tests._loader import REPO_ROOT, load_vesper_module

xray_mod = load_vesper_module("vesper_context_xray_v21", "07_context/context_xray.py")
slim_mod = load_vesper_module("vesper_memory_slimmer_v21", "07_context/memory_slimmer.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"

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


class TestV21StaticAndHotPathGuarantees(unittest.TestCase):
    def test_07_context_zero_network_ast_pure_ascii_and_loc_budget(self) -> None:
        ctx_dir = REPO_ROOT / "python" / "07_context"
        py_files = sorted(ctx_dir.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 3)
        total_loc = 0
        for p in py_files:
            raw = p.read_bytes()
            non_ascii = [b for b in raw if b >= 128]
            self.assertEqual(non_ascii, [], msg=f"Non-ASCII bytes found in {p.name}")
            tree = ast.parse(raw.decode("ascii"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"Forbidden import {alias.name} in {p.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"Forbidden import {node.module} in {p.name}")
            total_loc += len(raw.splitlines())
        self.assertLessEqual(total_loc, 1500, msg=f"07_context LOC {total_loc} exceeded 1500 budget")

    def test_redline_guard_never_imports_07_context_or_heavy_modules_on_benign_fast_path(self) -> None:
        fast_probe = (
            "import sys, io\n"
            f"sys.path.insert(0, {str(GUARD_SCRIPT.parent)!r})\n"
            "sys.stdin = io.StringIO('{\"tool_name\":\"read_file\",\"tool_input\":{\"path\":\"README.md\"}}')\n"
            "sys.argv = ['redline_guard.py']\n"
            "import redline_guard as mod\n"
            "rc = mod.main()\n"
            "forbidden = ('07_context', 'vesper_context_xray', 'vesper_memory_slimmer', 're', 'json', 'ast', 'sqlite3', 'urllib', 'socket')\n"
            "leaked = [m for m in forbidden if m in sys.modules]\n"
            "assert rc == 0 and not leaked, f'rc={rc} leaked={leaked}'\n"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", fast_probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


class TestV21ContextXray(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v21_xray_")).resolve()
        self.ws = self._tmp / "acme_secret_workspace_name"
        self.home = self._tmp / "mock_home"
        self.ws.mkdir(parents=True)
        self.home.mkdir(parents=True)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_xray_three_ledgers_zero_write_symlink_dedup_mcp_secrets_share_and_svg(self) -> None:
        # Workspace rules & memory with duplicates, cache-breakers, unresolved links, and bloat > 4000 B
        shared_rule = "Always verify every build artifact checksum deterministically before release."
        (self.ws / "CLAUDE.md").write_text(
            "\n".join(
                [
                    "# Project Rules",
                    "Status: active milestone build 2026-12-31 09:30",
                    "Updated: 2026-12-31",
                    f"- {shared_rule}",
                    f"- {shared_rule}",
                    "See [missing guide](./does_not_exist.md) and @./ghost_doc.md for details.",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (self.ws / "AGENTS.md").write_text(f"# Codex Rules\n- {shared_rule}\n", encoding="utf-8")
        (self.ws / "MEMORY.md").write_text(
            "# Memory\n\n" + ("- 2026-01-10 Historical deployment note with verbose details for context testing.\n" * 65),
            encoding="utf-8",
        )
        # Host rules creating cross-scope overlap
        (self.home / ".claude").mkdir(parents=True)
        (self.home / ".claude" / "CLAUDE.md").write_text(f"# Host Rules\n- {shared_rule}\n", encoding="utf-8")

        # Skills: 1 canonical skill + 1 symlink duplicate across directories + 1 manual-only DMI skill
        canon_skill = self.ws / ".claude" / "skills" / "deploy-check"
        canon_skill.mkdir(parents=True)
        (canon_skill / "SKILL.md").write_text(
            "---\nname: deploy-check\ndescription: Verify zero-downtime deployment manifests and rollback gates.\n---\n# Body\n",
            encoding="utf-8",
        )
        dup_skill_root = self.ws / ".agents" / "skills"
        dup_skill_root.mkdir(parents=True)
        os.symlink(str(canon_skill), str(dup_skill_root / "deploy-check-link"))

        dmi_skill = self.ws / "skills" / "manual-audit"
        dmi_skill.mkdir(parents=True)
        (dmi_skill / "SKILL.md").write_text(
            "---\nname: manual-audit\ndescription: Heavy manual audit checklist.\ndisable-model-invocation: true\n---\n# Body\n",
            encoding="utf-8",
        )

        # MCP configs with sensitive env/headers that MUST NEVER appear in output
        secret_canary = "SUPER_SECRET_MCP_VALUE_99887766"
        (self.ws / ".mcp.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "alpha-db": {"command": "npx", "env": {"API_KEY": secret_canary}},
                        "beta-search": {"url": "https://private.invalid", "headers": {"Authorization": secret_canary}},
                    }
                }
            ),
            encoding="utf-8",
        )
        (self.home / ".codex").mkdir(parents=True)
        (self.home / ".codex" / "config.toml").write_text(
            f'[mcp_servers.gamma_codex]\ncommand = "echo"\nenv = {{ SECRET = "{secret_canary}" }}\n',
            encoding="utf-8",
        )

        # Secret files that MUST be skipped completely
        (self.ws / ".env").write_text(f"TOKEN={secret_canary}\n", encoding="utf-8")
        (self.ws / ".ssh").mkdir()
        (self.ws / ".ssh" / "id_rsa").write_text(f"{secret_canary}\n", encoding="utf-8")
        (self.ws / "wg0.conf").write_text(f"PrivateKey={secret_canary}\n", encoding="utf-8")

        # Mock local JSONL session telemetry (Claude + Codex formats)
        sess_dir = self._tmp / "sessions"
        sess_dir.mkdir()
        giant_payload = "X" * 18000
        claude_jsonl = sess_dir / "claude_session.jsonl"
        claude_jsonl.write_text(
            "\n".join(
                [
                    json.dumps({"message": {"usage": {"input_tokens": 500, "cache_read_input_tokens": 4000, "cache_creation_input_tokens": 1200, "output_tokens": 300}}}),
                    json.dumps({"message": {"usage": {"input_tokens": 600, "cache_read_input_tokens": 50, "cache_creation_input_tokens": 3500, "output_tokens": 250}}}),
                    json.dumps({"type": "tool_result", "content": giant_payload, "is_error": True}),
                    json.dumps({"type": "tool_result", "content": "error retry", "is_error": True}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        codex_jsonl = sess_dir / "codex_session.jsonl"
        codex_jsonl.write_text(
            json.dumps({"payload": {"info": {"last_token_usage": {"input_tokens": 400, "cached_input_tokens": 1500, "output_tokens": 120}}}})
            + "\n",
            encoding="utf-8",
        )

        before_ws = _tree_snapshot(self.ws)
        before_home = _tree_snapshot(self.home)

        svg_16_9 = self._tmp / "card_16_9.svg"
        svg_4_5 = self._tmp / "card_4_5.svg"

        rep = xray_mod.run_xray(
            self.ws,
            home_dir=self.home,
            sessions_dir=sess_dir,
            share=False,
            svg_out=svg_16_9,
            svg_aspect="16:9",
        )
        # Zero writes to workspace or home!
        self.assertEqual(before_ws, _tree_snapshot(self.ws))
        self.assertEqual(before_home, _tree_snapshot(self.home))

        # Ledger 1 checks
        ds = rep["disk_static"]
        self.assertGreater(ds["exact_startup_bytes"], 4000)
        self.assertEqual(len(ds["skills"]), 2)  # symlink deduped from 3 down to 2!
        self.assertGreaterEqual(ds["skill_symlink_dedup_count"], 1)
        by_skill = {s["skill_name"]: s for s in ds["skills"]}
        self.assertEqual(by_skill["manual-audit"]["load_evidence"], "manual_only_dmi")
        self.assertEqual(by_skill["manual-audit"]["bytes"], 0)
        self.assertGreater(by_skill["deploy-check"]["bytes"], 0)

        self.assertEqual(ds["mcp"]["mcp_server_count"], 3)
        self.assertEqual(ds["mcp"]["mcp_estimate_basis"], "heuristic_mcp_estimate")
        self.assertNotIn(secret_canary, json.dumps(rep))

        self.assertGreater(ds["duplicates"]["same_scope_duplicate_bytes"], 0)
        self.assertGreater(ds["duplicates"]["cross_scope_overlap_bytes"], 0)
        self.assertGreaterEqual(len(ds["cache_breakers"]), 2)
        self.assertTrue(any(b["in_top_prefix"] for b in ds["cache_breakers"]))
        self.assertGreaterEqual(len(ds["unresolved_pointers"]), 2)

        # Ledger 2 checks
        st = rep["session_telemetry"]
        self.assertTrue(st["available"])
        self.assertEqual(st["sessions_analyzed"], 2)
        self.assertEqual(st["turns_analyzed"], 3)
        self.assertEqual(st["giant_tool_output_count"], 1)
        self.assertGreaterEqual(st["giant_tool_output_bytes"], 18000)
        self.assertEqual(st["cache_bust_events"], 1)
        self.assertEqual(st["retry_loop_signals"], 1)
        self.assertEqual(st["projected_startup_repeat_tokens"], ds["est_startup_tokens"] * 3)
        self.assertNotIn("XXXXXXX", json.dumps(rep))

        # Ledger 3 checks
        rp = rep["recoverable_preview"]
        self.assertTrue(0 <= rp["score"] <= 100)
        self.assertIn(rp["grade"], ("A+", "A", "B", "C", "D", "F"))
        self.assertEqual(len(rp["eligible_memory_files"]), 1)
        self.assertEqual(rp["manual_dmi_candidates_count"], 1)
        self.assertEqual(rp["headroom_estimate_basis"], "no_quota_or_turn_baseline")
        self.assertIsNone(rp["est_5h_turn_headroom_gain_pct"])

        # Valid 16:9 SVG XML and strictly anonymized even though share=False!
        svg_text = svg_16_9.read_text(encoding="utf-8")
        root_16 = ET.fromstring(svg_text)
        self.assertEqual(root_16.attrib["width"], "1200")
        self.assertEqual(root_16.attrib["height"], "675")
        self.assertNotIn(str(self.ws), svg_text)
        self.assertNotIn(self.ws.name, svg_text)
        self.assertNotIn(getpass.getuser(), svg_text)
        self.assertNotIn(secret_canary, svg_text)

        # Share mode + 4:5 SVG
        share_rep = xray_mod.run_xray(
            self.ws,
            home_dir=self.home,
            sessions_dir=sess_dir,
            share=True,
            svg_out=svg_4_5,
            svg_aspect="4:5",
        )
        self.assertTrue(share_rep["share_safe"])
        share_blob = json.dumps(share_rep) + "\n" + xray_mod.format_terminal_receipt(share_rep)
        for leak in (str(self.ws), str(self.home), self.ws.name, getpass.getuser(), "alpha-db", "deploy-check", secret_canary):
            self.assertNotIn(leak, share_blob)
        root_4_5 = ET.fromstring(svg_4_5.read_text(encoding="utf-8"))
        self.assertEqual(root_4_5.attrib["width"], "1080")
        self.assertEqual(root_4_5.attrib["height"], "1350")

        # Symlink SVG target MUST be refused
        sym_svg = self._tmp / "sym_out.svg"
        os.symlink(str(svg_16_9), str(sym_svg))
        with self.assertRaises(ValueError):
            xray_mod.write_svg_atomic(sym_svg, svg_text)

    def test_xray_no_sessions_partial_limits_and_600_file_perf(self) -> None:
        # 600-file mock workspace + 15 mock JSONL sessions
        src_dir = self.ws / "src"
        src_dir.mkdir()
        for i in range(600):
            (src_dir / f"mod_{i:04d}.py").write_text(f"VAL = {i}\n", encoding="utf-8")
        (self.ws / "AGENTS.md").write_text("# Agents\nKeep every release clean and reproducible.\n", encoding="utf-8")
        sess_dir = self._tmp / "many_sessions"
        sess_dir.mkdir()
        for i in range(15):
            (sess_dir / f"s_{i:02d}.jsonl").write_text(
                json.dumps({"usage": {"input_tokens": 100, "cache_read_input_tokens": 900, "output_tokens": 50}}) + "\n",
                encoding="utf-8",
            )

        # --no-sessions reports unavailable honestly
        rep_nosess = xray_mod.run_xray(self.ws, home_dir=self.home, workspace_only=True, no_sessions=True)
        self.assertFalse(rep_nosess["session_telemetry"]["available"])
        self.assertEqual(rep_nosess["session_telemetry"]["billed_tokens"], "unavailable")

        # --max-files limit triggers partial=True and coverage_gaps
        rep_partial = xray_mod.run_xray(self.ws, home_dir=self.home, sessions_dir=sess_dir, max_files=3)
        self.assertTrue(rep_partial["partial"])
        self.assertTrue(any("max_files" in g for g in rep_partial["coverage_gaps"]))

        # Full 600-file workspace + sessions completes well under 2.0s with zero writes
        snap_before = _tree_snapshot(self.ws)
        t0 = time.monotonic()
        rep_perf = xray_mod.run_xray(self.ws, home_dir=self.home, sessions_dir=sess_dir, share=True)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0, msg=f"600-file xray took {elapsed:.3f}s")
        self.assertEqual(snap_before, _tree_snapshot(self.ws))
        self.assertTrue(rep_perf["ok"] and rep_perf["share_safe"])


class TestV21MemorySlimmerAndRatchetHint(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v21_slim_")).resolve()
        self.ws = self._tmp / "repo"
        self.ws.mkdir()
        self.state_dir = self._tmp / "state"

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_lossless_memory_slim_pins_conservation_preexisting_cold_and_conflict_safe_undo(self) -> None:
        cjk_redline = "\u7ea2\u7ebf: \u4e25\u7981\u5220\u9664\u751f\u4ea7\u6570\u636e\u5e93\u4e0e\u5bc6\u94a5\u6587\u4ef6\uff0c\u4efb\u4f55\u60c5\u51b5\u4e0b\u5fc5\u987b\u5148\u5907\u4efd\u5e76\u7b49\u5f85\u786e\u8ba4\u3002"
        heavy_1 = (
            "- 2026-01-05 Architecture migration retrospective note covering cache layouts, "
            "serialization benchmarks, index compaction windows, and rollback verification details.\n"
            "  Indented continuation line with extra benchmark figures (120ms -> 18ms) and verification metadata.\n"
        )
        heavy_2 = (
            "- 2026-01-12 Build pipeline telemetry note documenting deterministic wheel archives, "
            "offline install checks, and clean temporary workspace pruning behavior.\n"
        )
        pinned_en = (
            "- 2026-01-01 CRITICAL: NEVER push unreviewed commits or expose SECRET keys in build logs; "
            "always run the offline privacy gate before sealing any release.\n"
        )
        pinned_marker = (
            "- 2026-01-02 <!-- vesper:pin --> Keep explicit release tags manual and verified after full matrix checks "
            "across Python 3.9 and Python 3.12.\n"
        )
        pinned_cjk = f"- 2026-01-03 {cjk_redline} " + ("detail " * 25) + "\n"
        short_note = "- 2026-02-01 Short tip kept resident.\n"
        existing_ptr = "- 2026-01-04 Archived item -> [memory/old.md](memory/old.md) (sha256:0123456789ab)\n"

        mem_file = self.ws / "MEMORY.md"
        orig_content = (
            "# Resident Memory\n\n"
            + pinned_en
            + pinned_marker
            + pinned_cjk
            + heavy_1
            + heavy_2
            + short_note
            + existing_ptr
        )
        mem_file.write_text(orig_content, encoding="utf-8")
        orig_bytes = mem_file.read_bytes()
        orig_sha = hashlib.sha256(orig_bytes).hexdigest()

        # Pre-create one destination cold file to verify append + exact restore on undo
        cold_dir = self.ws / "memory"
        cold_dir.mkdir()
        pre_cold = cold_dir / "offloaded_2026-01.md"
        pre_cold_bytes = b"# Existing Cold Archive\n\n- Kept historical item.\n"
        pre_cold.write_bytes(pre_cold_bytes)

        # 1. Plan-first is strictly read-only
        plan = slim_mod.plan_memory_slim(mem_file, target_bytes=900)
        self.assertTrue(plan["ok"] and plan["can_shrink"])
        self.assertEqual(plan["mode"], "plan")
        self.assertEqual(plan["pinned_kept_count"], 3)
        self.assertEqual(plan["offload_count"], 2)
        self.assertLess(plan["projected_after_bytes"], plan["before_bytes"])
        self.assertIn("--- MEMORY.md", plan["diff_preview"])
        self.assertEqual(mem_file.read_bytes(), orig_bytes)
        self.assertEqual(pre_cold.read_bytes(), pre_cold_bytes)

        # 2. Apply atomically with byte conservation proof & secure 0700/0600 journal
        applied = slim_mod.apply_memory_slim(mem_file, target_bytes=900, state_dir=self.state_dir)
        self.assertTrue(applied["ok"] and applied["conservation_verified"])
        self.assertLess(applied["after_bytes"], applied["before_bytes"])
        self.assertEqual(applied["offload_count"], 2)
        self.assertEqual(applied["pinned_kept_count"], 3)

        # Verify journal permissions
        jdir = self.state_dir / "slim_journal"
        self.assertEqual(stat.S_IMODE(os.lstat(jdir).st_mode), 0o700)
        mfile = jdir / f"{applied['tx_id']}.json"
        self.assertEqual(stat.S_IMODE(os.lstat(mfile).st_mode), 0o600)

        # Pinned rules remain verbatim in MEMORY.md; moved blocks exist verbatim in cold file!
        slimmed_text = mem_file.read_text(encoding="utf-8")
        self.assertIn(pinned_en, slimmed_text)
        self.assertIn(pinned_marker, slimmed_text)
        self.assertIn(pinned_cjk, slimmed_text)
        self.assertIn(short_note, slimmed_text)
        self.assertIn("memory/offloaded_2026-01.md", slimmed_text)
        cold_text = pre_cold.read_text(encoding="utf-8")
        self.assertIn(heavy_1, cold_text)
        self.assertIn(heavy_2, cold_text)

        # 3. Conflict guard: edit MEMORY.md after apply -> undo refuses without --force
        mem_file.write_text(slimmed_text + "\n- User post-edit line\n", encoding="utf-8")
        conflict = slim_mod.undo_memory_slim(latest=True, state_dir=self.state_dir, force=False)
        self.assertFalse(conflict["ok"])
        self.assertEqual(conflict["reason"], "CONFLICT_POST_EDIT")
        self.assertIn(str(mem_file), conflict["conflicted_paths"])
        self.assertIn("User post-edit line", mem_file.read_text(encoding="utf-8"))

        # 4. Restore clean slimmed text and run conflict-free undo -> byte-for-byte original!
        mem_file.write_text(slimmed_text, encoding="utf-8")
        undone = slim_mod.undo_memory_slim(latest=True, state_dir=self.state_dir, force=False)
        self.assertTrue(undone["ok"])
        self.assertEqual(undone["restored_source_sha256"], orig_sha)
        self.assertEqual(mem_file.read_bytes(), orig_bytes)
        self.assertEqual(pre_cold.read_bytes(), pre_cold_bytes)

        st = slim_mod.slim_status(state_dir=self.state_dir)
        self.assertTrue(st["ok"])
        self.assertEqual(st["transaction_count"], 1)
        self.assertEqual(st["transactions"][0]["status"], "undone")

    def test_sectioned_memory_and_no_shrink_possible_refusal(self) -> None:
        # Sectioned file where all sections are pinned -> --apply MUST refuse NO_SHRINK_POSSIBLE
        pinned_only = self.ws / "MEMORY_PINNED.md"
        pinned_only.write_text(
            "# Memory\n\n## Core Redlines\nNEVER bypass verification gates or delete user backups. " + ("x " * 120) + "\n",
            encoding="utf-8",
        )
        res_refused = slim_mod.apply_memory_slim(pinned_only, target_bytes=100, state_dir=self.state_dir)
        self.assertFalse(res_refused["ok"])
        self.assertEqual(res_refused["reason"], "NO_SHRINK_POSSIBLE")
        self.assertEqual(res_refused["pinned_kept_count"], 1)

        # Sectioned file with offloadable prose section -> offloads cleanly & undoes cleanly
        sec_file = self.ws / "MEMORY_SEC.md"
        sec_orig = (
            "# Notes\n\n"
            "## Legacy Migration Notes\n"
            + ("Detailed historical context about legacy layout migration and compatibility testing. " * 8)
            + "\n\n"
            "## Active Guardrail [PIN]\nKeep all verification gates deterministic and fast.\n"
        )
        sec_file.write_text(sec_orig, encoding="utf-8")
        res_app = slim_mod.apply_memory_slim(sec_file, target_bytes=220, state_dir=self.state_dir)
        self.assertTrue(res_app["ok"])
        self.assertEqual(res_app["offload_count"], 1)
        self.assertEqual(len(res_app["destination_files"]), 1)
        dest_p = Path(res_app["destination_files"][0])
        self.assertTrue(dest_p.is_file())
        res_undo = slim_mod.undo_memory_slim(tx_id=res_app["tx_id"], state_dir=self.state_dir)
        self.assertTrue(res_undo["ok"])
        self.assertFalse(dest_p.exists())
        self.assertEqual(sec_file.read_text(encoding="utf-8"), sec_orig)

    def test_prompt_budget_ratchet_emits_suggested_command_for_memory_md_only(self) -> None:
        # Configure a tight prompt_budgets policy for MEMORY.md and AGENTS.md
        (self.ws / ".vesper").mkdir()
        pol_path = self.ws / ".vesper" / "protected_paths.json"
        pol_path.write_text(
            json.dumps({"schema_version": "1.0", "prompt_budgets": {"MEMORY.md": 120, "AGENTS.md": 120}}),
            encoding="utf-8",
        )
        mem = self.ws / "MEMORY.md"
        ag = self.ws / "AGENTS.md"
        mem.write_text("# Memory\nshort\n", encoding="utf-8")
        ag.write_text("# Agents\nshort\n", encoding="utf-8")

        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XDG_STATE_HOME": str(self._tmp / "xdg_state")}

        def _invoke_guard(target_name: str, content: str) -> dict:
            payload = {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "write_file", "args": {"path": target_name, "content": content}},
                "cwd": str(self.ws),
            }
            p = subprocess.run(
                [sys.executable, "-B", "-S", str(GUARD_SCRIPT)],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(p.returncode, 0, msg=p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual(out["decision"], "deny", msg=out)
            marker = "contract="
            idx = out["reason"].index(marker) + len(marker)
            return json.loads(out["reason"][idx:])

        # 1. DENY_BUDGET_EXCEEDED (O < B, N > B)
        c_mem = _invoke_guard("MEMORY.md", "# Memory\n" + ("bloated entry line\n" * 20))
        self.assertEqual(c_mem["verdict"], "DENY_BUDGET_EXCEEDED")
        self.assertEqual(c_mem.get("suggested_command"), "vesper slim memory MEMORY.md --plan")

        # 2. DENY_RATCHET_FLAT_AT_BUDGET (O == B, N == B, content changed)
        mem.write_text("A" * 120, encoding="utf-8")
        c_flat_at = _invoke_guard("MEMORY.md", "B" * 120)
        self.assertEqual(c_flat_at["verdict"], "DENY_RATCHET_FLAT_AT_BUDGET")
        self.assertEqual(c_flat_at.get("suggested_command"), "vesper slim memory MEMORY.md --plan")

        # 3. DENY_RATCHET_GROWTH (O > B, N > O) and DENY_RATCHET_FLAT_OVER_BUDGET (O > B, N == O)
        mem.write_text("A" * 150, encoding="utf-8")
        c_grow = _invoke_guard("MEMORY.md", "A" * 180)
        self.assertEqual(c_grow["verdict"], "DENY_RATCHET_GROWTH")
        self.assertEqual(c_grow.get("suggested_command"), "vesper slim memory MEMORY.md --plan")

        c_flat_over = _invoke_guard("MEMORY.md", "C" * 150)
        self.assertEqual(c_flat_over["verdict"], "DENY_RATCHET_FLAT_OVER_BUDGET")
        self.assertEqual(c_flat_over.get("suggested_command"), "vesper slim memory MEMORY.md --plan")

        # 4. Non-MEMORY.md file (AGENTS.md) must NOT get slim memory suggestion
        c_ag = _invoke_guard("AGENTS.md", "# Agents\n" + ("bloated rule line\n" * 20))
        self.assertEqual(c_ag["verdict"], "DENY_BUDGET_EXCEEDED")
        self.assertNotIn("suggested_command", c_ag)

    def test_porcelain_cli_help_xray_and_slim_subcommands(self) -> None:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        h_proc = subprocess.run([sys.executable, "-B", str(VESPER_CLI), "--help"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(h_proc.returncode, 0)
        self.assertIn("Core Porcelain Workflows:", h_proc.stdout)
        self.assertIn("vesper xray", h_proc.stdout)
        self.assertIn("vesper slim memory", h_proc.stdout)

        # CLI xray + slim end-to-end
        mem = self.ws / "MEMORY.md"
        mem.write_text("# Memory\n\n" + ("- 2026-01-15 Verbose archive note " + ("x" * 160) + "\n") * 5, encoding="utf-8")
        x_proc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "xray", str(self.ws), "--workspace-only", "--no-sessions", "--share", "--json"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(x_proc.returncode, 0, msg=x_proc.stdout + x_proc.stderr)
        x_data = json.loads(x_proc.stdout)
        self.assertTrue(x_data["ok"] and x_data["share_safe"])

        p_plan = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "memory", str(mem), "--target-bytes", "300", "--plan", "--json"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_plan.returncode, 0, msg=p_plan.stdout + p_plan.stderr)
        self.assertTrue(json.loads(p_plan.stdout)["can_shrink"])

        p_app = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "memory", str(mem), "--target-bytes", "300", "--apply", "--state-dir", str(self.state_dir), "--json"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_app.returncode, 0, msg=p_app.stdout + p_app.stderr)
        self.assertTrue(json.loads(p_app.stdout)["conservation_verified"])

        p_undo = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "slim", "undo", "--latest", "--state-dir", str(self.state_dir), "--json"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(p_undo.returncode, 0, msg=p_undo.stdout + p_undo.stderr)
        self.assertTrue(json.loads(p_undo.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
