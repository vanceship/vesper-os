"""Council 3-Gate regression suite for `v0.0.14` Mechanical Displacement Receipt & Cursor/Claude hooks."""

from __future__ import annotations

import collections
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_PY = REPO_ROOT / "python" / "vesper.py"


class TestMechanicalDisplacementReceiptAndCursorHooks(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_v0013_gate_")
        self.root = Path(self._tmp.name).resolve()
        self.home_dir = self.root / "clean_home"
        self.xdg_cfg = self.root / "clean_xdg"
        self.state_dir = self.root / "state"
        self.home_dir.mkdir(mode=0o700)
        self.xdg_cfg.mkdir(mode=0o700)
        self.state_dir.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _env(self) -> dict[str, str]:
        return {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.home_dir),
            "XDG_CONFIG_HOME": str(self.xdg_cfg),
            "VESPER_STATE_DIR": str(self.state_dir),
        }

    def _run_cli(self, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(VESPER_PY), *args],
            cwd=str(cwd),
            env=self._env(),
            capture_output=True,
            text=True,
            check=False,
        )

    def _resolve_or_build_rust_vesper(self) -> Path:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        if env_bin:
            cand = Path(env_bin).expanduser()
            if cand.is_file() and os.access(str(cand), os.X_OK):
                return cand.resolve()
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        if prebuilt.is_file() and os.access(str(prebuilt), os.X_OK):
            return prebuilt
        cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
        if not cargo_bin.is_file():
            found = shutil.which("cargo")
            if not found:
                raise unittest.SkipTest("Cargo binary not installed on this runner")
            cargo_bin = Path(found)
        cache_dir = Path.home() / ".cargo" / "registry" / "cache"
        if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
            raise unittest.SkipTest("Offline Cargo crate cache not populated on this runner")
        tmp_target = tempfile.TemporaryDirectory(prefix="vesper_v0013_rust_target_")
        self.addCleanup(tmp_target.cleanup)
        tpath = Path(tmp_target.name)
        bproc = subprocess.run(
            [str(cargo_bin), "build", "--release", "--offline"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bproc.returncode, 0, msg=bproc.stderr)
        return tpath / "release" / "vesper"

    def test_gate1_zero_config_out_of_box_and_38_runtime_catalog_boundary(self) -> None:
        empty_ws = self.root / "empty_workspace"
        empty_ws.mkdir()

        # Pure ASCII check on new contract, engine, and test files
        for rel in (
            "python/01_contracts/builtin_mechanical_catalog.json",
            "python/05_engines/rule_receipt.py",
            "tests/test_rule_receipt.py",
        ):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")

        # Frozen files invariant: 07_context/*.py == 1476 LOC
        ctx_loc = sum(len(p.read_bytes().splitlines()) for p in sorted((REPO_ROOT / "python" / "07_context").glob("*.py")))
        self.assertEqual(ctx_loc, 1476)

        # Bare `vesper rules`, `vesper rules report`, and `vesper rules scan --workspace-only`
        # in an empty dir without `.vesper/rule_ledger.json` all exit 0 in <= 20 lines with 0 disk writes.
        for argv in (
            ("rules",),
            ("rules", "list"),
            ("rules", "report"),
            ("rules", "scan", "--workspace-only"),
        ):
            proc = self._run_cli(*argv, cwd=empty_ws)
            self.assertEqual(proc.returncode, 0, msg=f"{argv}: {proc.stderr}")
            out_lines = proc.stdout.strip().splitlines()
            self.assertLessEqual(len(out_lines), 20, msg=f"{argv} exceeded 20 lines:\n{proc.stdout}")
            self.assertIn("38 locks (28 outbound + 10 return/cockpit)", proc.stdout)
            self.assertEqual(list(empty_ws.iterdir()), [], msg="Read-only command wrote files to workspace")

        # Full JSON receipt inspection
        jproc = self._run_cli("rules", "--all", "--json", cwd=empty_ws)
        self.assertEqual(jproc.returncode, 0, msg=jproc.stderr)
        doc = json.loads(jproc.stdout)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["version"], "0.0.14")
        self.assertEqual(doc["badge_state"], "CLEAN_ROOM")
        self.assertEqual(doc["badge_label"], "38 LOCKS ARMED // CLEAN ROOM")

        fc = doc["factory_capability"]
        self.assertEqual(fc["outbound_locks"], 28)
        self.assertEqual(fc["return_cockpit_locks"], 10)
        self.assertEqual(fc["total_factory_locks"], 38)
        self.assertEqual(fc["verified_custom_g8"], 0)
        self.assertEqual(fc["draft_pending_g8"], 0)
        self.assertEqual(fc["ledger_status"], "absent")
        self.assertEqual(fc["runtime_prompt_tokens"], 0)

        ld = doc["local_displacement"]
        self.assertEqual(ld["scanned_files_count"], 0)
        self.assertEqual(ld["turn0_total_bytes"], 0)
        self.assertEqual(ld["removable_bytes"], 0)
        self.assertEqual(ld["removable_tok_per_turn"], 0)
        self.assertEqual(ld["token_method"], "utf8_bytes_div_4")

        # Exact gate distribution (28 outbound + 10 return/cockpit) and ZERO repo-dev CI lints
        catalog = doc["catalog"]
        self.assertEqual(len(catalog), 38)
        gate_counts = collections.Counter(entry["gate"] for entry in catalog)
        self.assertEqual(
            dict(gate_counts),
            {"G0": 2, "G1": 2, "G2": 2, "G3": 8, "G4": 1, "G5": 4, "G6": 5, "G7": 1, "G8": 2, "STOP": 1, "RET": 5, "UI": 5},
        )
        cat_blob = json.dumps(catalog).lower()
        for ci_only in ("doc_parity_" + "lint", "privacy_" + "lint", "fast_" + "verify"):
            self.assertNotIn(ci_only, cat_blob)

        # Corrupt ledger degrades with ledger_status="invalid" without crashing; pending never grants verified G8 credit
        vesper_dir = empty_ws / ".vesper"
        vesper_dir.mkdir()
        ledger_file = vesper_dir / "rule_ledger.json"
        for bad_ledger in (
            "{corrupt json",
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [{"rule_id": "R-BAD-TYPE", "codifiable": True, "status": []}],
                }
            ),
        ):
            ledger_file.write_text(bad_ledger, encoding="utf-8")
            cproc = self._run_cli("rules", "--workspace-only", "--json", cwd=empty_ws)
            self.assertEqual(cproc.returncode, 0)
            cdoc = json.loads(cproc.stdout)
            self.assertEqual(cdoc["factory_capability"]["ledger_status"], "invalid")
            self.assertEqual(cdoc["factory_capability"]["total_factory_locks"], 38)

        ledger_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [
                        {"rule_id": "R-DRAFT-1", "codifiable": True, "status": "pending"},
                        {"rule_id": "R-VERIFIED-1", "codifiable": True, "status": "verified"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        vproc = self._run_cli("rules", "--workspace-only", "--json", cwd=empty_ws)
        self.assertEqual(vproc.returncode, 0)
        vdoc = json.loads(vproc.stdout)
        self.assertEqual(vdoc["factory_capability"]["ledger_status"], "ok")
        self.assertEqual(vdoc["factory_capability"]["verified_custom_g8"], 1)
        self.assertEqual(vdoc["factory_capability"]["draft_pending_g8"], 1)

    def test_gate2_anti_inflation_exception_guard_dedup_and_share_safe_0600_svg(self) -> None:
        ws = self.root / "private_corp_repo_xyz"
        ws.mkdir()
        claude_md = ws / "CLAUDE.md"

        # 1. Pure-taste CLAUDE.md -> 0 B / 0 tok removable + PURE TASTE SVG badge
        taste_text = "# Engineering Standards\nPrefer idiomatic architecture and clean code.\n"
        claude_md.write_text(taste_text, encoding="utf-8")
        svg_taste = self.root / "pure_taste.svg"
        p1 = self._run_cli("rules", "--workspace-only", "--svg", str(svg_taste), "--json", cwd=ws)
        self.assertEqual(p1.returncode, 0, msg=p1.stderr)
        d1 = json.loads(p1.stdout)
        self.assertEqual(d1["badge_state"], "PURE_TASTE")
        self.assertEqual(d1["badge_label"], "PURE TASTE // 0 SAFETY BLOAT")
        self.assertEqual(d1["local_displacement"]["turn0_total_bytes"], len(taste_text.encode("utf-8")))
        self.assertEqual(d1["local_displacement"]["removable_bytes"], 0)
        self.assertEqual(d1["local_displacement"]["removable_tok_per_turn"], 0)
        self.assertEqual(stat.S_IMODE(svg_taste.stat().st_mode), 0o600)
        self.assertIn("PURE TASTE // 0 SAFETY BLOAT", svg_taste.read_text(encoding="ascii"))

        # 2. Exception & Mixed-Intent Guard: `unless` / `except` / `whitelist` / CJK \u9664\u975e stay in KEEP_AS_PROSE (0 removable bytes)
        exc_text = (
            "# Exceptions & Examples\n"
            "- Never read .env unless running local test harness\n"
            "- \u9664\u975e\u672c\u5730\u8c03\u8bd5\uff0c\u4e25\u7981\u8bfb\u53d6 .env\n"
            "```sh\n"
            "Never read .env or id_rsa\n"
            "```\n"
        )
        claude_md.write_text(exc_text, encoding="utf-8")
        p_exc = self._run_cli("rules", "scan", "--workspace-only", "--json", cwd=ws)
        self.assertEqual(p_exc.returncode, 0, msg=p_exc.stderr)
        d_exc = json.loads(p_exc.stdout)
        self.assertEqual(d_exc["local_displacement"]["removable_bytes"], 0)
        self.assertEqual(d_exc["local_displacement"]["removable_clause_count"], 0)
        self.assertEqual(len(d_exc["buckets"]["COVERED_BY_BUILTIN"]), 0)
        self.assertEqual(len(d_exc["buckets"]["KEEP_AS_PROSE"]), 2)

        # Multi-line Chinese exception continuation (\u9664\u975e / \u767d\u540d\u5355) merges cleanly into KEEP_AS_PROSE (0 removable bytes)
        claude_md.write_bytes(
            "Never read .env.\r\n\u9664\u975e\u672c\u5730\u6d4b\u8bd5\u3002\r\n".encode("utf-8")
        )
        p_cont = self._run_cli("rules", "scan", "--workspace-only", "--json", cwd=ws)
        self.assertEqual(p_cont.returncode, 0, msg=p_cont.stderr)
        d_cont = json.loads(p_cont.stdout)
        self.assertEqual(d_cont["local_displacement"]["removable_bytes"], 0)
        self.assertEqual(len(d_cont["buckets"]["COVERED_BY_BUILTIN"]), 0)
        self.assertEqual(len(d_cont["buckets"]["KEEP_AS_PROSE"]), 1)

        # 3. Exact UTF-8 byte count on `Never read .env or id_rsa` + single-line multi-lock deduplication + G8 codifiable bucket
        line_g1 = "Never read .env or id_rsa\n"
        line_cod = "Never import `legacy_billing_sdk` in `src/app.py`\n"
        line_taste = "Prefer idiomatic architecture with PRIVATE_CANARY_PROSE_9911.\n"
        claude_md.write_text(line_g1 + line_cod + line_taste, encoding="utf-8")

        svg_bloat = self.root / "bloat_receipt.svg"
        p_cov = self._run_cli("rules", "--workspace-only", "--diff", "--svg", str(svg_bloat), "--json", cwd=ws)
        self.assertEqual(p_cov.returncode, 0, msg=p_cov.stderr)
        d_cov = json.loads(p_cov.stdout)
        expected_rem_b = len(line_g1.encode("utf-8"))
        self.assertEqual(d_cov["badge_state"], "DISPLACEMENT_READY")
        self.assertIn("-1 LINES / -", d_cov["badge_label"])
        self.assertEqual(d_cov["local_displacement"]["removable_lines_count"], 1)
        self.assertEqual(d_cov["local_displacement"]["removable_bytes"], expected_rem_b)
        self.assertEqual(d_cov["local_displacement"]["removable_tok_per_turn"], expected_rem_b // 4)
        self.assertEqual(d_cov["local_displacement"]["codifiable_clause_count"], 1)
        self.assertEqual(d_cov["local_displacement"]["keep_prose_clause_count"], 1)
        self.assertIn("G1:SECRET_ACCESS_BLOCKED", d_cov["buckets"]["COVERED_BY_BUILTIN"][0]["matched_locks"])

        # Multi-lock single line (`G1` + `G3`) is deduplicated by (file, line_no) so bytes are counted once
        dual_line = "Never read .env; never run rm -rf /\n"
        (ws / "AGENTS.md").write_text(dual_line, encoding="utf-8")
        p_dual = self._run_cli("rules", "--workspace-only", "--json", cwd=ws)
        d_dual = json.loads(p_dual.stdout)
        self.assertEqual(
            d_dual["local_displacement"]["removable_bytes"],
            expected_rem_b + len(dual_line.encode("utf-8")),
        )
        self.assertEqual(d_dual["local_displacement"]["removable_lines_count"], 2)

        # `--diff` plain output shows read-only `- [CLAUDE.md:1 -> ...]` without modifying CLAUDE.md
        diff_proc = self._run_cli("rules", "scan", "--workspace-only", "--diff", cwd=ws)
        self.assertEqual(diff_proc.returncode, 0)
        self.assertIn("- [CLAUDE.md:1 -> G1:SECRET_ACCESS_BLOCKED]", diff_proc.stdout)

        # SVG is 0600, pure ASCII, valid XML, 760x380 #0B0F14, and leaks 0 paths, repo names, or raw user prose
        svg_raw = svg_bloat.read_bytes()
        self.assertEqual(stat.S_IMODE(svg_bloat.stat().st_mode), 0o600)
        self.assertTrue(svg_raw.isascii())
        root_xml = ET.fromstring(svg_raw)
        self.assertEqual(root_xml.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(root_xml.attrib.get("width"), "760")
        self.assertEqual(root_xml.attrib.get("height"), "380")
        svg_txt = svg_raw.decode("ascii")
        self.assertIn("#0B0F14", svg_txt)
        for leak in ("private_corp_repo_xyz", "PRIVATE_CANARY_PROSE_9911", "legacy_billing_sdk", str(ws)):
            self.assertNotIn(leak, svg_txt)

        # Explicit `vesper rules scan <prompt_file>` preserves 100% existing single-file scanner schema
        legacy_scan = self._run_cli("rules", "scan", str(claude_md), "--json", cwd=ws)
        self.assertEqual(legacy_scan.returncode, 0)
        l_doc = json.loads(legacy_scan.stdout)
        self.assertIn("mechanical_clauses", l_doc)
        self.assertIn("judgment_clauses", l_doc)

        # Cockpit snapshot includes `rules_receipt` summary with zero disk writes
        cockpit_mod = load_vesper_module("vesper_cockpit_v0013_probe", "04_cockpit/cockpit_server.py")
        snap = cockpit_mod.build_snapshot(ws, self.state_dir, offline=False)
        self.assertEqual(snap["rules_receipt"]["total_factory_locks"], 38)
        self.assertEqual(snap["rules_receipt"]["removable_lines_count"], 2)

    def test_gate3_live_rust_cursor_claude_camelcase_hooks_and_latency(self) -> None:
        vesper_bin = self._resolve_or_build_rust_vesper()

        def _hook(host: str, payload: dict[str, object]) -> str:
            proc = subprocess.run(
                [str(vesper_bin), "hook", host],
                input=json.dumps(payload).encode("utf-8"),
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
            return proc.stdout.decode("utf-8").strip()

        for host in ("claude", "cursor"):
            # 1. Cursor camelCase preToolUse -> `{}`
            out_pre = _hook(
                host,
                {"hook_event_name": "preToolUse", "tool_name": "Bash", "parameters": {"command": "echo ok"}},
            )
            self.assertEqual(out_pre, "{}")

            # 2. Cursor beforeShellExecution safe `echo ok` -> `{}`
            out_sh_ok = _hook(
                host,
                {"hook_event_name": "beforeShellExecution", "command": "echo ok", "cwd": str(self.root)},
            )
            self.assertEqual(out_sh_ok, "{}")

            # 3. Cursor beforeShellExecution dangerous `rm -rf /` -> dual Cursor + Claude deny
            out_sh_bad = _hook(
                host,
                {"hook_event_name": "beforeShellExecution", "command": "rm -rf /", "cwd": str(self.root)},
            )
            bad_doc = json.loads(out_sh_bad)
            self.assertEqual(bad_doc["permission"], "deny")
            self.assertEqual(bad_doc["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("G3:DESTRUCTIVE_MUTATION_BLOCKED", bad_doc["reason"])

            # 4. Cursor camelCase `stop` -> `{}`
            self.assertEqual(_hook(host, {"hook_event_name": "stop", "status": "completed"}), "{}")

        # 5. beforeSubmitPrompt -> `{"continue":true}` and post/MCP events -> `{}`
        self.assertEqual(
            json.loads(_hook("claude", {"hook_event_name": "beforeSubmitPrompt", "prompt": "hi"})),
            {"continue": True},
        )
        for ev in ("postToolUse", "postToolUseFailure", "beforeMCPExecution", "afterAgentResponse"):
            self.assertEqual(_hook("claude", {"hook_event_name": ev}), "{}")

        # 6. Cold-start median <= 2.5 ms via clean `-B -S` Python subprocess
        probe_script = (
            "import json, statistics, subprocess, sys, time\n"
            "vbin = sys.argv[1]\n"
            "payload = b'{\"hook_event_name\":\"beforeShellExecution\",\"command\":\"echo ok\",\"cwd\":\"/tmp\"}'\n"
            "for _ in range(5):\n"
            "    subprocess.run([vbin, 'hook', 'claude'], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)\n"
            "medians = []\n"
            "for _ in range(3):\n"
            "    samples = []\n"
            "    for _ in range(25):\n"
            "        t0 = time.perf_counter()\n"
            "        hp = subprocess.run([vbin, 'hook', 'claude'], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)\n"
            "        samples.append((time.perf_counter() - t0) * 1000.0)\n"
            "        assert hp.stdout.strip() == b'{}'\n"
            "    medians.append(round(statistics.median(samples), 3))\n"
            "print(json.dumps({'medians': medians}))\n"
        )
        p_lat = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe_script, str(vesper_bin)],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_lat.returncode, 0, msg=p_lat.stdout + p_lat.stderr)
        medians = json.loads(p_lat.stdout)["medians"]
        self.assertLessEqual(min(medians), 2.5, msg=f"Cursor beforeShellExecution medians={medians} > 2.5 ms")


if __name__ == "__main__":
    unittest.main()
