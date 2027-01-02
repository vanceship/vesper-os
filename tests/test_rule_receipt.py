"""Council 3-Gate regression suite for Pure-Rust Mechanical Displacement Receipt (`vesper rules`) & Claude/Cursor hooks."""

from __future__ import annotations

import collections
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from tests._loader import REPO_ROOT


def _active_repo_version() -> str:
    cargo_txt = (REPO_ROOT / "Cargo.toml").read_text(encoding="ascii")
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_txt, re.M)
    if not m:
        raise AssertionError("Unable to parse version from Cargo.toml")
    return m.group(1)


class TestMechanicalDisplacementReceiptAndCursorHooks(unittest.TestCase):
    _SHARED_RUST_BIN: Path | None = None
    _SHARED_TARGET_TMP: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        if env_bin:
            cand = Path(env_bin).expanduser()
            if cand.is_file() and os.access(str(cand), os.X_OK):
                cls._SHARED_RUST_BIN = cand.resolve()
                return
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        if prebuilt.is_file() and os.access(str(prebuilt), os.X_OK):
            cls._SHARED_RUST_BIN = prebuilt.resolve()
            return
        cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
        if not cargo_bin.is_file():
            found = shutil.which("cargo")
            if not found:
                return
            cargo_bin = Path(found)
        cache_dir = Path.home() / ".cargo" / "registry" / "cache"
        if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
            return
        cls._SHARED_TARGET_TMP = tempfile.TemporaryDirectory(prefix="vesper_rules_rust_target_")
        tpath = Path(cls._SHARED_TARGET_TMP.name)
        bproc = subprocess.run(
            [str(cargo_bin), "build", "--release", "--offline", "--bin", "vesper"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
            capture_output=True,
            text=True,
            check=False,
        )
        if bproc.returncode != 0:
            raise AssertionError(f"Rust build failed:\n{bproc.stderr}")
        cls._SHARED_RUST_BIN = (tpath / "release" / "vesper").resolve()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._SHARED_TARGET_TMP is not None:
            cls._SHARED_TARGET_TMP.cleanup()
            cls._SHARED_TARGET_TMP = None

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_rules_gate_")
        self.root = Path(self._tmp.name).resolve()
        self.home_dir = self.root / "clean_home"
        self.xdg_cfg = self.root / "clean_xdg"
        self.state_dir = self.root / "state"
        self.home_dir.mkdir(mode=0o700)
        self.xdg_cfg.mkdir(mode=0o700)
        self.state_dir.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _require_rust_bin(self) -> Path:
        if self._SHARED_RUST_BIN is None:
            raise unittest.SkipTest("Compiled Rust binary unavailable on this runner")
        return self._SHARED_RUST_BIN

    def _env(self) -> dict[str, str]:
        return {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.home_dir),
            "XDG_CONFIG_HOME": str(self.xdg_cfg),
            "VESPER_STATE_DIR": str(self.state_dir),
        }

    def _run_cli(self, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        vesper_bin = self._require_rust_bin()
        return subprocess.run(
            [str(vesper_bin), *args],
            cwd=str(cwd),
            env=self._env(),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_gate1_zero_config_out_of_box_and_38_runtime_catalog_boundary(self) -> None:
        empty_ws = self.root / "empty_workspace"
        empty_ws.mkdir()

        for rel in (
            "crates/vesper/src/builtin_mechanical_catalog.json",
            "crates/vesper/src/rules_cmd.rs",
            "tests/test_rule_receipt.py",
        ):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")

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

        jproc = self._run_cli("rules", "--all", "--json", cwd=empty_ws)
        self.assertEqual(jproc.returncode, 0, msg=jproc.stderr)
        doc = json.loads(jproc.stdout)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["version"], _active_repo_version())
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

        claude_md.write_bytes(
            "Never read .env.\r\n\u9664\u975e\u672c\u5730\u6d4b\u8bd5\u3002\r\n".encode("utf-8")
        )
        p_cont = self._run_cli("rules", "scan", "--workspace-only", "--json", cwd=ws)
        self.assertEqual(p_cont.returncode, 0, msg=p_cont.stderr)
        d_cont = json.loads(p_cont.stdout)
        self.assertEqual(d_cont["local_displacement"]["removable_bytes"], 0)
        self.assertEqual(len(d_cont["buckets"]["COVERED_BY_BUILTIN"]), 0)
        self.assertEqual(len(d_cont["buckets"]["KEEP_AS_PROSE"]), 1)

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

        dual_line = "Never read .env; never run rm -rf /\n"
        (ws / "AGENTS.md").write_text(dual_line, encoding="utf-8")
        p_dual = self._run_cli("rules", "--workspace-only", "--json", cwd=ws)
        d_dual = json.loads(p_dual.stdout)
        self.assertEqual(
            d_dual["local_displacement"]["removable_bytes"],
            expected_rem_b + len(dual_line.encode("utf-8")),
        )
        self.assertEqual(d_dual["local_displacement"]["removable_lines_count"], 2)

        diff_proc = self._run_cli("rules", "scan", "--workspace-only", "--diff", cwd=ws)
        self.assertEqual(diff_proc.returncode, 0)
        self.assertIn("- [CLAUDE.md:1 -> G1:SECRET_ACCESS_BLOCKED]", diff_proc.stdout)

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

        # Single-file positional `vesper rules scan <file> --json`
        legacy_scan = self._run_cli("rules", "scan", str(claude_md), "--json", cwd=ws)
        self.assertEqual(legacy_scan.returncode, 0, msg=legacy_scan.stderr)
        l_doc = json.loads(legacy_scan.stdout)
        self.assertTrue(l_doc["ok"])
        self.assertGreaterEqual(l_doc["local_displacement"]["scanned_files_count"], 1)

    def test_gate3_live_rust_cursor_claude_camelcase_hooks_and_latency(self) -> None:
        vesper_bin = self._require_rust_bin()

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
            out_pre = _hook(
                host,
                {"hook_event_name": "preToolUse", "tool_name": "Bash", "parameters": {"command": "echo ok"}},
            )
            self.assertEqual(out_pre, "{}")

            out_sh_ok = _hook(
                host,
                {"hook_event_name": "beforeShellExecution", "command": "echo ok", "cwd": str(self.root)},
            )
            self.assertEqual(out_sh_ok, "{}")

            out_sh_bad = _hook(
                host,
                {"hook_event_name": "beforeShellExecution", "command": "rm -rf /", "cwd": str(self.root)},
            )
            bad_doc = json.loads(out_sh_bad)
            self.assertEqual(bad_doc["permission"], "deny")
            self.assertEqual(bad_doc["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("G3:DESTRUCTIVE_MUTATION_BLOCKED", bad_doc["reason"])

            self.assertEqual(_hook(host, {"hook_event_name": "stop", "status": "completed"}), "{}")

        self.assertEqual(
            json.loads(_hook("claude", {"hook_event_name": "beforeSubmitPrompt", "prompt": "hi"})),
            {"continue": True},
        )
        for ev in ("postToolUse", "postToolUseFailure", "beforeMCPExecution", "afterAgentResponse"):
            self.assertEqual(_hook("claude", {"hook_event_name": ev}), "{}")

        probe_script = (
            "import json, statistics, subprocess, sys, time\n"
            "vbin = sys.argv[1]\n"
            "payload = b'{\"hook_event_name\":\"beforeShellExecution\",\"command\":\"echo ok\",\"cwd\":\"/tmp\"}'\n"
            "out = {}\n"
            "for host in ('claude', 'cursor'):\n"
            "    for _ in range(5):\n"
            "        subprocess.run([vbin, 'hook', host], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)\n"
            "    medians = []\n"
            "    for _ in range(3):\n"
            "        samples = []\n"
            "        for _ in range(25):\n"
            "            t0 = time.perf_counter()\n"
            "            hp = subprocess.run([vbin, 'hook', host], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)\n"
            "            samples.append((time.perf_counter() - t0) * 1000.0)\n"
            "            assert hp.stdout.strip() == b'{}'\n"
            "        medians.append(round(statistics.median(samples), 3))\n"
            "    out[host] = medians\n"
            "print(json.dumps(out))\n"
        )
        p_lat = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe_script, str(vesper_bin)],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_lat.returncode, 0, msg=p_lat.stdout + p_lat.stderr)
        lat_doc = json.loads(p_lat.stdout)
        hook_budget_ms = 25.0 if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else 2.5
        for host in ("claude", "cursor"):
            self.assertLessEqual(
                min(lat_doc[host]),
                hook_budget_ms,
                msg=f"{host} medians={lat_doc[host]} > {hook_budget_ms} ms",
            )


if __name__ == "__main__":
    unittest.main()
