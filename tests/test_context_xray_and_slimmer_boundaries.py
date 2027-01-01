"""Permanent pure-English regression suite for all 13 VesperOS v2.1.0 Codex QA fixes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from tests._loader import REPO_ROOT, load_vesper_module

xray = load_vesper_module("vesper_context_xray_qa", "07_context/context_xray.py")
slim = load_vesper_module("vesper_memory_slimmer_qa", "07_context/memory_slimmer.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"


def _archive_entry(date: str = "2026-01-03", ch: str = "x", nl: bytes = b"\n") -> bytes:
    return f"- {date} Historical archive record ".encode("ascii") + (ch.encode("ascii") * 520) + nl


def _tree_snap(root: Path) -> dict:
    snap = {}
    for p in root.rglob("*"):
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        val = os.readlink(p) if p.is_symlink() else (p.read_bytes() if p.is_file() else None)
        snap[rel] = (st.st_mode, st.st_mtime_ns, val)
    return snap


class TestV21QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v21_qa_")).resolve()
        self.ws = self._tmp / "QaFixtureRepo"
        self.home = self._tmp / "QaFixtureHome"
        self.state = self._tmp / "state"
        self.ws.mkdir()
        self.home.mkdir()
        self.mem = self.ws / "MEMORY.md"

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _write(self, base: Path, rel: str, raw: bytes) -> Path:
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
        return p

    def _run_cli(self, *args: object, cwd: Path | None = None) -> subprocess.CompletedProcess:
        env = {
            **os.environ,
            "HOME": str(self.home),
            "USER": "QaFixtureUser",
            "XDG_STATE_HOME": str(self.state),
            "TMPDIR": str(self._tmp),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        env.pop("VESPER_STATE_DIR", None)
        return subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), *[str(a) for a in args]],
            cwd=str(cwd or self.ws),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_qa_01_cache_breaker_signal_hygiene(self) -> None:
        self.mem.write_bytes(b"".join(_archive_entry(f"2026-01-{i:02d}", chr(64 + i)) for i in range(1, 7)))
        self._write(self.ws, "AGENTS.md", b"# Rules\nHistorical release 2026-01-10 at 09:30.\n")
        clean = xray.run_xray(self.ws, home_dir=self.home, no_sessions=True)
        self.assertEqual(clean["disk_static"]["cache_breakers"], [])
        self.assertNotIn("kv_cache_breakers", [d["reason"] for d in clean["recoverable_preview"]["deductions"]])

        self._write(self.ws, "AGENTS.md", b"Updated: 2026-01-10\nStatus: rollout active\nStatic line 3\nStatic line 4\n")
        dirty = xray.run_xray(self.ws, home_dir=self.home, no_sessions=True)
        kinds = {b["pattern_kind"] for b in dirty["disk_static"]["cache_breakers"]}
        self.assertEqual(kinds, {"dynamic_date_directive", "volatile_status_in_prefix"})

    def test_qa_02_honest_headroom_null_and_turn0_recoverable_pct_points(self) -> None:
        line = b"- Repeated fixed memory record " + b"a" * 440 + b"\n"
        self.mem.write_bytes(line * 15)
        rp = xray.run_xray(self.ws, home_dir=self.home, no_sessions=True)["recoverable_preview"]
        self.assertLess(rp["turn0_window_200k_pct"], 1.0)
        self.assertIsNone(rp["est_5h_turn_headroom_gain_pct"])
        self.assertEqual(rp["headroom_estimate_basis"], "no_quota_or_turn_baseline")
        self.assertGreater(rp["turn0_window_recoverable_pct_points"], 0.0)
        self.assertLessEqual(rp["turn0_window_recoverable_pct_points"], rp["turn0_window_200k_pct"])

    def test_qa_03_share_receipt_redaction_error_scrubbing_and_schema_preservation(self) -> None:
        self.mem.write_bytes(_archive_entry())
        svg_path = self._tmp / "QaFixtureRepo-QaFixtureUser.svg"
        ok_proc = self._run_cli("xray", self.ws, "--share", "--svg", svg_path, "--json")
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
        data = json.loads(ok_proc.stdout)
        self.assertIs(data["svg_written"], True)
        self.assertNotIn("QaFixture", ok_proc.stdout)
        ET.fromstring(svg_path.read_text(encoding="utf-8"))

        for extra in (("--json",), ()):
            err_proc = self._run_cli("xray", self.ws / "MissingDir", "--share", *extra)
            self.assertNotEqual(err_proc.returncode, 0)
            self.assertNotIn("QaFixture", err_proc.stdout + err_proc.stderr)

        ws_literal = self._tmp / "workspace"
        ws_literal.mkdir()
        self._write(ws_literal, "AGENTS.md", b"# Rules\nKeep builds clean.\n")
        rep = xray.run_xray(ws_literal, home_dir=self.home, share=True, no_sessions=True)
        self.assertEqual(rep["target_label"], "workspace")
        self.assertEqual(rep["disk_static"]["files"][0]["scope"], "workspace")

    def test_qa_04_secret_symlink_target_screening(self) -> None:
        for alias, secret_name in (
            ("AGENTS.md", ".env"),
            ("CLAUDE.md", "private.pem"),
            ("GEMINI.md", "app-secret.md"),
            ("SOUL.md", "api-token.md"),
        ):
            target = self._write(self.ws, secret_name, b"synthetic secret fixture\n")
            os.symlink(str(target), str(self.ws / alias))
        rep = xray.run_xray(self.ws, home_dir=self.home, no_sessions=True, share=True)
        self.assertEqual(rep["disk_static"]["exact_startup_bytes"], 0)
        self.assertEqual(rep["disk_static"]["files"], [])

    def test_qa_05_malformed_jsonl_resilience_and_unmeasured_availability(self) -> None:
        logs = self._tmp / "logs_malformed"
        self._write(
            logs,
            "mixed.jsonl",
            b'not-json\n{"usage":{"input_tokens":{"bad":1}}}\n'
            b'{"role":"tool","content":"\\udcff"}\n{"usage":{"input_tokens":42,"output_tokens":7}}\n',
        )
        st = xray.run_xray(self.ws, home_dir=self.home, sessions_dir=logs)["session_telemetry"]
        self.assertTrue(st["available"])
        self.assertEqual((st["sessions_analyzed"], st["turns_analyzed"], st["total_input_tokens"]), (1, 1, 42))

        logs_empty = self._tmp / "logs_unmeasured"
        self._write(logs_empty, "noop.jsonl", b'\n{broken}\n[]\n{}\n{"type":"note","text":"no usage"}\n')
        st_empty = xray.run_xray(self.ws, home_dir=self.home, sessions_dir=logs_empty)["session_telemetry"]
        self.assertFalse(st_empty["available"])
        self.assertEqual(st_empty["billed_tokens"], "unavailable")

    def test_qa_06_soft_scan_deadline_enforcement_within_single_jsonl(self) -> None:
        logs = self._tmp / "logs_slow"
        self._write(logs, "large.jsonl", b'{"usage":{"input_tokens":1}}\n' * 150)
        with patch.object(xray.time, "monotonic", side_effect=(i / 1000.0 for i in range(1000))):
            rep = xray.run_xray(self.ws, home_dir=self.home, sessions_dir=logs, max_seconds=0.05)
        self.assertTrue(rep["partial"])
        self.assertTrue(any("max_seconds" in g for g in rep["coverage_gaps"]))
        self.assertLess(rep["session_telemetry"]["turns_analyzed"], 150)

    def test_qa_07_fenced_code_blocks_and_crlf_preservation(self) -> None:
        for fence, nl in ((b"```", b"\n"), (b"~~~", b"\r\n")):
            block = nl.join(
                [fence + b"text", b"- " + b"x" * 260, b"## " + b"z" * 260, b"- MUST remain inside fence", fence, b""]
            )
            raw = (
                b"## Mixed" + nl + _archive_entry(nl=nl) + b"    indented detail" + nl
                + block + _archive_entry("2026-02-03", nl=nl)
            )
            segs = slim.parse_memory_segments(raw.decode("utf-8"))
            self.assertEqual("".join(s["raw_text"] for s in segs).encode("utf-8"), raw)
            self.assertEqual(sum(block in s["raw_text"].encode("utf-8") for s in segs), 1)

            self.mem.write_bytes(raw)
            app = slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
            self.assertTrue(app["ok"])
            slimmed = self.mem.read_bytes()
            self.assertIn(block, slimmed)
            if nl == b"\r\n":
                self.assertNotIn(b"\n", slimmed.replace(b"\r\n", b""))
            self.assertTrue(slim.undo_memory_slim(tx_id=app["tx_id"], state_dir=self.state)["ok"])
            self.assertEqual(self.mem.read_bytes(), raw)

    def test_qa_08_canonical_archive_boundary_and_destination_preflight(self) -> None:
        self.mem.write_bytes(_archive_entry())
        outside = self._tmp / "outside"
        outside.mkdir()
        os.symlink(str(outside), str(self.ws / "link_parent"))
        before = _tree_snap(self._tmp)
        for bad_dest in (outside, self.ws, self.ws / ".." / "outside", self.ws / "link_parent" / "cold"):
            with self.assertRaises(ValueError):
                slim.apply_memory_slim(self.mem, target_bytes=150, out_dir=bad_dest, state_dir=self.state)
            self.assertEqual(_tree_snap(self._tmp), before)

        # Symlinked destination cold file fails preflight with zero writes
        kept = self._write(self._tmp, "kept.md", b"unchanged")
        cold_dir = self.ws / "memory"
        cold_dir.mkdir()
        os.symlink(str(kept), str(cold_dir / "offloaded_2026-01.md"))
        before_sym = _tree_snap(self._tmp)
        with self.assertRaises(ValueError):
            slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
        self.assertEqual(_tree_snap(self._tmp), before_sym)

    def test_qa_09_microsecond_undo_ordering_within_same_second(self) -> None:
        e1 = _archive_entry(ch="a")
        e2 = _archive_entry(ch="b").rstrip(b"\n")
        orig = e1 + e2
        self.mem.write_bytes(orig)
        fake_ids = [types.SimpleNamespace(hex="f" * 32), types.SimpleNamespace(hex="0" * 32)]
        with patch.object(slim.uuid, "uuid4", side_effect=fake_ids), patch.object(slim.time, "time", return_value=1798761600):
            app1 = slim.apply_memory_slim(self.mem, target_bytes=800, state_dir=self.state)
            interim = self.mem.read_bytes()
            cold = Path(app1["destination_files"][0])
            cold1 = cold.read_bytes()
            app2 = slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
            self.assertEqual(slim.undo_memory_slim(latest=True, state_dir=self.state)["tx_id"], app2["tx_id"])
            self.assertEqual(self.mem.read_bytes(), interim)
            self.assertEqual(cold.read_bytes(), cold1)
            self.assertEqual(slim.undo_memory_slim(latest=True, state_dir=self.state)["tx_id"], app1["tx_id"])
            self.assertEqual(self.mem.read_bytes(), orig)
            self.assertFalse(cold.exists())

    def test_qa_10_unified_default_cli_journal_root(self) -> None:
        nested = self._write(self.ws, "nested/MEMORY.md", _archive_entry())
        app = self._run_cli("slim", "memory", nested, "--target-bytes", "100", "--apply", "--json")
        self.assertEqual(app.returncode, 0, msg=app.stdout + app.stderr)
        undone = self._run_cli("slim", "undo", "--latest", "--json")
        self.assertEqual(undone.returncode, 0, msg=undone.stdout + undone.stderr)
        self.assertEqual(nested.read_bytes(), _archive_entry())

    def test_qa_11_full_payload_byte_conservation_catches_missing_duplicate_block(self) -> None:
        entry = _archive_entry()
        self.mem.write_bytes(entry * 2)
        orig_write = slim._atomic_write_bytes

        def _drop_one(dest: Path, data: bytes, mode: int | None = None) -> None:
            if dest.name.startswith("offloaded_"):
                data = data.replace(entry, b"", 1)
            orig_write(dest, data, mode=mode)

        with patch.object(slim, "_atomic_write_bytes", side_effect=_drop_one):
            with self.assertRaisesRegex(RuntimeError, "conservation"):
                slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
        self.assertEqual(self.mem.read_bytes(), entry * 2)
        self.assertEqual(list((self.ws / "memory").glob("*.md")), [])

    def test_qa_12_interrupted_apply_undo_recovery_and_backup_preflight(self) -> None:
        # Interrupted apply before and after source replacement both undo cleanly
        for after_src in (False, True):
            raw = _archive_entry()
            self.mem.write_bytes(raw)
            orig_write = slim._atomic_write_bytes

            def _interrupt_apply(dest: Path, data: bytes, mode: int | None = None) -> None:
                if dest != self.mem:
                    orig_write(dest, data, mode=mode)
                    return
                if after_src:
                    orig_write(dest, data, mode=mode)
                raise KeyboardInterrupt

            with patch.object(slim, "_atomic_write_bytes", side_effect=_interrupt_apply):
                with self.assertRaises(KeyboardInterrupt):
                    slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
            self.assertTrue(slim.undo_memory_slim(latest=True, state_dir=self.state)["ok"])
            self.assertEqual(self.mem.read_bytes(), raw)
            self.assertEqual(list((self.ws / "memory").glob("*.md")), [])

        # Interrupted undo mid-way resumes cleanly
        self.mem.write_bytes(_archive_entry())
        cold = self._write(self.ws, "memory/offloaded_2026-01.md", b"# Existing cold\n")
        app = slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
        orig_write = slim._atomic_write_bytes

        def _interrupt_second(dest: Path, data: bytes, mode: int | None = None) -> None:
            if dest in (self.mem, cold) and (self.mem.read_bytes() == _archive_entry() or cold.read_bytes() == b"# Existing cold\n"):
                raise KeyboardInterrupt
            orig_write(dest, data, mode=mode)

        with patch.object(slim, "_atomic_write_bytes", side_effect=_interrupt_second):
            with self.assertRaises(KeyboardInterrupt):
                slim.undo_memory_slim(tx_id=app["tx_id"], state_dir=self.state)
        self.assertTrue(slim.undo_memory_slim(tx_id=app["tx_id"], state_dir=self.state)["ok"])
        self.assertEqual(self.mem.read_bytes(), _archive_entry())
        self.assertEqual(cold.read_bytes(), b"# Existing cold\n")

        # Backup corruption preflight fails closed before touching disk
        app2 = slim.apply_memory_slim(self.mem, target_bytes=150, state_dir=self.state)
        mpath = self.state / "slim_journal" / f"{app2['tx_id']}.json"
        mdata = json.loads(mpath.read_text(encoding="utf-8"))
        Path(mdata["destinations"][0]["backup_path"]).write_bytes(b"corrupted backup")
        snap_before = _tree_snap(self._tmp)
        with self.assertRaisesRegex(RuntimeError, "backup SHA-256"):
            slim.undo_memory_slim(tx_id=app2["tx_id"], state_dir=self.state)
        self.assertEqual(_tree_snap(self._tmp), snap_before)

    def test_qa_13_shell_quoted_ratchet_suggested_command(self) -> None:
        for rel_target in ("dir with spaces/MEMORY.md", "-leading-dash/MEMORY.md"):
            self._write(self.ws, rel_target, b"# Memory\n")
            self._write(
                self.ws,
                ".vesper/protected_paths.json",
                json.dumps({"schema_version": "1.0", "prompt_budgets": {rel_target: 100}}).encode("utf-8"),
            )
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "XDG_STATE_HOME": str(self.state)}
            payload = {
                "hookEventName": "PreToolUse",
                "cwd": str(self.ws),
                "toolCall": {"name": "write_file", "args": {"path": rel_target, "content": "Archive " * 40}},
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
            contract = json.loads(out["reason"].split("contract=", 1)[1])
            expected_arg = ("./" + rel_target) if rel_target.startswith("-") else rel_target
            self.assertEqual(shlex.split(contract["suggested_command"]), ["vesper", "slim", "memory", expected_arg, "--plan"])


if __name__ == "__main__":
    unittest.main()
