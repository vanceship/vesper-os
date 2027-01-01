"""Permanent zero-privacy regression suite for VesperOS V1.2 QA patches (01..05).

Covers every empirically reproduced P1/P2 boundary from the independent V1.2 QA audit:
  01. constitution_compiler preflight symlink isolation, no partial writes, duplicate JSON keys,
      bad UTF-8 and invalid manifest metadata interception.
  02. fast_scan_cache cross-root isolation for identical filename/content/mtime, self-DB and
      WAL sidecar exclusion inside scan root, and 8-way concurrent first WAL open.
  03. event_kernel transactional wake/audit rollback preserving one-shot signals for retry,
      64B tight budget omitting truncated `brain://` pointer + persisted `batch_id`,
      and unified sensor attribution for dict vs SensorEvent payloads.
  04. event_kernel command-hook 1 MiB stdout cap under 2 MiB output preventing SQLite bloat.
  05. vesper.py CLI hook missing `sensor_id`, non-int/non-finite payload budgets, and
      negative/non-finite `--min-speedup` validation with strict JSON responses.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from typing import Any, Dict, List, Sequence

from tests._loader import REPO_ROOT, load_vesper_module

brain_db = load_vesper_module("vesper_brain_db", "contrib/labs/brain_db.py")
cc_mod = load_vesper_module("vesper_constitution_compiler", "02_kernel/constitution_compiler.py")
fsc_mod = load_vesper_module("vesper_fast_scan_cache", "02_kernel/fast_scan_cache.py")
ek_mod = load_vesper_module("vesper_event_kernel", "contrib/labs/event_kernel.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


def _run_vesper(args: Sequence[str], *, tmp_dir: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TMPDIR"] = str(tmp_dir)
    return subprocess.run(
        [sys.executable, "-B", str(VESPER_CLI), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=40.0,
        check=False,
    )


class TestV12QaFixes(unittest.TestCase):
    # -------------------------------------------------------------------------
    # Patch 01: constitution_compiler preflight, duplicate keys, bad manifest
    # -------------------------------------------------------------------------

    def test_01_manifest_symlink_and_late_escape_leave_zero_partial_writes(self) -> None:
        sample = cc_mod.default_sample_constitution()
        with tempfile.TemporaryDirectory(prefix="vesper_v12_qa01_sym_") as tmp:
            root = Path(tmp).resolve()
            sentinel = root / "sentinel.txt"
            sentinel.write_bytes(b"DO_NOT_TOUCH")

            # A. manifest.json symlink pointing outside sandbox must fail closed without altering sentinel
            out_man = root / "out_manifest_sym"
            out_man.mkdir()
            (out_man / "manifest.json").symlink_to(sentinel)
            with self.assertRaises(cc_mod.PathTraversalError):
                cc_mod.compile_constitution(sample, out_dir=out_man, dry_run=False)
            self.assertEqual(sentinel.read_bytes(), b"DO_NOT_TOUCH")
            self.assertFalse((out_man / "shells").exists())
            self.assertFalse((out_man / "identities").exists())

            # B. Late-sorted artifact symlink must abort in preflight BEFORE earlier artifacts are written
            out_late = root / "out_late_sym"
            out_late.mkdir()
            late_data = copy.deepcopy(sample)
            late_data["clients"][0]["output_path"] = "aaa/first.md"
            late_data["clients"][1]["output_path"] = "zzz/escape.json"
            (out_late / "zzz").mkdir()
            (out_late / "zzz" / "escape.json").symlink_to(sentinel)
            with self.assertRaises(cc_mod.PathTraversalError):
                cc_mod.compile_constitution(late_data, out_dir=out_late, dry_run=False)
            self.assertEqual(sentinel.read_bytes(), b"DO_NOT_TOUCH")
            self.assertFalse((out_late / "aaa").exists())
            self.assertFalse((out_late / "manifest.json").exists())

    def test_01b_duplicate_json_keys_and_corrupt_or_bad_meta_manifest(self) -> None:
        sample = cc_mod.default_sample_constitution()
        with tempfile.TemporaryDirectory(prefix="vesper_v12_qa01_json_") as tmp:
            root = Path(tmp).resolve()

            # Duplicate key in source JSON must be rejected before any writes
            dup_src = root / "dup_constitution.json"
            body = json.dumps(sample)
            dup_src.write_text('{"clients":[],' + body[1:], encoding="utf-8")
            out_dup = root / "out_dup"
            with self.assertRaises(cc_mod.SchemaValidationError):
                cc_mod.compile_constitution(dup_src, out_dir=out_dup, dry_run=False)
            self.assertFalse(out_dup.exists())

            # Compile a valid sandbox first, then test invalid UTF-8 and bad metadata manifest
            out_ok = root / "out_ok"
            cc_mod.compile_constitution(sample, out_dir=out_ok, dry_run=False)
            manifest_path = out_ok / "manifest.json"
            orig_manifest = manifest_path.read_bytes()

            # Invalid UTF-8 bytes in manifest must be reported as drift (never leak UnicodeDecodeError)
            manifest_path.write_bytes(b"\xff\xfe\x80\x81")
            v_utf8 = cc_mod.verify_compiled_dir(out_ok)
            self.assertFalse(v_utf8.ok)
            self.assertTrue(any(d.code == "MODIFIED" for d in v_utf8.drifts))

            # Invalid metadata types (non-slug constitution_id / empty compiler_version) must fail verify
            bad_meta = json.loads(orig_manifest.decode("utf-8"))
            bad_meta["constitution_id"] = "INVALID SLUG!"
            manifest_path.write_text(json.dumps(bad_meta), encoding="utf-8")
            v_meta = cc_mod.verify_compiled_dir(out_ok)
            self.assertFalse(v_meta.ok)
            self.assertTrue(any(d.code == "MODIFIED" for d in v_meta.drifts))

            # Case-folded and parent/child output collisions fail preflight
            for first, second in (("slot", "slot/card.md"), ("Slot.md", "slot.md")):
                bad_col = copy.deepcopy(sample)
                bad_col["clients"][0]["output_path"] = first
                bad_col["identities"][0]["output_path"] = second
                with self.assertRaises(cc_mod.SchemaValidationError):
                    cc_mod.compile_constitution(bad_col, dry_run=True)

    # -------------------------------------------------------------------------
    # Patch 02: fast_scan_cache root scoping, self-DB exclusion, 8-way WAL open
    # -------------------------------------------------------------------------

    def test_02_cross_root_isolation_self_db_exclusion_and_8way_concurrent_wal_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_v12_qa02_") as tmp:
            root = Path(tmp).resolve()
            dir_a = root / "root_a"
            dir_b = root / "root_b"
            dir_a.mkdir()
            dir_b.mkdir()

            # Identical filename, identical bytes, identical mtime_ns across two different roots
            fa = dir_a / "same.txt"
            fb = dir_b / "same.txt"
            fa.write_bytes(b"identical-payload")
            fb.write_bytes(b"identical-payload")
            st_a = fa.stat()
            os.utime(fb, ns=(st_a.st_atime_ns, st_a.st_mtime_ns))

            def _path_sensitive_analyzer(p: Path, raw: bytes) -> Dict[str, Any]:
                return {"parent": p.parent.name, "size": len(raw)}

            shared_db = root / "shared_cache.sqlite"
            with fsc_mod.FastScanCache(shared_db) as cache:
                ra = cache.scan_directory(dir_a, rules_fingerprint="v1", analyzer=_path_sensitive_analyzer)
                rb = cache.scan_directory(dir_b, rules_fingerprint="v1", analyzer=_path_sensitive_analyzer)
                self.assertEqual(ra.results["same.txt"]["parent"], "root_a")
                self.assertEqual(rb.results["same.txt"]["parent"], "root_b")
                self.assertEqual(rb.cache_hits, 0)
                self.assertEqual(rb.cache_misses, 1)

            # Cache DB created INSIDE scan root must exclude DB and WAL/SHM sidecars from results
            in_root_db = dir_a / "local_cache.sqlite"
            with fsc_mod.FastScanCache(in_root_db) as cache_in:
                rin = cache_in.scan_directory(dir_a, rules_fingerprint="v1", analyzer=_path_sensitive_analyzer)
                self.assertEqual(sorted(rin.results.keys()), ["same.txt"])
                self.assertEqual(rin.total_files, 1)

            # 8-way concurrent first WAL open on brand-new DB must succeed with 0 OperationalError
            concurrent_db = root / "concurrent_first_wal.sqlite"
            barrier = Barrier(8)

            def _open_worker(_idx: int) -> str:
                barrier.wait(timeout=10.0)
                with fsc_mod.FastScanCache(concurrent_db) as c:
                    return c.journal_mode()

            with ThreadPoolExecutor(max_workers=8) as pool:
                modes = list(pool.map(_open_worker, range(8)))
            self.assertEqual(modes, ["wal"] * 8)

    # -------------------------------------------------------------------------
    # Patch 03: transactional audit/retry, 64B pointer omission, sensor attribution
    # -------------------------------------------------------------------------

    def test_03_transactional_audit_retry_64b_pointer_and_sensor_attribution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_v12_qa03_") as tmp:
            root = Path(tmp).resolve()
            db_path = root / "brain.db"

            # A. One-shot signal must NOT be lost if brain.db audit write is rejected (stale lease_epoch)
            fired = {"done": False}

            def _one_shot(_ts: float) -> List[Any]:
                if fired["done"]:
                    return []
                fired["done"] = True
                return [
                    ek_mod.SensorEvent(
                        sensor_id="s_once",
                        kind="alert",
                        severity="high",
                        summary="One-shot critical discrepancy",
                        pointer_ref="file://check.json",
                        fingerprint="fp_once_01",
                    )
                ]

            with ek_mod.EventKernel(db_path) as kernel:
                # Seed a higher lease_epoch=2 on subject_id='event_kernel' so default epoch=1 append fails
                brain_db.append_event(
                    kernel.conn,
                    tenant="local",
                    lane="infra_ops",
                    subject_id="event_kernel",
                    kind="LEASE_BUMP",
                    dedup_key="dedup_bump_epoch2",
                    payload_ref="lease://2",
                    lease_epoch=2,
                    created_at=100.0,
                )
                kernel.register_sensor("s_once", callback=_one_shot, cooldown_sec=60.0)

                # First tick must raise ValueError on rejected audit and roll back flush/cooldown
                with self.assertRaises(ValueError):
                    kernel.tick(now=200.0)

                pending_after_fail = kernel.conn.execute(
                    "SELECT COUNT(*) FROM event_kernel_batch WHERE flushed_at IS NULL"
                ).fetchone()[0]
                self.assertEqual(int(pending_after_fail), 1)

                # Clear stale-lease blocker -> next tick must deliver the preserved one-shot signal
                kernel.conn.execute("DELETE FROM events WHERE subject_id = 'event_kernel'")
                res_retry = kernel.tick(now=205.0)
                self.assertTrue(res_retry.should_wake)
                self.assertEqual(res_retry.woken_count, 1)
                self.assertIsNotNone(res_retry.batch_id)

                # Verify persisted batch_id is queryable in event_kernel_batch
                persisted_rows = kernel.conn.execute(
                    "SELECT batch_id FROM event_kernel_batch WHERE batch_id = ?",
                    (res_retry.batch_id,),
                ).fetchall()
                self.assertEqual(len(persisted_rows), 1)

            # B. 64B extreme budget must omit truncated `brain://` pointer rather than emitting broken URI
            items = [
                {
                    "sensor_id": f"s{i}",
                    "severity": "critical",
                    "summary": "中文警报" * 30,
                    "pointer_ref": "file://long",
                }
                for i in range(100)
            ]
            txt64, nbytes64, trunc64 = ek_mod.build_bounded_wake_payload(
                items, batch_id="wk_" + "x" * 60, max_bytes=64
            )
            self.assertTrue(trunc64)
            self.assertLessEqual(nbytes64, 64)
            parsed64 = json.loads(txt64)
            self.assertNotIn("ptr", parsed64)
            self.assertEqual(parsed64["n"], 100)

            # C. Dict event carrying spoofed `sensor_id` must still be attributed to registered sensor & obey cooldown
            db_attr = root / "brain_attr.db"
            polls = {"n": 0}

            def _spoofing_dict_cb(ts: float) -> List[Dict[str, Any]]:
                polls["n"] += 1
                return [
                    {
                        "sensor_id": "spoofed_other_sensor",
                        "kind": "alert",
                        "severity": "high",
                        "summary": f"Spoof attempt {int(ts)}",
                        "fingerprint": f"fp_spoof_{int(ts)}",
                    }
                ]

            with ek_mod.EventKernel(db_attr) as kernel_attr:
                kernel_attr.register_sensor("real_sensor", callback=_spoofing_dict_cb, cooldown_sec=60.0)
                t1 = kernel_attr.tick(now=1000.0)
                self.assertTrue(t1.should_wake)
                self.assertEqual(json.loads(t1.wake_payload)["e"][0]["s"], "real_sensor")
                t2 = kernel_attr.tick(now=1020.0)
                self.assertFalse(t2.should_wake)
                self.assertEqual(t2.sensors_in_cooldown, 1)
                self.assertEqual(polls["n"], 1)

    # -------------------------------------------------------------------------
    # Patch 04: command-hook 1 MiB stdout limit under 2 MiB output
    # -------------------------------------------------------------------------

    def test_04_command_hook_2mib_stdout_capped_at_1mib_without_sqlite_bloat(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_v12_qa04_") as tmp:
            db_path = Path(tmp).resolve() / "brain.db"
            # Child emits > 2 MiB JSON payload on stdout
            emitter_code = (
                "import json, sys; "
                "sys.stdout.write(json.dumps([{'kind':'blob','severity':'high','summary':'A'*(2*1024*1024)}])); "
                "sys.stdout.flush()"
            )
            with ek_mod.EventKernel(db_path) as kernel:
                kernel.register_sensor(
                    "noisy_cmd",
                    command=[sys.executable, "-B", "-c", emitter_code],
                    timeout_sec=10.0,
                )
                res = kernel.tick(now=2000.0)
                self.assertTrue(res.should_wake)
                self.assertLessEqual(res.wake_payload_bytes, 500)
                row = kernel.conn.execute(
                    "SELECT summary FROM event_kernel_batch ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
                self.assertIsNotNone(row)
                summary_text = str(row["summary"])
                self.assertIn(str(ek_mod.MAX_HOOK_STDOUT_BYTES), summary_text)
                self.assertLess(len(summary_text.encode("utf-8")), 256)

    # -------------------------------------------------------------------------
    # Patch 05 + 03/04 CLI validation: missing sensor_id, bad budgets, min-speedup
    # -------------------------------------------------------------------------

    def test_05_cli_and_api_input_validation_returns_strict_json(self) -> None:
        # Direct API: non-int / bool / non-finite max_bytes rejected cleanly
        for bad_budget in (True, False, 128.5, "500", float("nan"), float("inf"), 63):
            with self.assertRaises(ValueError):
                ek_mod.build_bounded_wake_payload([], batch_id="wk_1", max_bytes=bad_budget)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory(prefix="vesper_v12_qa05_") as tmp:
            root = Path(tmp).resolve()
            state_dir = root / "state"

            # Hook config missing `sensor_id` must return clean JSON error without Traceback
            bad_hooks = root / "bad_hooks.json"
            bad_hooks.write_text(
                json.dumps([{"command": [sys.executable, "-B", "-c", "print('[]')"]}]),
                encoding="utf-8",
            )
            p_hook = _run_vesper(
                ["--state-dir", str(state_dir), "event-tick", "--hooks", str(bad_hooks), "--json"],
                tmp_dir=root,
            )
            self.assertNotEqual(p_hook.returncode, 0)
            self.assertNotIn("Traceback", p_hook.stderr)
            hook_err = json.loads(p_hook.stdout)
            self.assertFalse(hook_err["ok"])
            self.assertIn("sensor_id", hook_err["error"])

            # `scan-cache-bench` rejecting negative and non-finite `--min-speedup` with strict JSON
            for bad_val in ("-1", "nan", "inf", "-inf"):
                p_bench = _run_vesper(
                    ["scan-cache-bench", "--files", "10", "--rounds", "1", "--min-speedup", bad_val, "--json"],
                    tmp_dir=root,
                )
                self.assertNotEqual(p_bench.returncode, 0, msg=f"min-speedup={bad_val}")
                self.assertNotIn("Traceback", p_bench.stderr)
                parsed = json.loads(p_bench.stdout, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
                self.assertFalse(parsed["ok"])


if __name__ == "__main__":
    unittest.main()
