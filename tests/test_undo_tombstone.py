"""Unit and adversarial tests for the 30-day same-volume tombstone mode in `03_guards/undo_journal.py`."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

undo_mod = load_vesper_module("vesper_undo_journal", "03_guards/undo_journal.py")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestUndoTombstoneMode(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper-tombstone-test-")).resolve()
        self.journal_dir = self._tmp / "journal"
        self.ephemeral_root = self._tmp / "derived_cache"
        self.outside_dir = self._tmp / "outside_work"
        self.ephemeral_root.mkdir()
        self.outside_dir.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_lock1_default_deny_allowlist(self) -> None:
        f_inside = self.ephemeral_root / "temp.txt"
        f_inside.write_bytes(b"derived")
        f_outside = self.outside_dir / "doc.txt"
        f_outside.write_bytes(b"important")

        # No ephemeral_roots configured -> denied even for derived file
        j_no_roots = undo_mod.UndoJournal(self.journal_dir)
        with self.assertRaises(undo_mod.TombstoneError) as ctx1:
            j_no_roots.tombstone_remove(f_inside)
        self.assertEqual(ctx1.exception.error_code, "OUTSIDE_EPHEMERAL_ROOT")
        self.assertTrue(f_inside.is_file())

        # Outside configured ephemeral_root -> denied
        j_with_root = undo_mod.UndoJournal(self.journal_dir, ephemeral_roots=[self.ephemeral_root])
        with self.assertRaises(undo_mod.TombstoneError) as ctx2:
            j_with_root.tombstone_remove(f_outside)
        self.assertEqual(ctx2.exception.error_code, "OUTSIDE_EPHEMERAL_ROOT")
        self.assertTrue(f_outside.is_file())

    def test_lock2_hard_deny_sovereign_data_guard(self) -> None:
        j = undo_mod.UndoJournal(self.journal_dir, ephemeral_roots=[self.ephemeral_root])

        # 2a. Ancestor `.vesper-keep` blocks nested file
        kept_dir = self.ephemeral_root / "protected_tree"
        nested_dir = kept_dir / "deep" / "sub"
        nested_dir.mkdir(parents=True)
        (kept_dir / ".vesper-keep").write_text("", encoding="utf-8")
        kept_file = nested_dir / "cache.txt"
        kept_file.write_bytes(b"must-stay")
        with self.assertRaises(undo_mod.TombstoneError) as ctx_keep:
            j.tombstone_remove(kept_file)
        self.assertEqual(ctx_keep.exception.error_code, "SOVEREIGN_DATA_DENIED")
        self.assertTrue(kept_file.is_file())

        # 2b. Sensitive DB/ledger/secret extensions denied even inside allowlisted root
        sensitive_names = [
            "analytics.duckdb",
            "analytics.duckdb.wal",
            "state.db",
            "brain.sqlite",
            "brain.sqlite3",
            ".env",
            ".env.local",
            "signing.key",
            "cert.pem",
        ]
        for fname in sensitive_names:
            sf = self.ephemeral_root / fname
            sf.write_bytes(b"sovereign-bytes")
            with self.assertRaises(undo_mod.TombstoneError, msg=fname) as ctx_ext:
                j.tombstone_remove(sf)
            self.assertEqual(ctx_ext.exception.error_code, "SOVEREIGN_DATA_DENIED")
            self.assertTrue(sf.is_file())

        # 2c. Protected raw-data directory names denied
        raw_dir = self.ephemeral_root / "raw_data"
        raw_dir.mkdir()
        raw_f = raw_dir / "export.csv"
        raw_f.write_bytes(b"a,b\n1,2\n")
        with self.assertRaises(undo_mod.TombstoneError) as ctx_raw:
            j.tombstone_remove(raw_f)
        self.assertEqual(ctx_raw.exception.error_code, "SOVEREIGN_DATA_DENIED")
        self.assertTrue(raw_f.is_file())

    def test_lock3_same_volume_st_dev_enforcement(self) -> None:
        class CrossVolumeJournal(undo_mod.UndoJournal):
            def _device_id_for_path(self, path: Path) -> int:
                return 1001 if str(path).startswith(str(self.tombstones_dir)) else 2002

        target = self.ephemeral_root / "artifact.tmp"
        target.write_bytes(b"cross-vol-data")
        j = CrossVolumeJournal(self.journal_dir, ephemeral_roots=[self.ephemeral_root])
        with self.assertRaises(undo_mod.TombstoneError) as ctx:
            j.tombstone_remove(target)
        self.assertEqual(ctx.exception.error_code, "CROSS_VOLUME_DENIED")
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_bytes(), b"cross-vol-data")

    def test_lock4_symlink_and_traversal_refusal(self) -> None:
        j = undo_mod.UndoJournal(self.journal_dir, ephemeral_roots=[self.ephemeral_root])

        real_file = self.ephemeral_root / "real.tmp"
        real_file.write_bytes(b"real-bytes")
        sym_file = self.ephemeral_root / "sym.tmp"
        os.symlink(str(real_file), str(sym_file))

        with self.assertRaises(undo_mod.TombstoneError) as ctx_sym:
            j.tombstone_remove(sym_file)
        self.assertEqual(ctx_sym.exception.error_code, "SYMLINK_REFUSED")

        # Symlinked intermediate directory inside ephemeral root
        real_sub = self.ephemeral_root / "real_sub"
        real_sub.mkdir()
        inner = real_sub / "item.tmp"
        inner.write_bytes(b"inner")
        sym_sub = self.ephemeral_root / "sym_sub"
        os.symlink(str(real_sub), str(sym_sub))
        with self.assertRaises(undo_mod.TombstoneError) as ctx_dir:
            j.tombstone_remove(sym_sub / "item.tmp")
        self.assertEqual(ctx_dir.exception.error_code, "SYMLINK_REFUSED")

        # Parent traversal `..`
        with self.assertRaises(undo_mod.TombstoneError) as ctx_dot:
            j.tombstone_remove(self.ephemeral_root / ".." / "outside_work" / "x.tmp")
        self.assertEqual(ctx_dot.exception.error_code, "PATH_ESCAPE")

    def test_lock5_and_lock6_write_ahead_ttl_collision_guard_and_prune(self) -> None:
        j = undo_mod.UndoJournal(self.journal_dir, ephemeral_roots=[self.ephemeral_root])
        target = self.ephemeral_root / "build_cache.bin"
        orig_bytes = b"original-derived-payload-v1"
        orig_sha = _sha256(orig_bytes)
        target.write_bytes(orig_bytes)

        # Minimum 30-day TTL enforced
        with self.assertRaises(undo_mod.TombstoneError) as ctx_ttl:
            j.tombstone_remove(target, ttl_days=7.0, now=1000.0)
        self.assertEqual(ctx_ttl.exception.error_code, "TTL_BELOW_MINIMUM")

        # Valid 30-day tombstone removal
        rec = j.tombstone_remove(target, reason="stale_build_cache", ttl_days=30.0, now=1000.0)
        self.assertEqual(rec["status"], "TOMBSTONED")
        self.assertEqual(rec["sha256"], orig_sha)
        self.assertEqual(rec["size_bytes"], len(orig_bytes))
        self.assertFalse(target.exists())

        # Verify write-ahead ledger recorded PENDING_MOVE before TOMBSTONED
        ledger_lines = [
            json.loads(ln)
            for ln in (self.journal_dir / "tombstones_ledger.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(ledger_lines[0]["status"], "PENDING_MOVE")
        self.assertEqual(ledger_lines[1]["status"], "TOMBSTONED")

        # Lock 6a: Newer live file with DIFFERENT SHA-256 -> REFUSE to overwrite (RESTORE_COLLISION)
        newer_bytes = b"brand-new-live-file-v2"
        newer_sha = _sha256(newer_bytes)
        target.write_bytes(newer_bytes)
        with self.assertRaises(undo_mod.TombstoneCollisionError) as ctx_col:
            j.tombstone_restore(rec["tombstone_id"], now=1010.0)
        self.assertEqual(ctx_col.exception.error_code, "RESTORE_COLLISION")
        self.assertEqual(ctx_col.exception.expected_sha256, orig_sha)
        self.assertEqual(ctx_col.exception.live_sha256, newer_sha)
        # Newer live file remains 100% untouched!
        self.assertEqual(target.read_bytes(), newer_bytes)

        # Lock 6b: Identical live file -> idempotent success without overwriting
        target.write_bytes(orig_bytes)
        idem = j.tombstone_restore(rec["tombstone_id"], now=1011.0)
        self.assertEqual(idem["status"], "ALREADY_PRESENT_IDENTICAL")
        self.assertTrue(idem["idempotent"])
        self.assertFalse(idem["restored"])

        # Clean restore when path is absent
        target.unlink()
        restored = j.tombstone_restore(rec["tombstone_id"], now=1012.0)
        self.assertEqual(restored["status"], "RESTORED")
        self.assertTrue(restored["restored"])
        self.assertEqual(restored["restored_sha256"], orig_sha)
        self.assertEqual(target.read_bytes(), orig_bytes)

        # Prune lifecycle: survives before 30 days, pruned strictly inside vault after 30 days
        rec2 = j.tombstone_remove(target, ttl_days=30.0, now=2000.0)
        self.assertEqual(len(j.tombstone_list(now=2000.0 + 10 * 86400.0)), 1)
        p_early = j.tombstone_prune(now=2000.0 + 29 * 86400.0)
        self.assertEqual(p_early["pruned_count"], 0)
        self.assertEqual(p_early["remaining_count"], 1)

        p_after = j.tombstone_prune(now=2000.0 + 31 * 86400.0)
        self.assertEqual(p_after["pruned_count"], 1)
        self.assertEqual(p_after["pruned_ids"], [rec2["tombstone_id"]])
        self.assertFalse((self.journal_dir / rec2["vault_rel"]).exists())

    def test_vesper_cli_undo_tombstone_subcommands(self) -> None:
        target = self.ephemeral_root / "cli_temp.log"
        target.write_bytes(b"cli-tombstone-payload")
        rm_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "undo",
                "tombstone-remove",
                "--journal",
                str(self.journal_dir),
                "--target",
                str(target),
                "--ephemeral-root",
                str(self.ephemeral_root),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        tid = json.loads(rm_proc.stdout)["tombstone_id"]
        self.assertFalse(target.exists())

        rest_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "undo",
                "tombstone-restore",
                "--journal",
                str(self.journal_dir),
                "--tombstone-id",
                tid,
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(json.loads(rest_proc.stdout)["restored"])
        self.assertEqual(target.read_bytes(), b"cli-tombstone-payload")


if __name__ == "__main__":
    unittest.main()
