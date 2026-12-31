"""Regression tests for the v1.4.0 independent red-team QA fixes (active core: evolution guard & tombstone)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from tests._loader import load_vesper_module

eg_mod = load_vesper_module("vesper_evolution_guard_v14qa", "03_guards/evolution_guard.py")
uj_mod = load_vesper_module("vesper_undo_journal_v14qa", "03_guards/undo_journal.py")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vesper-v14qa-")).resolve()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _mk(self, name: str, files: dict) -> Path:
        d = self.tmp / name
        d.mkdir(parents=True, exist_ok=True)
        for fname, src in files.items():
            (d / fname).write_text(src, encoding="utf-8")
        return d


class TestEvolutionGuardV14QaFixes(_Base):
    KEY = "v14qa-hmac-" + "k" * 20

    def test_case_variant_and_symlink_alias_of_frozen_path_escalate(self) -> None:
        sha = "d" * 64
        for variant in ("03_guards/Redline_Guard.py", "00_CONSTITUTION/REDLINES.json", "03_GUARDS/evolution_guard.py"):
            self.assertEqual(eg_mod.check_diff_paths({variant: sha})["decision"], "RED_ESCALATE", variant)
        guards = self._mk("repo/03_guards", {"redline_guard.py": "# frozen\n"})
        os.symlink("redline_guard.py", str(guards / "alias_guard.py"))
        os.symlink("03_guards", str(self.tmp / "repo" / "guards_alias"))
        for alias in ("03_guards/alias_guard.py", "guards_alias/redline_guard.py"):
            res = eg_mod.check_diff_paths({alias: sha}, repo_root=self.tmp / "repo")
            self.assertEqual(res["decision"], "RED_ESCALATE", alias)

    def test_grant_action_must_be_modify_frozen_path(self) -> None:
        tgt = "00_constitution/redlines.json"
        empty_sha = _sha(b"")
        db = self.tmp / "nonce.sqlite"
        for i, action in enumerate(("delete_protected_rule", "read_only_audit")):
            env = eg_mod.sign_frozen_unlock_envelope(
                envelope_id="g6", target_path=tgt, new_sha256=empty_sha, hmac_key=self.KEY,
                nonce=f"n{i}", issued_at=1000.0, expires_at=2000.0, action=action,
            )
            res = eg_mod.check_diff_paths({tgt: empty_sha}, unlock_envelope=env, nonce_db_path=db, hmac_key=self.KEY, now=1500.0)
            self.assertEqual(res["reason_code"], "UNLOCK_TARGET_MISMATCH")
        ok_env = eg_mod.sign_frozen_unlock_envelope(
            envelope_id="ok", target_path="00_constitution/REDLINES.json", new_sha256=empty_sha, hmac_key=self.KEY,
            nonce="n-ok", issued_at=1000.0, expires_at=2000.0,
        )
        res = eg_mod.check_diff_paths({tgt: empty_sha}, unlock_envelope=ok_env, nonce_db_path=db, hmac_key=self.KEY, now=1500.0)
        self.assertEqual(res["decision"], "ALLOW_UNLOCKED")

    def test_breaker_case_variant_and_digest_sanitization(self) -> None:
        with eg_mod.EvolutionCircuitBreaker(":memory:") as cb:
            cb.record_failure(["05_engines/Demo.py"], "refactor", now=1000.0)
            st = cb.record_failure(["05_engines/demo.py"], "refactor", now=1001.0)
        self.assertEqual(st["state"], "CIRCUIT_OPEN")
        sentinel = "v14qa-sensitive-" + "7" * 6
        dig = eg_mod.generate_morning_digest(
            red_escalations=[{"id": "R1", "priority": "high", "summary": "\u5f85\u8865\u5145 \u2026\u2026", "token": sentinel}],
            now=1.0,
        )
        self.assertNotIn(sentinel, json.dumps(dig, ensure_ascii=False))
        self.assertEqual(sorted(dig["priority_escalation"].keys()), ["id", "priority", "summary"])
        for line in dig["lines"]:
            self.assertIsNone(eg_mod._HALF_BAKED_RE.search(line), line)
        self.assertTrue(dig["decision_card_compatible"])


class TestTombstoneV14QaFixes(_Base):
    def test_restore_refuses_symlinked_parent(self) -> None:
        root = self._mk("ephem", {})
        sub = self._mk("ephem/sub", {"f.txt": "payload"})
        outside = self._mk("outside", {})
        journal = uj_mod.UndoJournal(self.tmp / "journal")
        tid = journal.tombstone_remove(sub / "f.txt", ephemeral_roots=[root])["tombstone_id"]
        sub.rmdir()
        os.symlink(str(outside), str(sub))
        with self.assertRaises(uj_mod.TombstoneError) as ctx:
            journal.tombstone_restore(tid)
        self.assertEqual(ctx.exception.error_code, "SYMLINK_REFUSED")
        self.assertFalse((outside / "f.txt").exists())

    def test_prune_rejects_tampered_expiry_and_non_finite_now(self) -> None:
        root = self._mk("ephem", {"a.txt": "a"})
        journal = uj_mod.UndoJournal(self.tmp / "journal")
        rec = journal.tombstone_remove(root / "a.txt", ephemeral_roots=[root], now=1_000_000.0)
        with self.assertRaises(uj_mod.TombstoneError) as ctx:
            journal.tombstone_prune(now=float("nan"))
        self.assertEqual(ctx.exception.error_code, "INVALID_NOW")
        with open(journal.tombstone_ledger_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({**rec, "expires_at": "0"}) + "\n")
        with self.assertRaises(uj_mod.TombstoneError) as ctx:
            journal.tombstone_prune(now=1_000_000.0 + 86400)
        self.assertEqual(ctx.exception.error_code, "TOMBSTONE_INTEGRITY_ERROR")
        self.assertTrue((journal.journal_dir / rec["vault_rel"]).exists())


if __name__ == "__main__":
    unittest.main()
