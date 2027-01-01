"""Unit and adversarial tests for `03_guards/evolution_guard.py` and `01_contracts/council.schema.json`."""

from __future__ import annotations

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

eg_mod = load_vesper_module("vesper_evolution_guard", "03_guards/evolution_guard.py")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class TestEvolutionGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper-evolve-test-")).resolve()
        self.db_path = self._tmp / "evolution.sqlite"
        self.hmac_secret = "unit-test-offline-hmac-secret-v14"

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _valid_receipt(self, **overrides: object) -> dict:
        base = {
            "schema_version": "1.4.0",
            "receipt_id": "rcpt_001",
            "metadata_source": "host_injected",
            "upgrade_tier": "minor",
            "source_sha256": _sha("source-v1"),
            "author_vendor": "openai/gpt-5",
            "reviewer_vendor": "anthropic/claude-opus-4",
            "author_answer_sha256": _sha("author-answer"),
            "reviewer_answer_sha256": _sha("reviewer-answer"),
            "blind_round": 1,
        }
        base.update(overrides)
        return base

    def test_council_schema_contract(self) -> None:
        schema_path = REPO_ROOT / "python" / "01_contracts" / "council.schema.json"
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        defs = set(doc["$defs"].keys())
        self.assertTrue({"CouncilReceipt", "EvolutionGateVerdict", "MorningDigest", "TournamentVerdict"} <= defs)

    def test_brake1_heterogeneous_receipt_gate_and_adversarial_denials(self) -> None:
        ok = eg_mod.verify_council_receipt(
            self._valid_receipt(),
            expected_source_sha256=_sha("source-v1"),
        )
        self.assertTrue(ok["allowed"])
        self.assertEqual(ok["decision"], "ALLOW")
        self.assertEqual(ok["details"]["author_family"], "openai")
        self.assertEqual(ok["details"]["reviewer_family"], "anthropic")

        # Alias collapse must DENY across all major vendor families
        alias_pairs = [
            ("gpt-5", "codex"),
            ("openai/o3-mini", "chatgpt-4o"),
            ("claude-sonnet-4", "anthropic"),
            ("gemini-2.5-pro", "google"),
            ("grok-3", "xai"),
        ]
        for v1, v2 in alias_pairs:
            res = eg_mod.verify_council_receipt(
                self._valid_receipt(author_vendor=v1, reviewer_vendor=v2)
            )
            self.assertEqual(res["decision"], "DENY", msg=(v1, v2))
            self.assertEqual(res["reason_code"], "SAME_VENDOR_FAMILY_DENIED")

        # Self-declared prose metadata rejected
        self.assertEqual(
            eg_mod.verify_council_receipt(self._valid_receipt(metadata_source="self_declared"))["reason_code"],
            "UNTRUSTED_VENDOR_METADATA",
        )
        self.assertEqual(
            eg_mod.verify_council_receipt(self._valid_receipt(author_vendor="totally custom model"))["reason_code"],
            "UNKNOWN_AUTHOR_VENDOR",
        )
        self.assertEqual(
            eg_mod.verify_council_receipt(self._valid_receipt(blind_round=0))["reason_code"],
            "BLIND_ROUND_REQUIRED",
        )
        dup_ans = _sha("same-answer")
        self.assertEqual(
            eg_mod.verify_council_receipt(
                self._valid_receipt(author_answer_sha256=dup_ans, reviewer_answer_sha256=dup_ans)
            )["reason_code"],
            "DUPLICATE_ANSWER_HASH",
        )
        self.assertEqual(
            eg_mod.verify_council_receipt(
                self._valid_receipt(), expected_source_sha256=_sha("wrong-source")
            )["reason_code"],
            "SOURCE_SHA256_MISMATCH",
        )
        self.assertEqual(
            eg_mod.verify_council_receipt(self._valid_receipt(), min_vendor_families=3)["reason_code"],
            "INSUFFICIENT_VENDOR_DIVERSITY",
        )

    def test_brake2_frozen_hot_path_lock_and_single_use_nonce_replay(self) -> None:
        # Non-frozen file passes cleanly
        ok_non_frozen = eg_mod.check_diff_paths({"05_engines/new_tool.py": _sha("v1")})
        self.assertEqual(ok_non_frozen["decision"], "ALLOW")

        # Every frozen hot path returns RED_ESCALATE without unlock envelope
        new_sha = _sha("proposed-1-byte-change")
        for frozen_path in sorted(eg_mod.FROZEN_HOT_PATHS):
            res = eg_mod.check_diff_paths({frozen_path: new_sha})
            self.assertEqual(res["decision"], "RED_ESCALATE", msg=frozen_path)
            self.assertEqual(res["reason_code"], "FROZEN_HOT_PATH_LOCKED")

        # Signed single-use envelope unlocks EXACT target + EXACT SHA-256 ONCE
        target = "03_guards/redline_guard.py"
        env = eg_mod.sign_frozen_unlock_envelope(
            envelope_id="env_unlock_01",
            target_path=target,
            new_sha256=new_sha,
            hmac_key=self.hmac_secret,
            nonce="nonce-unique-001",
            issued_at=1000.0,
            expires_at=1600.0,
        )
        # Tampered 1-byte SHA fails closed BEFORE consuming nonce
        bad_sha = eg_mod.check_diff_paths(
            {target: _sha("different-content")},
            unlock_envelope=env,
            nonce_db_path=self.db_path,
            hmac_key=self.hmac_secret,
            now=1200.0,
        )
        self.assertEqual(bad_sha["decision"], "RED_ESCALATE")
        self.assertEqual(bad_sha["reason_code"], "UNLOCK_SHA256_MISMATCH")

        # Expired fails closed
        expired = eg_mod.check_diff_paths(
            {target: new_sha},
            unlock_envelope=env,
            nonce_db_path=self.db_path,
            hmac_key=self.hmac_secret,
            now=2000.0,
        )
        self.assertEqual(expired["decision"], "RED_ESCALATE")
        self.assertEqual(expired["reason_code"], "UNLOCK_ENVELOPE_EXPIRED")

        # Wrong secret fails closed
        wrong_sig = eg_mod.check_diff_paths(
            {target: new_sha},
            unlock_envelope=env,
            nonce_db_path=self.db_path,
            hmac_key="wrong-secret",
            now=1200.0,
        )
        self.assertEqual(wrong_sig["decision"], "RED_ESCALATE")
        self.assertEqual(wrong_sig["reason_code"], "UNLOCK_SIGNATURE_INVALID")

        # Valid 1st use succeeds
        unlocked = eg_mod.check_diff_paths(
            {target: new_sha},
            unlock_envelope=env,
            nonce_db_path=self.db_path,
            hmac_key=self.hmac_secret,
            now=1200.0,
        )
        self.assertEqual(unlocked["decision"], "ALLOW_UNLOCKED")
        self.assertTrue(unlocked["allowed"])

        # Replaying the consumed nonce fails closed!
        replay = eg_mod.check_diff_paths(
            {target: new_sha},
            unlock_envelope=env,
            nonce_db_path=self.db_path,
            hmac_key=self.hmac_secret,
            now=1201.0,
        )
        self.assertEqual(replay["decision"], "RED_ESCALATE")
        self.assertEqual(replay["reason_code"], "NONCE_REPLAY_DENIED")

    def test_brake3_sqlite_anti_loop_circuit_breaker_canonical_fingerprint(self) -> None:
        with eg_mod.EvolutionCircuitBreaker(self.db_path) as cb:
            # 1st failure with path order [b, a]
            s1 = cb.record_failure(
                ["./05_engines/b.py", "05_engines/a.py"],
                "Schema Fix",
                reason="task_001_failed",
                cooldown_seconds=600.0,
                now=1000.0,
            )
            self.assertEqual(s1["state"], "CLOSED")
            self.assertEqual(s1["consecutive_failures"], 1)

            # 2nd failure with REORDERED paths (simulating renamed task_002) hits SAME fingerprint and opens circuit!
            s2 = cb.record_failure(
                ["05_engines/a.py", "05_engines/b.py"],
                "schema_fix",
                reason="task_002_renamed_retry",
                cooldown_seconds=600.0,
                now=1005.0,
            )
            self.assertEqual(s1["fingerprint"], s2["fingerprint"])
            self.assertEqual(s2["state"], "CIRCUIT_OPEN")
            self.assertFalse(s2["allowed"])
            self.assertGreater(s2["remaining_cooldown_sec"], 0.0)

            # Cannot silently reset during cooldown without force_reset
            still_open = cb.record_success(
                ["05_engines/a.py", "05_engines/b.py"],
                "schema_fix",
                now=1100.0,
            )
            self.assertEqual(still_open["state"], "CIRCUIT_OPEN")

            # After cooldown elapses -> HALF_OPEN -> success closes it
            half = cb.check_status(["05_engines/a.py", "05_engines/b.py"], "schema_fix", now=1700.0)
            self.assertEqual(half["state"], "HALF_OPEN")
            closed = cb.record_success(["05_engines/a.py", "05_engines/b.py"], "schema_fix", now=1701.0)
            self.assertEqual(closed["state"], "CLOSED")
            self.assertEqual(closed["consecutive_failures"], 0)

        self.assertEqual(stat.S_IMODE(os.lstat(self.db_path).st_mode), 0o600)

    def test_brake4_morning_digest_3_lines_default_hold_and_cli(self) -> None:
        digest = eg_mod.generate_morning_digest(
            crystallized_count=4,
            tournament_wins=2,
            estimated_tokens_saved=18500,
            estimated_seconds_saved=42.5,
            silenced_failures=7,
            circuit_broken_count=1,
            red_escalations=[
                {"id": "RED-LOW", "priority": 1, "summary": "Minor review"},
                {"id": "RED-TOP", "priority": 10, "summary": "Touch redline_guard.py\nTODO..."},
            ],
            now=1800000000.0,
        )
        self.assertEqual(digest["default_action"], "HOLD / NO-AUTO-MERGE")
        self.assertEqual(len(digest["lines"]), 3)
        self.assertTrue(digest["decision_card_compatible"])
        self.assertIn("RED-TOP", digest["lines"][2])
        self.assertNotIn("TODO", digest["markdown"])
        self.assertNotIn("...", digest["markdown"])

        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "evolve",
                "digest",
                "--crystallized",
                "3",
                "--wins",
                "1",
                "--silenced",
                "2",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        cli_out = json.loads(proc.stdout)
        self.assertEqual(len(cli_out["lines"]), 3)
        self.assertEqual(cli_out["default_action"], "HOLD / NO-AUTO-MERGE")


if __name__ == "__main__":
    unittest.main()
