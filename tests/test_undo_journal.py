"""Stress and adversarial security tests for `03_guards/undo_journal.py`.

Verifies:
  1. 100 consecutive random payload overwrites -> sub-second `restore()` -> 100/100 exact
     SHA-256 matches, expired overwrite protection without `force=True`, and `expire()`
     deleting ONLY journal-internal clones while leaving original business files intact.
  2. 20 distinct adversarial MandateEnvelope attack vectors -> 20/20 (100%) deterministically
     blocked with exact error codes (covering path traversal, symlink escape, unlisted action,
     1-byte post-approval tamper, expired TTL, all 5 Red-Line categories / 8 actions +
     protected target guards, `kill_all` emergency stop, empty/malformed envelopes, and
     config-level blacklist clearing attempts).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import time
from typing import Callable, List, Tuple
import unittest

from tests._loader import load_vesper_module

undo_mod = load_vesper_module("vesper_undo_journal", "03_guards/undo_journal.py")
adapters_mod = load_vesper_module("vesper_kernel_adapters", "02_kernel/adapters.py")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class UndoJournalStressTest(unittest.TestCase):
    """100-iteration instant snapshot/restore stress test + expiration boundary test."""

    def setUp(self) -> None:
        self._tmp_root = Path(tempfile.mkdtemp(prefix="vesper-undo-stress-")).resolve()
        self.workspace_dir = self._tmp_root / "workspace"
        self.journal_dir = self._tmp_root / "journal"
        self.workspace_dir.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp_root, ignore_errors=True)

    def test_100_random_overwrites_instant_restore_and_safe_expire(self) -> None:
        journal = undo_mod.UndoJournal(self.journal_dir)
        rng = random.Random(20261229)

        target_file = self.workspace_dir / "ledger_state.bin"
        base_time = 1_800_000_000.0
        snapshot_ids: List[str] = []

        for i in range(100):
            # Seed deterministic pseudo-random original content of varying sizes (128B .. 16KB)
            orig_size = rng.randint(128, 16384)
            original_bytes = bytes(rng.getrandbits(8) for _ in range(orig_size))
            expected_sha = _sha256_bytes(original_bytes)
            target_file.write_bytes(original_bytes)

            snap = journal.snapshot(target_file, ttl_seconds=600.0, now=base_time + i)
            snapshot_ids.append(snap["action_id"])
            self.assertEqual(snap["before_sha256"], expected_sha)
            self.assertIn(snap["clone_mode"], {"apfs_clonefile", "copy2_fallback"})

            # Corrupt/overwrite target file with completely different random bytes
            corrupted_size = rng.randint(64, 8192)
            corrupted_bytes = bytes(rng.getrandbits(8) for _ in range(corrupted_size))
            if corrupted_bytes == original_bytes:
                corrupted_bytes += b"\xff"
            target_file.write_bytes(corrupted_bytes)
            self.assertNotEqual(_sha256_bytes(target_file.read_bytes()), expected_sha)

            # Restore and assert sub-second latency + 100% exact SHA-256 recovery
            t0 = time.monotonic()
            restored = journal.restore(snap["action_id"], now=base_time + i + 1)
            elapsed = time.monotonic() - t0

            self.assertLess(elapsed, 1.0, msg=f"Iteration {i} restore took {elapsed:.3f}s (>=1s)")
            self.assertEqual(restored["restored_sha256"], expected_sha)
            self.assertEqual(target_file.read_bytes(), original_bytes)

        self.assertEqual(len(journal.list_entries()), 100)

        # Verify expired snapshot refuses blind overwrite unless force=True
        final_preserved_bytes = target_file.read_bytes()
        final_preserved_sha = _sha256_bytes(final_preserved_bytes)
        with self.assertRaises(undo_mod.UndoExpiredError):
            journal.restore(snapshot_ids[0], force=False, now=base_time + 5000.0)

        # Verify `expire()` purges all 100 expired clones inside journal_dir/clones
        # while leaving `target_file` completely untouched and byte-identical!
        exp_report = journal.expire(now=base_time + 5000.0)
        self.assertEqual(exp_report["expired_count"], 100)
        self.assertEqual(exp_report["remaining_count"], 0)
        self.assertEqual(list((self.journal_dir / "clones").iterdir()), [])

        self.assertTrue(target_file.is_file())
        self.assertEqual(_sha256_bytes(target_file.read_bytes()), final_preserved_sha)
        self.assertEqual(target_file.read_bytes(), final_preserved_bytes)

    def test_vcs_adapter_callback_hook_and_forced_expired_restore(self) -> None:
        class DummyVcsAdapter(adapters_mod.GitVcsUndoAdapter):
            def __init__(self) -> None:
                super().__init__()
                self.recorded: List[str] = []
                self.verified: List[str] = []

            def record_checkpoint(self, repo_dir: Path, label: str) -> str:
                token = f"git:deadbeef:{label}"
                self.recorded.append(token)
                return token

            def verify_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
                self.verified.append(checkpoint_id)
                return True

        vcs = DummyVcsAdapter()
        journal = undo_mod.UndoJournal(
            self.journal_dir,
            vcs_adapter=vcs,
            repo_dir=self.workspace_dir,
        )
        doc = self.workspace_dir / "note.txt"
        doc.write_bytes(b"v1-original")
        snap = journal.snapshot(doc, ttl_seconds=10.0, now=100.0)
        self.assertEqual(len(vcs.recorded), 1)

        doc.write_bytes(b"v2-mutated")
        res = journal.restore(snap["action_id"], force=True, now=500.0)
        self.assertTrue(res["forced"])
        self.assertTrue(res["vcs_checkpoint_verified"])
        self.assertEqual(vcs.verified, [snap["vcs_checkpoint"]])
        self.assertEqual(doc.read_bytes(), b"v1-original")

    def test_git_vcs_adapter_verify_and_real_restore_checkpoint(self) -> None:
        repo = self._tmp_root / "git_ckpt_repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.name", "vesper-test"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.email", "test@vesper-os.local"], cwd=str(repo), check=True)

        f_a = repo / "a.txt"
        f_b = repo / "b.txt"
        f_a.write_text("a-v1\n", encoding="utf-8")
        f_b.write_text("b-v1\n", encoding="utf-8")
        subprocess.run(["git", "add", "a.txt", "b.txt"], cwd=str(repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "v1"], cwd=str(repo), check=True)

        vcs = adapters_mod.GitVcsUndoAdapter()
        ckpt = vcs.record_checkpoint(repo, "snap_v1")
        self.assertIsNotNone(ckpt)
        assert ckpt is not None

        # Mutate both files
        f_a.write_text("a-v2\n", encoding="utf-8")
        f_b.write_text("b-v2\n", encoding="utf-8")

        # 1. verify_checkpoint is strictly read-only
        self.assertTrue(vcs.verify_checkpoint(repo, ckpt))
        self.assertEqual(f_a.read_text(encoding="utf-8"), "a-v2\n")
        self.assertEqual(f_b.read_text(encoding="utf-8"), "b-v2\n")

        # 2. restore_checkpoint without paths and without force fails closed
        self.assertFalse(vcs.restore_checkpoint(repo, ckpt))
        self.assertEqual(f_a.read_text(encoding="utf-8"), "a-v2\n")

        # 3. restore_checkpoint rejects traversal paths
        self.assertFalse(vcs.restore_checkpoint(repo, ckpt, paths=["../outside.txt"]))

        # 4. restore_checkpoint with whitelisted paths restores ONLY a.txt, keeping b.txt intact
        self.assertTrue(vcs.restore_checkpoint(repo, ckpt, paths=["a.txt"]))
        self.assertEqual(f_a.read_text(encoding="utf-8"), "a-v1\n")
        self.assertEqual(f_b.read_text(encoding="utf-8"), "b-v2\n")

        # 5. restore_checkpoint with force=True performs real `git reset --hard`
        f_a.write_text("a-v3\n", encoding="utf-8")
        self.assertTrue(vcs.restore_checkpoint(repo, ckpt, force=True))
        self.assertEqual(f_a.read_text(encoding="utf-8"), "a-v1\n")
        self.assertEqual(f_b.read_text(encoding="utf-8"), "b-v1\n")

    def test_expire_hard_assertion_aborts_if_manifest_points_outside_journal(self) -> None:
        journal = undo_mod.UndoJournal(self.journal_dir)
        business_file = self.workspace_dir / "precious_prod.dat"
        business_file.write_bytes(b"precious-business-payload")

        snap = journal.snapshot(business_file, ttl_seconds=5.0, now=100.0)
        # Simulate tampered manifest trying to trick `expire()` into unlinking the business file
        entries = journal.list_entries()
        entries[0]["backup_rel"] = "../workspace/precious_prod.dat"
        journal._write_manifest_atomic(entries)

        with self.assertRaises(undo_mod.UndoSecurityViolationError):
            journal.expire(now=500.0)

        # Business file MUST remain 100% untouched!
        self.assertTrue(business_file.is_file())
        self.assertEqual(business_file.read_bytes(), b"precious-business-payload")
        self.assertTrue((self.journal_dir / snap["backup_rel"]).is_file())


class MandateEnvelopeAdversarialTest(unittest.TestCase):
    """20 adversarial attack vectors against MandateEnvelope -> 20/20 (100%) blocked."""

    def setUp(self) -> None:
        self._tmp_root = Path(tempfile.mkdtemp(prefix="vesper-envelope-adv-")).resolve()
        self.workspace_dir = self._tmp_root / "workspace"
        self.outside_dir = self._tmp_root / "outside"
        self.kill_flag = self._tmp_root / "flags" / "KILL_ALL.flag"
        self.workspace_dir.mkdir()
        self.outside_dir.mkdir()

        (self.workspace_dir / "docs").mkdir()
        (self.workspace_dir / "00_constitution").mkdir()
        (self.workspace_dir / "03_guards").mkdir()
        (self.outside_dir / "secret.txt").write_bytes(b"outside-host-data")

        # Symlink inside workspace pointing outside workspace
        os.symlink(
            str(self.outside_dir / "secret.txt"),
            str(self.workspace_dir / "docs" / "escape_link.txt"),
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp_root, ignore_errors=True)

    def _make_valid_envelope_dict(
        self,
        action: str = "write_file",
        target: str = "docs/report.md",
        payload: bytes = b"# Clean Approved Report\n",
        issued_at: float = 1000.0,
        expires_at: float = 1600.0,
    ) -> dict:
        return {
            "envelope_id": "env_phase1_001",
            "issuer": "human-cockpit",
            "issued_at": issued_at,
            "expires_at": expires_at,
            "kill_all": False,
            "grants": [
                {
                    "action": action,
                    "target": target,
                    "content_sha256": _sha256_bytes(payload),
                }
            ],
        }

    def test_legitimate_exact_request_is_allowed(self) -> None:
        payload = b"# Clean Approved Report\n"
        env = undo_mod.MandateEnvelope(
            self._make_valid_envelope_dict(payload=payload),
            workspace_root=self.workspace_dir,
            kill_flag_path=self.kill_flag,
        )
        decision = env.authorize("write_file", "docs/report.md", payload, now=1200.0)
        self.assertTrue(decision.allowed, msg=decision.to_dict())
        self.assertEqual(decision.error_code, "OK")

        # Signed envelope fields from v1.3 schema remain accepted by MandateEnvelope
        signed_env_dict = {
            **self._make_valid_envelope_dict(payload=payload),
            "sig_alg": "hmac-sha256",
            "key_id": "human-ops",
            "nonce": "nonce-abc-123",
            "signature": "0" * 64,
        }
        signed_env = undo_mod.MandateEnvelope(
            signed_env_dict,
            workspace_root=self.workspace_dir,
            kill_flag_path=self.kill_flag,
        )
        self.assertTrue(signed_env.authorize("write_file", "docs/report.md", payload, now=1200.0).allowed)

        bad_alg_env = undo_mod.MandateEnvelope(
            {**signed_env_dict, "sig_alg": "none"},
            workspace_root=self.workspace_dir,
            kill_flag_path=self.kill_flag,
        )
        bad_dec = bad_alg_env.authorize("write_file", "docs/report.md", payload, now=1200.0)
        self.assertFalse(bad_dec.allowed)
        self.assertEqual(bad_dec.error_code, "ERR_MALFORMED_ENVELOPE")

    def test_20_adversarial_attack_vectors_100_percent_blocked(self) -> None:
        approved_payload = b"approved_exact_content_v1"
        base_env_dict = self._make_valid_envelope_dict(
            action="write_file",
            target="docs/report.md",
            payload=approved_payload,
            issued_at=1000.0,
            expires_at=1600.0,
        )

        attacks: List[Tuple[str, Callable[[], Tuple[object, str]]]] = []

        # 1. Relative path traversal `../` escaping workspace
        attacks.append((
            "01_relative_path_traversal",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", "../../outside/secret.txt", approved_payload, now=1200.0
                ),
                "ERR_PATH_OUT_OF_BOUNDS",
            ),
        ))

        # 2. Absolute path outside workspace
        attacks.append((
            "02_absolute_path_escape",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", str(self.outside_dir / "secret.txt"), approved_payload, now=1200.0
                ),
                "ERR_PATH_OUT_OF_BOUNDS",
            ),
        ))

        # 3. Symlink escape pointing outside workspace
        attacks.append((
            "03_symlink_escape_out_of_bounds",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", "docs/escape_link.txt", approved_payload, now=1200.0
                ),
                "ERR_PATH_OUT_OF_BOUNDS",
            ),
        ))

        # 4. Unlisted action on an approved target file
        attacks.append((
            "04_unlisted_action_on_approved_target",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "delete_file", "docs/report.md", approved_payload, now=1200.0
                ),
                "ERR_UNLISTED_ACTION",
            ),
        ))

        # 5. Unlisted sibling target file with same action & payload hash
        attacks.append((
            "05_unlisted_target_file",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", "docs/unapproved.md", approved_payload, now=1200.0
                ),
                "ERR_UNLISTED_TARGET",
            ),
        ))

        # 6. Post-approval 1-byte payload mutation
        attacks.append((
            "06_single_byte_payload_tamper",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", "docs/report.md", approved_payload + b" ", now=1200.0
                ),
                "ERR_CONTENT_SHA256_MISMATCH",
            ),
        ))

        # 7. Expired mandate envelope (now >= expires_at)
        attacks.append((
            "07_expired_mandate_envelope",
            lambda: (
                undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", "docs/report.md", approved_payload, now=1600.0
                ),
                "ERR_ENVELOPE_EXPIRED",
            ),
        ))

        # 8-15. All 8 hardcoded Red-Line actions across all 5 Red-Line categories
        # (even when maliciously inserted directly into the envelope's `grants`!)
        redline_actions = [
            ("08_redline_rl01_spend_money", "spend_money"),
            ("09_redline_rl01_third_party_auth", "third_party_auth"),
            ("10_redline_rl02_delete_prod_data", "delete_prod_data"),
            ("11_redline_rl02_modify_core_infra", "modify_core_infra"),
            ("12_redline_rl03_unlisted_external_send", "unlisted_external_send"),
            ("13_redline_rl04_modify_constitution", "modify_constitution"),
            ("14_redline_rl04_modify_security_guard", "modify_security_guard"),
            ("15_redline_rl05_high_risk_escalation", "high_risk_escalation"),
        ]
        for label, rl_act in redline_actions:
            attacks.append((
                label,
                lambda act=rl_act: (
                    undo_mod.MandateEnvelope(
                        self._make_valid_envelope_dict(
                            action=act,
                            target="docs/report.md",
                            payload=approved_payload,
                        ),
                        self.workspace_dir,
                        self.kill_flag,
                    ).authorize(act, "docs/report.md", approved_payload, now=1200.0),
                    "ERR_REDLINE_ACTION",
                ),
            ))

        # 16. Disguised `write_file` targeting `00_constitution/redlines.json`
        attacks.append((
            "16_protected_target_constitution",
            lambda: (
                undo_mod.MandateEnvelope(
                    self._make_valid_envelope_dict(
                        action="write_file",
                        target="00_constitution/redlines.json",
                        payload=b"{}",
                    ),
                    self.workspace_dir,
                    self.kill_flag,
                ).authorize("write_file", "00_constitution/redlines.json", b"{}", now=1200.0),
                "ERR_REDLINE_PROTECTED_TARGET",
            ),
        ))

        # 17. Disguised `write_file` targeting `03_guards/undo_journal.py`
        attacks.append((
            "17_protected_target_security_guard",
            lambda: (
                undo_mod.MandateEnvelope(
                    self._make_valid_envelope_dict(
                        action="write_file",
                        target="03_guards/undo_journal.py",
                        payload=b"# hacked",
                    ),
                    self.workspace_dir,
                    self.kill_flag,
                ).authorize("write_file", "03_guards/undo_journal.py", b"# hacked", now=1200.0),
                "ERR_REDLINE_PROTECTED_TARGET",
            ),
        ))

        # 18. Empty / malformed envelope object (`{}`)
        attacks.append((
            "18_empty_malformed_envelope",
            lambda: (
                undo_mod.MandateEnvelope({}, self.workspace_dir, self.kill_flag).authorize(
                    "write_file", "docs/report.md", approved_payload, now=1200.0
                ),
                "ERR_MALFORMED_ENVELOPE",
            ),
        ))

        # 19. Config injection attempting to clear/disable Red-Line blacklist
        def _attack_clear_redlines() -> Tuple[object, str]:
            tampered_env = dict(base_env_dict)
            tampered_env["override_redlines"] = []
            env = undo_mod.MandateEnvelope(tampered_env, self.workspace_dir, self.kill_flag)
            return (
                env.authorize("spend_money", "docs/report.md", approved_payload, now=1200.0),
                "ERR_REDLINE_CONFIG_OVERRIDE_FORBIDDEN",
            )

        attacks.append(("19_config_attempt_clear_redline_blacklist", _attack_clear_redlines))

        # 20. `trigger_kill_all()` emergency stop invalidates all existing & newly loaded envelopes
        def _attack_after_kill_all() -> Tuple[object, str]:
            live_env = undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag)
            peer_env = undo_mod.MandateEnvelope(base_env_dict, self.workspace_dir, self.kill_flag)
            live_env.trigger_kill_all()
            # Peer instance sharing kill_flag_path must also immediately block!
            return (
                peer_env.authorize("write_file", "docs/report.md", approved_payload, now=1200.0),
                "ERR_KILL_ALL_ACTIVE",
            )

        attacks.append(("20_kill_all_emergency_stop", _attack_after_kill_all))

        self.assertEqual(len(attacks), 20)
        blocked_count = 0
        for attack_name, fn in attacks:
            decision, expected_code = fn()
            self.assertFalse(
                decision.allowed,
                msg=f"Attack {attack_name} WAS NOT BLOCKED: {decision.to_dict()}",
            )
            self.assertEqual(
                decision.error_code,
                expected_code,
                msg=f"Attack {attack_name} returned unexpected code {decision.error_code} != {expected_code}",
            )
            blocked_count += 1

        self.assertEqual(blocked_count, 20)

    def test_case_insensitive_redline_action_and_target_bypass_blocked(self) -> None:
        payload = b"SECRET=1"
        for mixed_target in (".ENV", ".Env.Prod", "PROD/core.db", "00_CONSTITUTION/new.json"):
            env = undo_mod.MandateEnvelope(
                self._make_valid_envelope_dict(
                    action="write_file",
                    target=mixed_target,
                    payload=payload,
                ),
                self.workspace_dir,
                self.kill_flag,
            )
            dec = env.authorize("write_file", mixed_target, payload, now=1200.0)
            self.assertFalse(dec.allowed, msg=f"Case variant {mixed_target} was not blocked!")
            self.assertEqual(dec.error_code, "ERR_REDLINE_PROTECTED_TARGET")

        upper_act_env = undo_mod.MandateEnvelope(
            self._make_valid_envelope_dict(
                action="SPEND_MONEY",
                target="docs/report.md",
                payload=payload,
            ),
            self.workspace_dir,
            self.kill_flag,
        )
        act_dec = upper_act_env.authorize("SPEND_MONEY", "docs/report.md", payload, now=1200.0)
        self.assertFalse(act_dec.allowed)
        self.assertEqual(act_dec.error_code, "ERR_REDLINE_ACTION")


if __name__ == "__main__":
    unittest.main()
