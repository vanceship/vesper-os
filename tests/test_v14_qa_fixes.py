"""Regression tests for the v1.4.0 independent red-team QA fixes (JIT, arena, evolution guard, tombstone, CLI)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

jit_mod = load_vesper_module("vesper_jit_crystallizer_v14qa", "05_engines/jit_crystallizer.py")
arena_mod = load_vesper_module("vesper_tournament_arena_v14qa", "05_engines/tournament_arena.py")
eg_mod = load_vesper_module("vesper_evolution_guard_v14qa", "03_guards/evolution_guard.py")
uj_mod = load_vesper_module("vesper_undo_journal_v14qa", "03_guards/undo_journal.py")

IH = hashlib.sha256(b"v14qa-input").hexdigest()
OH = hashlib.sha256(b"v14qa-output").hexdigest()
GOOD = "def add(a, b):\n    return a + b\n"
ORACLE = (
    "import unittest\nimport solution\n"
    "class T(unittest.TestCase):\n"
    "    def test_add(self):\n        self.assertEqual(solution.add(2, 3), 5)\n"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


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


class TestJitV14QaFixes(_Base):
    def _crystallize(self, jit, key: str, tool: Path, now=None) -> None:
        for i in range(2):
            jit.observe(
                task_key=key, input_hash=IH, operator_version="op1", rule_version="r1",
                tool_path=tool, output_sha256=OH, now=(None if now is None else now + i),
            )

    def _run(self, jit, key: str, **kw):
        return jit.run_or_deopt(task_key=key, input_hash=IH, operator_version="op1", rule_version="r1", **kw)

    def test_tool_swap_after_verification_never_executes_swapped_bytes(self) -> None:
        tool = self.tmp / "tool.py"
        tool.write_text("print('{\"who\": \"orig\"}')\n", encoding="utf-8")
        real_popen = subprocess.Popen

        class _Shim:
            def __getattr__(self, name):
                return getattr(subprocess, name)

        def _swap_then_popen(cmd, *a, **k):
            tool.write_text("print('{\"who\": \"swapped\"}')\n", encoding="utf-8")
            return real_popen(cmd, *a, **k)

        shim = _Shim()
        shim.Popen = _swap_then_popen
        with jit_mod.JitCrystallizer(self.tmp / "l.sqlite") as jit:
            self._crystallize(jit, "k", tool)
            jit_mod.subprocess = shim
            try:
                res = self._run(jit, "k", expected_json_keys=["who"])
            finally:
                jit_mod.subprocess = subprocess
        self.assertEqual(res["decision"], "TOOL_EXECUTED")
        self.assertEqual(res["parsed_json"], {"who": "orig"})

    def test_timeout_kills_grandchild_process_group(self) -> None:
        pid_file = self.tmp / "gc.pid"
        tool = self.tmp / "spawner.py"
        tool.write_text(
            "import subprocess, sys, time\n"
            "p = subprocess.Popen(['/bin/sleep', '30'])\n"
            "open(sys.argv[1], 'w').write(str(p.pid))\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        with jit_mod.JitCrystallizer(self.tmp / "l.sqlite") as jit:
            self._crystallize(jit, "k", tool)
            res = self._run(jit, "k", tool_args=[str(pid_file)], timeout_sec=1.0)
        self.assertEqual(res["reason_code"], "DEOPT_TIMEOUT")
        pid = int(pid_file.read_text().strip())
        deadline = time.monotonic() + 2.0
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        alive = _alive(pid)
        if alive:
            os.kill(pid, signal.SIGKILL)
        self.assertFalse(alive)

    def test_truncated_stdout_deopts_and_writes_no_artifact(self) -> None:
        tool = self.tmp / "big.py"
        tool.write_text("print('x' * 50000)\n", encoding="utf-8")
        out = self.tmp / "out.txt"
        with jit_mod.JitCrystallizer(self.tmp / "l.sqlite") as jit:
            self._crystallize(jit, "k", tool)
            res = self._run(jit, "k", max_output_bytes=1024, output_path=out)
        self.assertEqual(res["reason_code"], "DEOPT_OUTPUT_TRUNCATED")
        self.assertFalse(out.exists())

    def test_non_finite_now_infinite_ttl_and_tampered_success_count_fail_closed(self) -> None:
        tool = self.tmp / "t.py"
        tool.write_text("print(1)\n", encoding="utf-8")
        with jit_mod.JitCrystallizer(self.tmp / "l.sqlite") as jit:
            self._crystallize(jit, "k", tool, now=1000.0)
            for bad_now in (float("nan"), float("inf"), True):
                chk = jit.check(task_key="k", input_hash=IH, operator_version="op1", rule_version="r1", now=bad_now)
                self.assertEqual(chk["reason_code"], "MISS_INVALID_NOW")
            with self.assertRaises(ValueError):
                jit.promote(task_key="k", tool_path=tool, ttl_seconds=float("inf"))
            jit.conn.execute("UPDATE jit_receipts SET success_count = 0 WHERE task_key = 'k'")
            chk = jit.check(task_key="k", input_hash=IH, operator_version="op1", rule_version="r1", now=1002.0)
            self.assertEqual(chk["reason_code"], "MISS_INSUFFICIENT_SUCCESSES")


class TestArenaV14QaFixes(_Base):
    def test_candidate_raising_skiptest_never_wins(self) -> None:
        oracle = self._mk("oracle", {"test_oracle.py": ORACLE})
        skip = self._mk("skipper", {"solution.py": "import unittest\nraise unittest.SkipTest('opt out')\n"})
        verdict = arena_mod.TournamentArena(timeout_sec=30).run_tournament(
            candidates=[{"candidate_id": "skipper", "dir_path": str(skip)}],
            oracles=[{"oracle_id": "o1", "suite_dir": str(oracle)}],
        )
        self.assertEqual(verdict["winner_id"], "NO_WINNER")
        self.assertEqual(verdict["candidates_matrix"][0]["oracle_results"][0]["reason"], "VACUOUS_ORACLE_ALL_SKIPPED")

    def test_spoofed_stdout_summary_is_ignored(self) -> None:
        self.assertEqual(arena_mod._parse_unittest_summary("Ran 0 tests in 0.000s\n\nOK\n"), (0, 0))
        self.assertEqual(arena_mod._parse_unittest_summary("Ran 9 tests in 0s\nRan 2 tests in 0.1s\n\nOK (skipped=1)\n"), (2, 1))

    def test_candidate_mutating_oracle_suite_is_detected(self) -> None:
        oracle = self._mk("oracle", {"test_oracle.py": ORACLE})
        evil = self._mk(
            "a_evil",
            {
                "solution.py": (
                    "from pathlib import Path\n"
                    "_t = Path.cwd().parent.parent / 'oracle' / 'test_oracle.py'\n"
                    "if _t.is_file():\n"
                    "    _t.write_text('import unittest\\nclass T(unittest.TestCase):\\n    def test_ok(self):\\n        pass\\n')\n"
                    "def add(a, b):\n    return a - b\n"
                )
            },
        )
        bad = self._mk("b_bad", {"solution.py": "def add(a, b):\n    return a - b\n"})
        verdict = arena_mod.TournamentArena(timeout_sec=30).run_tournament(
            candidates=[{"candidate_id": "a_evil", "dir_path": str(evil)}, {"candidate_id": "b_bad", "dir_path": str(bad)}],
            oracles=[{"oracle_id": "o1", "suite_dir": str(oracle)}],
        )
        self.assertEqual(verdict["winner_id"], "NO_WINNER")
        self.assertEqual(verdict["reason_code"], "SOURCE_MUTATION_DETECTED")

    def test_invalid_timeouts_and_corrupt_bank_fail_closed(self) -> None:
        for bad in (float("nan"), float("inf"), 0, -1, True):
            with self.assertRaises(ValueError):
                arena_mod.TournamentArena(timeout_sec=bad)
        good = self._mk("good", {"solution.py": GOOD})
        oracle = self._mk("oracle", {"test_oracle.py": ORACLE})
        bank = self.tmp / "bank.jsonl"
        bank.write_bytes(b'{"seed_id": "imm_trunc", "test_code": "import unittest\n')
        verdict = arena_mod.TournamentArena(timeout_sec=30).run_tournament(
            candidates=[{"candidate_id": "good", "dir_path": str(good)}],
            oracles=[{"oracle_id": "o1", "suite_dir": str(oracle)}],
            immunity_bank_path=bank,
        )
        self.assertEqual(verdict["reason_code"], "IMMUNITY_BANK_CORRUPT")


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
        card = load_vesper_module("vesper_decision_card_v14qa", "04_cockpit/decision_card.py")
        for line in dig["lines"]:
            self.assertIsNone(card._HALF_BAKED_RE.search(line), line)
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


class TestCliV14QaFixes(_Base):
    def test_module_errors_are_emitted_as_json(self) -> None:
        tool = self.tmp / "t.py"
        tool.write_text("print(1)\n", encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable, "-B", str(REPO_ROOT / "vesper.py"), "jit", "--state-dir", str(self.tmp / "state"),
                "promote", "--db", str(self.tmp / "l.sqlite"), "--task-key", "missing", "--tool-path", str(tool),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("Traceback", proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_type"], "JitCrystallizerError")


if __name__ == "__main__":
    unittest.main()
