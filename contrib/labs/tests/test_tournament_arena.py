"""Unit and adversarial tests for `05_engines/tournament_arena.py`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import REPO_ROOT, load_vesper_module

arena_mod = load_vesper_module("vesper_tournament_arena", "contrib/labs/tournament_arena.py")


class TestTournamentArena(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper-arena-test-")).resolve()
        self.cand_a = self._tmp / "cand_a"
        self.cand_b = self._tmp / "cand_b"
        self.oracle_1 = self._tmp / "oracle_1"
        self.oracle_2 = self._tmp / "oracle_2"
        self.bank_path = self._tmp / "immunity_bank.jsonl"

        for d in (self.cand_a, self.cand_b, self.oracle_1, self.oracle_2):
            d.mkdir()

        # Candidate A passes Oracle 1 (positive integers) but fails Oracle 2 (negative/zero edge case)
        (self.cand_a / "calc.py").write_text(
            "def safe_div(a, b):\n"
            "    if b == 0:\n"
            "        return 0\n"
            "    return a / b\n",
            encoding="utf-8",
        )
        # Candidate B handles zero by raising ValueError as specified by adversarial Oracle 2
        (self.cand_b / "calc.py").write_text(
            "def safe_div(a, b):\n"
            "    if b == 0:\n"
            "        raise ValueError('division by zero')\n"
            "    return a / b\n",
            encoding="utf-8",
        )

        # Oracle 1 (vendor: google): checks standard division + writes a temp file in cwd to prove source immutability
        (self.oracle_1 / "test_basic.py").write_text(
            "import os, pathlib, unittest\n"
            "import calc\n"
            "class TestBasic(unittest.TestCase):\n"
            "    def test_div(self):\n"
            "        pathlib.Path('sandbox_side_effect.tmp').write_text('mutated', encoding='utf-8')\n"
            "        self.assertEqual(calc.safe_div(10, 2), 5.0)\n"
            "        self.assertNotIn('VESPER_ARENA_SECRET_LEAK', os.environ)\n",
            encoding="utf-8",
        )
        # Oracle 2 (vendor: xai): adversarial zero-division check
        (self.oracle_2 / "test_adversarial.py").write_text(
            "import unittest\n"
            "import calc\n"
            "class TestAdv(unittest.TestCase):\n"
            "    def test_zero_raises(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            calc.safe_div(10, 0)\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_cow_sandbox_symlink_refusal_and_fallback(self) -> None:
        # Symlink inside source dir must be refused fail-closed
        bad_src = self._tmp / "bad_src"
        bad_src.mkdir()
        (bad_src / "ok.txt").write_text("ok", encoding="utf-8")
        os.symlink(str(bad_src / "ok.txt"), str(bad_src / "evil_link.txt"))
        with self.assertRaises(arena_mod.SymlinkRefusedError):
            arena_mod.create_cow_sandbox(bad_src, self._tmp / "sb_parent")

        # Fallback copytree works cleanly
        sb_dir, mode = arena_mod.create_cow_sandbox(
            self.cand_b, self._tmp / "sb_fallback", force_copytree=True
        )
        self.assertEqual(mode, "copytree_fallback")
        self.assertTrue((sb_dir / "calc.py").is_file())
        self.assertTrue(arena_mod.cleanup_sandbox(sb_dir))
        self.assertFalse(sb_dir.exists())

    def test_two_write_two_oracle_tournament_disagreement_immunity_and_zero_source_mutation(self) -> None:
        os.environ["VESPER_ARENA_SECRET_LEAK"] = "hidden-host-token"
        try:
            arena = arena_mod.TournamentArena(timeout_sec=10.0)
            verdict = arena.run_tournament(
                candidates=[
                    {"candidate_id": "cand_a", "vendor_family": "openai", "dir_path": str(self.cand_a)},
                    {"candidate_id": "cand_b", "vendor_family": "anthropic", "dir_path": str(self.cand_b)},
                ],
                oracles=[
                    {"oracle_id": "oracle_1", "vendor_family": "google", "suite_dir": str(self.oracle_1)},
                    {"oracle_id": "oracle_2", "vendor_family": "xai", "suite_dir": str(self.oracle_2)},
                ],
                immunity_bank_path=self.bank_path,
            )
            self.assertEqual(verdict["status"], "WINNER_SELECTED")
            self.assertEqual(verdict["winner_id"], "cand_b")
            self.assertTrue(verdict["source_integrity_verified"])
            # Oracle 1 wrote sandbox_side_effect.tmp inside sandbox; source dirs must remain untouched!
            self.assertFalse((self.cand_a / "sandbox_side_effect.tmp").exists())
            self.assertFalse((self.cand_b / "sandbox_side_effect.tmp").exists())

            # On macOS APFS same-volume, verify apfs_cow_clonefile was used
            if sys.platform == "darwin":
                self.assertIn("apfs_cow_clonefile", verdict["sandbox_modes_used"])

            # Oracle disagreement detected for cand_a (passed oracle_1, failed oracle_2)
            self.assertEqual(len(verdict["oracle_disagreements"]), 1)
            self.assertEqual(verdict["oracle_disagreements"][0]["candidate_id"], "cand_a")

            # Failing oracle_2 saved to immunity bank and deduplicated on second run
            self.assertEqual(len(verdict["immunity_added"]), 1)
            verdict2 = arena.run_tournament(
                candidates=[
                    {"candidate_id": "cand_a", "vendor_family": "openai", "dir_path": str(self.cand_a)},
                    {"candidate_id": "cand_b", "vendor_family": "anthropic", "dir_path": str(self.cand_b)},
                ],
                oracles=[
                    {"oracle_id": "oracle_1", "vendor_family": "google", "suite_dir": str(self.oracle_1)},
                ],
                immunity_bank_path=self.bank_path,
            )
            # Even with ONLY oracle_1 now, pre-existing immunity seed still disqualifies cand_a!
            self.assertEqual(verdict2["winner_id"], "cand_b")
            self.assertEqual(verdict2["immunity_added"], [])
            cand_a_row = next(r for r in verdict2["candidates_matrix"] if r["candidate_id"] == "cand_a")
            self.assertTrue(cand_a_row["all_oracles_passed"])
            self.assertFalse(cand_a_row["all_immunity_passed"])
            self.assertFalse(cand_a_row["eligible"])
        finally:
            os.environ.pop("VESPER_ARENA_SECRET_LEAK", None)

    def test_vacuous_suite_zero_tests_is_rejected_not_false_green(self) -> None:
        empty_oracle = self._tmp / "empty_oracle"
        empty_oracle.mkdir()
        arena = arena_mod.TournamentArena(timeout_sec=5.0)
        verdict = arena.run_tournament(
            candidates=[{"candidate_id": "cand_b", "vendor_family": "anthropic", "dir_path": str(self.cand_b)}],
            oracles=[{"oracle_id": "vacuous", "vendor_family": "google", "suite_dir": str(empty_oracle)}],
        )
        self.assertEqual(verdict["status"], "NO_WINNER")
        self.assertEqual(verdict["winner_id"], "NO_WINNER")
        ores = verdict["candidates_matrix"][0]["oracle_results"][0]
        self.assertFalse(ores["passed"])
        self.assertEqual(ores["reason"], "VACUOUS_ORACLE_ZERO_TESTS")

        # Empty candidates/oracles also returns NO_WINNER
        vac = arena.run_tournament(candidates=[], oracles=[])
        self.assertEqual(vac["winner_id"], "NO_WINNER")
        self.assertEqual(vac["reason_code"], "VACUOUS_TOURNAMENT")

    def test_vesper_cli_tournament_run_and_immunity_commands(self) -> None:
        spec_path = self._tmp / "spec.json"
        spec_path.write_text(
            json.dumps(
                {
                    "candidates": [
                        {"candidate_id": "cand_a", "vendor_family": "openai", "dir_path": str(self.cand_a)},
                        {"candidate_id": "cand_b", "vendor_family": "anthropic", "dir_path": str(self.cand_b)},
                    ],
                    "oracles": [
                        {"oracle_id": "oracle_1", "vendor_family": "google", "suite_dir": str(self.oracle_1)},
                        {"oracle_id": "oracle_2", "vendor_family": "xai", "suite_dir": str(self.oracle_2)},
                    ],
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "tournament",
                "run",
                "--spec",
                str(spec_path),
                "--immunity-bank",
                str(self.bank_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["winner_id"], "cand_b")

        lst = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "tournament",
                "immunity-list",
                "--bank",
                str(self.bank_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(lst.stdout)["count"], 1)


if __name__ == "__main__":
    unittest.main()
