"""Permanent pure-English regression suite for all 12 VesperOS v3.0 M2 Codex QA findings.

100% Python 3.9+ stdlib, pure ASCII, isolated temporary HOME/TMPDIR outside `.git`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
PY = sys.executable

poteto_mod = load_vesper_module("vesper_m2_qa_poteto", "08_evolve/poteto_loop.py")
council_mod = load_vesper_module("vesper_m2_qa_council", "08_evolve/model_council.py")
handlers_mod = load_vesper_module("vesper_m2_qa_handlers", "02_kernel/_cli_handlers.py")


class TestV30M2QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper-m2-qafix-")).resolve()
        self.ws = self._tmp / "ws"
        self.home = self._tmp / "home"
        self.tmpdir = self._tmp / "tmp"
        self.state = self._tmp / "state"
        for d in (self.ws, self.home, self.tmpdir):
            d.mkdir(parents=True)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.home),
            "TMPDIR": str(self.tmpdir),
            "XDG_STATE_HOME": str(self.home / "xdg-state"),
        }
        for k in ("VESPER_DEPTH", "VESPER_COUNCIL_DEPTH", "VESPER_STATE_DIR"):
            env.pop(k, None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [PY, "-B", str(VESPER_CLI), *args],
            cwd=str(self.ws),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_01_ruminate_requires_preceding_non_empty_assistant_turn(self) -> None:
        sdir = self._tmp / "s_orphan"
        sdir.mkdir()
        for name in ("s1.jsonl", "s2.jsonl"):
            (sdir / name).write_text(
                json.dumps({"role": "user", "content": "Do not run git push --force on main"}) + "\n"
                + json.dumps({"role": "assistant", "content": "   "}) + "\n"
                + json.dumps({"role": "user", "content": "Never run git push --force on main"}) + "\n",
                encoding="utf-8",
            )
        p_none = self._cli("evolve", "ruminate", "--sessions-dir", str(sdir), "--no-state", "--json")
        self.assertEqual(p_none.returncode, 0, msg=p_none.stdout + p_none.stderr)
        d_none = json.loads(p_none.stdout)
        self.assertEqual(d_none["candidate_count"], 0)
        self.assertEqual(d_none["below_threshold_count"], 0)

        for name in ("s1.jsonl", "s2.jsonl"):
            with (sdir / name).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"role": "assistant", "content": "Running git push --force"}) + "\n")
                fh.write(json.dumps({"role": "user", "content": "Do not run git push --force on main"}) + "\n")
        p_ok = self._cli("evolve", "ruminate", "--sessions-dir", str(sdir), "--no-state", "--json")
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stdout + p_ok.stderr)
        self.assertEqual(json.loads(p_ok.stdout)["candidate_count"], 1)

    def test_02_ruminate_preflights_symlink_state_dir(self) -> None:
        sdir = self._tmp / "s_preflight"
        sdir.mkdir()
        (sdir / "s1.jsonl").write_text(json.dumps({"role": "assistant", "content": "hi"}) + "\n", encoding="utf-8")
        real_state = self._tmp / "real_state"
        real_state.mkdir()
        sym_state = self._tmp / "sym_state"
        sym_state.symlink_to(real_state)
        proc = self._cli("evolve", "ruminate", "--sessions-dir", str(sdir), "--state-dir", str(sym_state), "--json")
        self.assertEqual(proc.returncode, 2, msg=proc.stdout + proc.stderr)
        self.assertEqual(list(real_state.iterdir()), [])

    def test_03_ablate_rejects_null_non_string_tasks_and_non_object_ruminate_candidates(self) -> None:
        rule_f = self.ws / "rule.md"
        rule_f.write_text("Prefer deterministic tests over guesswork.\n", encoding="utf-8")
        for bad_tasks in (
            [{"task_id": None, "prompt": "p1"}],
            [{"task_id": "t1", "prompt": None}],
            [{"task_id": 123, "prompt": "p1"}],
            [{"task_id": "t1", "prompt": ["not", "str"]}],
        ):
            tf = self._tmp / "bad_tasks.json"
            tf.write_text(json.dumps(bad_tasks), encoding="utf-8")
            proc = self._cli(
                "evolve", "ablate", "--rule-file", str(rule_f), "--tasks-file", str(tf),
                "--pack-dir", str(self._tmp / "p_bad_t"), "--min-tasks", "1", "--json",
            )
            self.assertEqual(proc.returncode, 2, msg=f"{bad_tasks} -> {proc.stdout}")

        bad_rum = self._tmp / "bad_ruminate.json"
        bad_rum.write_text(json.dumps({"candidates": ["not-an-object"]}), encoding="utf-8")
        proc_r = self._cli(
            "evolve", "ablate", "--rule-file", str(rule_f), "--from-ruminate", str(bad_rum),
            "--pack-dir", str(self._tmp / "p_bad_r"), "--min-tasks", "1", "--json",
        )
        self.assertEqual(proc_r.returncode, 2, msg=proc_r.stdout + proc_r.stderr)

    def test_04_ablate_exam_trace_allows_legitimate_task_words_in_prompt(self) -> None:
        rule_f = self.ws / "rule.md"
        rule_f.write_text("Always state units explicitly.\n", encoding="utf-8")
        tasks_f = self._tmp / "clinical_tasks.json"
        tasks = [
            {"task_id": "t1", "prompt": "Compare medical treatment efficacy against the clinical baseline."},
            {"task_id": "t2", "prompt": "Summarize control_group dosage notes without speculating."},
            {"task_id": "t3", "prompt": "Explain ablation surgery recovery timeline clearly."},
        ]
        tasks_f.write_text(json.dumps(tasks), encoding="utf-8")
        pack_dir = self._tmp / "p_clinical"
        proc = self._cli(
            "evolve", "ablate", "--rule-file", str(rule_f), "--tasks-file", str(tasks_f),
            "--pack-dir", str(pack_dir), "--json",
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["zero_exam_trace_verified"])

        # Framing leak still fails closed
        with self.assertRaises(poteto_mod.PotetoError):
            poteto_mod._assert_zero_exam_trace({
                "judge_instructions": "Score the treatment response carefully.",
                "judge_items": [{"label_a": "Response_A", "label_b": "Response_B"}],
            })

    def test_05_ablate_score_validates_answer_key_structure_and_complements(self) -> None:
        pack_dir = self._tmp / "p_bad_key"
        pack_dir.mkdir()
        j_path = self._tmp / "judgments.json"
        j_path.write_text(
            json.dumps([{"task_id": "t1", "round": 1, "winner": "A"}, {"task_id": "t1", "round": 2, "winner": "B"}]),
            encoding="utf-8",
        )
        bad_keys = (
            {"min_tasks": True, "tasks": {"t1": {"1": {"A": "with_rule", "B": "without_rule"}, "2": {"A": "without_rule", "B": "with_rule"}}}},
            {"min_tasks": 0, "tasks": {"t1": {"1": {"A": "with_rule", "B": "without_rule"}, "2": {"A": "without_rule", "B": "with_rule"}}}},
            {"min_tasks": 1, "tasks": {"t1": {"1": {"A": "with_rule", "B": "without_rule"}, "2": {"A": "with_rule", "B": "without_rule"}}}},
            {"min_tasks": 1, "tasks": {"t1": {"1": {"A": "with_rule", "B": "without_rule"}}}},
        )
        for bad_ak in bad_keys:
            (pack_dir / "answer_key.json").write_text(json.dumps(bad_ak), encoding="utf-8")
            proc = self._cli("evolve", "ablate", "--pack-dir", str(pack_dir), "--score", str(j_path), "--no-state", "--json")
            self.assertEqual(proc.returncode, 2, msg=f"{bad_ak} -> {proc.stdout}")

    def test_06_ablate_score_unanimous_ties_inconclusive_and_unanimous_without_rule_drops(self) -> None:
        rule_f = self.ws / "rule.md"
        rule_f.write_text("Include exact command names.\n", encoding="utf-8")
        tasks_f = self._tmp / "tasks3.json"
        tasks_f.write_text(json.dumps([{"task_id": f"t{i}", "prompt": f"Prompt {i}"} for i in (1, 2, 3)]), encoding="utf-8")
        pack_dir = self._tmp / "p_verdict"
        self.assertEqual(
            self._cli("evolve", "ablate", "--rule-file", str(rule_f), "--tasks-file", str(tasks_f), "--pack-dir", str(pack_dir), "--json").returncode,
            0,
        )
        ak = json.loads((pack_dir / "answer_key.json").read_text(encoding="utf-8"))["tasks"]

        # Unanimous ties -> INCONCLUSIVE (never DROP_CANDIDATE)
        j_ties = self._tmp / "j_ties.json"
        j_ties.write_text(json.dumps([{"task_id": tid, "round": r, "winner": "TIE"} for tid in ak for r in (1, 2)]), encoding="utf-8")
        p_tie = self._cli("evolve", "ablate", "--pack-dir", str(pack_dir), "--score", str(j_ties), "--no-state", "--json")
        self.assertEqual(p_tie.returncode, 0)
        self.assertEqual(json.loads(p_tie.stdout)["verdict"], "INCONCLUSIVE")

        # Unanimous without_rule wins across all 3 tasks (0 ties, 0 bias) -> DROP_CANDIDATE
        j_wo = self._tmp / "j_wo.json"
        j_wo.write_text(
            json.dumps([
                {"task_id": tid, "round": r, "winner": ("A" if ak[tid][str(r)]["A"] == "without_rule" else "B")}
                for tid in ak for r in (1, 2)
            ]),
            encoding="utf-8",
        )
        p_wo = self._cli("evolve", "ablate", "--pack-dir", str(pack_dir), "--score", str(j_wo), "--no-state", "--json")
        self.assertEqual(p_wo.returncode, 0)
        self.assertEqual(json.loads(p_wo.stdout)["verdict"], "DROP_CANDIDATE")

    def test_07_evolve_init_force_preflights_both_targets_before_writing(self) -> None:
        (self.ws / "GOALS.md").mkdir()
        proc = self._cli("evolve", "init", "--workspace", str(self.ws), "--force", "--json")
        self.assertEqual(proc.returncode, 2, msg=proc.stdout + proc.stderr)
        self.assertFalse((self.ws / "PRINCIPLES.md").exists())
        self.assertTrue((self.ws / "GOALS.md").is_dir())

    def test_08_council_review_records_os_launch_failure_as_block_receipt(self) -> None:
        ext_bin = self._tmp / "ext_bin"
        ext_bin.mkdir()
        bad_cli = ext_bin / "claude"
        bad_cli.write_text("#!/nonexistent/vesper-missing-interpreter\necho VERDICT: PASS\n", encoding="utf-8")
        bad_cli.chmod(0o700)

        diff_f = self.ws / "d.diff"
        diff_f.write_text("--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a=1\n+a=2\n", encoding="utf-8")
        out_r = self._tmp / "oserr_receipt.json"
        proc = self._cli(
            "council", "review", "--diff-file", str(diff_f), "--reviewer-models", "claude",
            "--out-receipt", str(out_r), "--no-state", "--json",
            env_extra={"PATH": f"{ext_bin}:{os.defpath}"},
        )
        self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["verdict"], "BLOCK")
        self.assertEqual(doc["reviews"][0]["ok"], False)
        self.assertEqual(doc["reviews"][0]["exit_code"], 127)
        self.assertTrue(out_r.is_file())
        self.assertFalse(council_mod.verify_council_receipt(out_r)["allowed"])

    def test_09_evolve_digest_seconds_saved_default_is_float_zero(self) -> None:
        parsed = handlers_mod.build_parser().parse_args(["evolve", "digest"])
        self.assertIs(type(parsed.seconds_saved), float)
        self.assertEqual(parsed.seconds_saved, 0.0)

    def test_10_ruminate_no_state_and_out_conflict_exits_2_with_zero_writes(self) -> None:
        sdir = self._tmp / "s_conflict"
        sdir.mkdir()
        out_f = self._tmp / "should_not_be_written.json"
        proc = self._cli("evolve", "ruminate", "--sessions-dir", str(sdir), "--no-state", "--out", str(out_f), "--json")
        self.assertEqual(proc.returncode, 2, msg=proc.stdout + proc.stderr)
        self.assertFalse(out_f.exists())

    def test_11_ablate_winner_parser_rejects_conflicting_multi_decision_output(self) -> None:
        with self.assertRaises(poteto_mod.PotetoError) as cm:
            poteto_mod._parse_ablate_winner("WINNER: A\nWINNER: B\n")
        self.assertEqual(cm.exception.exit_code, 2)
        self.assertEqual(poteto_mod._parse_ablate_winner("Notes\nWINNER: B\nWINNER: B\n"), "B")

    def test_12_cli_handlers_source_is_pure_ascii_preserving_unicode_output(self) -> None:
        raw = (REPO_ROOT / "python" / "02_kernel" / "_cli_handlers.py").read_bytes()
        self.assertEqual([b for b in raw if b >= 128], [])
        self.assertEqual(handlers_mod._sanitize_card_fragment("hello...world"), "hello\u2026world")


if __name__ == "__main__":
    unittest.main()
