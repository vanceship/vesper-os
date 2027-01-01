"""End-to-end live CLI verification suite for VesperOS (`vesper.py`).

Invokes `vesper.py` strictly via real `subprocess.run` (`PYTHONDONTWRITEBYTECODE=1 python3 -B`)
covering all 9 subcommands, positive E2E invariants, real macOS `.aiff` speech synthesis,
HTML syntax/zero-external-link validation, and negative fault-alarm checks to prevent fake-green tests.
"""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


class _HtmlIntegrityParser(HTMLParser):
    """Strict pure-stdlib HTML tag balance and zero-external-link validator."""

    VOID_TAGS = frozenset({"meta", "link", "img", "br", "hr", "input", "source"})

    def __init__(self) -> None:
        super().__init__()
        self.stack: List[str] = []
        self.errors: List[str] = []
        self.external_refs: List[Tuple[str, str, str]] = []
        self.button_count = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "button":
            self.button_count += 1
        for k, v in attrs:
            if v and k.lower() in {"src", "href", "action", "poster"}:
                low_v = v.strip().lower()
                if low_v.startswith(("http://", "https://", "ws://", "wss://", "ftp://", "//")):
                    self.external_refs.append((t, k, v))
        if t not in self.VOID_TAGS:
            self.stack.append(t)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.VOID_TAGS:
            return
        if not self.stack or self.stack[-1] != t:
            self.errors.append(f"Mismatched closing tag </{t}> with open stack {self.stack}")
        else:
            self.stack.pop()


def _run_vesper_cli(
    cli_args: Sequence[str],
    *,
    extra_env: Dict[str, str] | None = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)

    return subprocess.run(
        [sys.executable, "-B", str(VESPER_CLI), *cli_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class VesperCliEndToEndTest(unittest.TestCase):
    """Full live subprocess E2E suite for `vesper.py` across all 5 architectural layers."""

    def test_01_doctor_and_privacy_lint_all_green(self) -> None:
        doc_proc = _run_vesper_cli(["doctor", "--json"])
        self.assertEqual(doc_proc.returncode, 0, msg=doc_proc.stderr or doc_proc.stdout)
        doc_json = json.loads(doc_proc.stdout)
        self.assertTrue(doc_json["ok"])
        self.assertTrue(doc_json["checks"]["privacy_lint"]["ok"])
        self.assertEqual(doc_json["checks"]["privacy_lint"]["violation_count"], 0)
        self.assertTrue(doc_json["checks"]["sqlite_fts5"]["ok"])
        self.assertTrue(doc_json["checks"]["redline_guard"]["ok"])
        self.assertGreaterEqual(doc_json["checks"]["redline_guard"]["total_cases"], 6)
        for adapter_name in ("git", "say", "sandbox-exec", "jj", "srt"):
            self.assertIn(adapter_name, doc_json["checks"]["adapters"])

        priv_proc = _run_vesper_cli(["privacy-lint", "--json"])
        self.assertEqual(priv_proc.returncode, 0, msg=priv_proc.stderr or priv_proc.stdout)
        priv_json = json.loads(priv_proc.stdout)
        self.assertTrue(priv_json["ok"])
        self.assertEqual(priv_json["violation_count"], 0)

    def test_02_lifecycle_init_index_intent_undo_status_and_real_speech(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_e2e_lifecycle_") as tmp:
            tmp_root = Path(tmp).resolve()
            state_dir = tmp_root / "state"
            atoms_dir = tmp_root / "atoms"
            atoms_dir.mkdir(parents=True, exist_ok=True)

            # Seed 4 synthetic Markdown atoms with edges across subdirectories.
            (atoms_dir / "ops").mkdir()
            (atoms_dir / "ops" / "A-01.md").write_text(
                "---\nid: E2E-ATOM-01\ntitle: 周报售罄口径规范\ndomain: work_ops\nconfidence: high\nrelations: [supports:E2E-ATOM-02]\n---\n汇总运营周报指标时必须核对总进货分母。\n",
                encoding="utf-8",
            )
            (atoms_dir / "ops" / "A-02.md").write_text(
                "---\nid: E2E-ATOM-02\ntitle: 本地草稿撤回快照规则\ndomain: work_ops\nconfidence: high\n---\n生成周报草稿前必须建立十分钟瞬时撤回快照。\n",
                encoding="utf-8",
            )
            (atoms_dir / "A-03.md").write_text(
                "---\nid: E2E-ATOM-03\ntitle: 隐私红线零硬编码\ndomain: infra_ops\nconfidence: verified\n---\n严禁入仓任何真实个人路径与令牌。\n",
                encoding="utf-8",
            )
            (atoms_dir / "A-04.md").write_text(
                "---\nid: E2E-ATOM-04\ntitle: 情报早报去重准则\ndomain: intel_radar\nconfidence: medium\n---\n行业趋势早报按主题聚类去重。\n",
                encoding="utf-8",
            )

            # 1. init-db (test global --state-dir before subcommand and --json after)
            init_proc = _run_vesper_cli(["--state-dir", str(state_dir), "init-db", "--json"])
            self.assertEqual(init_proc.returncode, 0, msg=init_proc.stderr)
            init_json = json.loads(init_proc.stdout)
            self.assertTrue(init_json["ok"])
            self.assertEqual(init_json["journal_mode"], "wal")
            self.assertEqual(len(init_json["table_counts"]), 6)

            # 2. index-atoms
            idx_proc = _run_vesper_cli(
                ["--state-dir", str(state_dir), "index-atoms", "--dir", str(atoms_dir), "--json"]
            )
            self.assertEqual(idx_proc.returncode, 0, msg=idx_proc.stderr)
            idx_json = json.loads(idx_proc.stdout)
            self.assertTrue(idx_json["ok"])
            self.assertEqual(idx_json["total_atoms"], 4)
            self.assertEqual(idx_json["total_edges"], 1)

            # 3. intent + real /usr/bin/say audio check on macOS (text-only on non-macOS)
            has_macos_say = sys.platform == "darwin" and Path("/usr/bin/say").is_file()
            audio_path = tmp_root / "intent_voice.aiff"
            intent_cli_args = [
                "--state-dir",
                str(state_dir),
                "intent",
                "汇总本周运营周报售罄指标，顺手生成一份本地复盘草稿不要外发...",
                "--json",
            ]
            if has_macos_say:
                intent_cli_args.extend(["--speak", "--audio-out", str(audio_path)])
            intent_proc = _run_vesper_cli(intent_cli_args)
            self.assertEqual(intent_proc.returncode, 0, msg=intent_proc.stderr or intent_proc.stdout)
            intent_json = json.loads(intent_proc.stdout)
            self.assertTrue(intent_json["ok"])
            self.assertEqual(len(intent_json["capsule"]["intents"]), 2)
            self.assertEqual(len(intent_json["decision_card_lines"]), 7)
            self.assertLessEqual(intent_json["recalled_utf8_bytes"], 600)
            self.assertGreaterEqual(len(intent_json["recalled_atoms"]), 1)
            if has_macos_say:
                self.assertTrue(audio_path.is_file())
                aiff_raw = audio_path.read_bytes()
                self.assertGreater(len(aiff_raw), 1024)
                self.assertEqual(aiff_raw[:4], b"FORM")
                self.assertIn(aiff_raw[8:12], (b"AIFF", b"AIFC"))
            else:
                self.assertIsNone(intent_json["speech"])
                self.assertFalse(audio_path.exists())

            # 4. undo snapshot -> mutate -> list -> restore -> SHA-256 100% match -> expire
            target_file = tmp_root / "draft_report.md"
            orig_bytes = "# Weekly Draft\nNet Sales: 134000 CNY\n".encode("utf-8")
            target_file.write_bytes(orig_bytes)
            orig_sha = _sha256_bytes(orig_bytes)

            snap_proc = _run_vesper_cli(
                [
                    "--state-dir",
                    str(state_dir),
                    "undo",
                    "snapshot",
                    "--target",
                    str(target_file),
                    "--json",
                ]
            )
            self.assertEqual(snap_proc.returncode, 0, msg=snap_proc.stderr)
            snap_json = json.loads(snap_proc.stdout)
            self.assertEqual(snap_json["before_sha256"], orig_sha)
            action_id = snap_json["action_id"]

            # Mutate file and verify SHA changed
            target_file.write_bytes(b"corrupted content")
            self.assertNotEqual(_sha256_bytes(target_file.read_bytes()), orig_sha)

            list_proc = _run_vesper_cli(["--state-dir", str(state_dir), "undo", "list", "--json"])
            self.assertEqual(list_proc.returncode, 0, msg=list_proc.stderr)
            list_json = json.loads(list_proc.stdout)
            self.assertEqual(list_json["active_count"], 1)

            rest_proc = _run_vesper_cli(
                [
                    "--state-dir",
                    str(state_dir),
                    "undo",
                    "restore",
                    "--action-id",
                    action_id,
                    "--json",
                ]
            )
            self.assertEqual(rest_proc.returncode, 0, msg=rest_proc.stderr)
            rest_json = json.loads(rest_proc.stdout)
            self.assertEqual(rest_json["restored_sha256"], orig_sha)
            self.assertEqual(_sha256_bytes(target_file.read_bytes()), orig_sha)

            exp_proc = _run_vesper_cli(["--state-dir", str(state_dir), "undo", "expire", "--json"])
            self.assertEqual(exp_proc.returncode, 0, msg=exp_proc.stderr)
            self.assertTrue(json.loads(exp_proc.stdout)["ok"])

            # 5. status reflects populated DB tables & active snapshot
            stat_proc = _run_vesper_cli(["--state-dir", str(state_dir), "status", "--json"])
            self.assertEqual(stat_proc.returncode, 0, msg=stat_proc.stderr)
            stat_json = json.loads(stat_proc.stdout)
            self.assertTrue(stat_json["ok"])
            self.assertTrue(stat_json["all_layers_ready"])
            self.assertTrue(stat_json["db_initialized"])
            self.assertEqual(stat_json["table_counts"]["atoms"], 4)
            self.assertEqual(stat_json["table_counts"]["contracts"], 2)
            self.assertGreaterEqual(stat_json["table_counts"]["events"], 2)
            self.assertGreaterEqual(stat_json["table_counts"]["attention_ledger"], 1)
            self.assertEqual(stat_json["active_undo_snapshots"], 1)
            self.assertFalse(stat_json["kill_all_active"])
            self.assertTrue(stat_json["privacy_lint"]["ok"])

    def test_03_nightwatch_demo_no_audio_full_5_layer_closed_loop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_e2e_nightwatch_") as tmp:
            tmp_root = Path(tmp).resolve()
            state_dir = tmp_root / "demo_state"
            out_dir = tmp_root / "demo_out"

            proc = _run_vesper_cli(
                [
                    "--state-dir",
                    str(state_dir),
                    "nightwatch-demo",
                    "--out",
                    str(out_dir),
                    "--no-audio",
                    "--json",
                ],
                timeout=90.0,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])

            # Verify all 8 step timings recorded
            expected_steps = {
                "step1_init_db",
                "step2_index_synthetic_atoms",
                "step3_intent_and_recall",
                "step4_compiler_6op_weekly_report",
                "step5_nightwatch_5way_blind_race",
                "step6_heal_arbiter_4gate",
                "step7_apfs_undo_roundtrip",
                "step8_cockpit_and_speech",
            }
            self.assertEqual(set(data["step_timings_ms"].keys()), expected_steps)
            self.assertTrue(all(ms >= 0.0 for ms in data["step_timings_ms"].values()))

            # Recall <= 600B
            self.assertLessEqual(data["intent_and_recall"]["recalled_utf8_bytes"], 600)
            self.assertGreaterEqual(data["intent_and_recall"]["recalled_count"], 1)

            # 6-op compiler SUCCEEDED
            self.assertEqual(data["compiler_6op"]["status"], "SUCCEEDED")

            # 5-way blind race: strictly 1 champion in morning_pack/ and 4 losers archived
            self.assertEqual(data["blind_race"]["status"], "COMPLETED")
            self.assertEqual(data["blind_race"]["total_branches"], 5)
            self.assertEqual(data["blind_race"]["losers_archived_count"], 4)
            morning_files = list((out_dir / "race_workspace" / "morning_pack").glob("*.json"))
            loser_files = list((out_dir / "race_workspace" / "losers").glob("*.json"))
            self.assertEqual(len(morning_files), 1)
            self.assertEqual(len(loser_files), 4)

            # 4-gate HealArbiter: ADOPTED and disposable git repo cleaned
            self.assertEqual(data["heal_arbiter"]["verdict"], "ADOPTED")
            self.assertTrue(data["heal_arbiter"]["temp_repo_cleaned"])
            self.assertEqual(len(data["heal_arbiter"]["gates_passed"]), 4)

            # Undo roundtrip: SHA-256 100% match in <1000ms
            self.assertTrue(data["undo_roundtrip"]["sha256_exact_match"])
            self.assertEqual(
                data["undo_roundtrip"]["before_sha256"],
                data["undo_roundtrip"]["restored_sha256"],
            )
            self.assertNotEqual(
                data["undo_roundtrip"]["before_sha256"],
                data["undo_roundtrip"]["mutated_sha256"],
            )
            self.assertLess(data["undo_roundtrip"]["restore_elapsed_ms"], 1000.0)

            # Cockpit HTML: zero external links, valid closed tag tree, 7-line decision card
            self.assertEqual(len(data["deliverables"]["decision_card_lines"]), 7)
            self.assertFalse(data["deliverables"]["audio_generated"])
            self.assertFalse((out_dir / "brief.aiff").exists())

            cockpit_path = Path(data["deliverables"]["cockpit_html_path"])
            self.assertTrue(cockpit_path.is_file())
            html_text = cockpit_path.read_text(encoding="utf-8")
            self.assertNotIn("http://", html_text.lower())
            self.assertNotIn("https://", html_text.lower())

            validator = _HtmlIntegrityParser()
            validator.feed(html_text)
            self.assertEqual(validator.errors, [])
            self.assertEqual(validator.stack, [])
            self.assertEqual(validator.external_refs, [])
            self.assertGreaterEqual(validator.button_count, 4)

            # 0 privacy violations
            self.assertTrue(data["privacy_lint"]["ok"])
            self.assertEqual(data["privacy_lint"]["violation_count"], 0)

    def test_04_arbitrate_subcommand_and_negative_fault_alarms(self) -> None:
        """Verify `arbitrate` CLI and ensure alarms genuinely fire on expected faults (anti-fake-green)."""
        with tempfile.TemporaryDirectory(prefix="vesper_e2e_arb_neg_") as tmp:
            tmp_root = Path(tmp).resolve()

            # 1. Negative privacy-lint alarm on synthetic personal path leak
            dirty_dir = tmp_root / "dirty_scan"
            dirty_dir.mkdir()
            leaked_path = "/" + "Users" + "/" + "synthetic_person_99" + "/secret.txt"
            (dirty_dir / "leak.md").write_text(f"Path: {leaked_path}\n", encoding="utf-8")
            bad_priv = _run_vesper_cli(["privacy-lint", "--root", str(dirty_dir), "--json"])
            self.assertNotEqual(bad_priv.returncode, 0)
            bad_priv_json = json.loads(bad_priv.stdout)
            self.assertFalse(bad_priv_json["ok"])
            self.assertEqual(bad_priv_json["violation_count"], 1)

            # 2. Negative KILL_ALL status alarm
            kill_state = tmp_root / "kill_state"
            kill_state.mkdir()
            (kill_state / "KILL_ALL.flag").write_text('{"kill_all": true}\n', encoding="utf-8")
            kill_stat = _run_vesper_cli(["--state-dir", str(kill_state), "status", "--json"])
            self.assertNotEqual(kill_stat.returncode, 0)
            kill_json = json.loads(kill_stat.stdout)
            self.assertTrue(kill_json["kill_all_active"])
            self.assertFalse(kill_json["ok"])

            # 3. Direct `arbitrate` subcommand: positive ADOPTED + negative DROPPED (unreproducible claim)
            repo = tmp_root / "mini_repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "vesper-test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "test@vesper-os.local"], cwd=str(repo), check=True)

            app_py = repo / "app.py"
            app_py.write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init buggy add"], cwd=str(repo), check=True)

            app_py.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            diff_out = subprocess.run(
                ["git", "diff", "app.py"],
                cwd=str(repo),
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            patch_file = tmp_root / "fix_add.patch"
            patch_file.write_text(diff_out, encoding="utf-8")
            subprocess.run(["git", "checkout", "--", "app.py"], cwd=str(repo), check=True)

            check_cmd = f'"{sys.executable}" -B -c "import sys, app; sys.exit(0 if app.add(2, 3) == 5 else 1)"'
            good_finding = {
                "id": "FND-E2E-GOOD",
                "claim": "Fix add operator",
                "repro_cmd": check_cmd,
                "patch_diff_path": str(patch_file),
                "verify_cmd": check_cmd,
                "regression_cmd": check_cmd,
                "timeout_sec": 10.0,
            }
            good_arb = _run_vesper_cli(
                ["arbitrate", "--repo", str(repo), "--finding", json.dumps(good_finding), "--json"]
            )
            self.assertEqual(good_arb.returncode, 0, msg=good_arb.stderr or good_arb.stdout)
            self.assertEqual(json.loads(good_arb.stdout)["verdict"], "ADOPTED")

            # Fake finding where repro_cmd exits 0 on unpatched base -> must exit 1 and be DROPPED
            fake_finding = {
                **good_finding,
                "id": "FND-E2E-FAKE",
                "repro_cmd": f'"{sys.executable}" -B -c "import sys; sys.exit(0)"',
            }
            bad_arb = _run_vesper_cli(
                ["arbitrate", "--repo", str(repo), "--finding", json.dumps(fake_finding), "--json"]
            )
            self.assertNotEqual(bad_arb.returncode, 0)
            self.assertEqual(json.loads(bad_arb.stdout)["verdict"], "DROPPED")

    def test_05_zero_pyc_residue_in_repository(self) -> None:
        pyc_files = [p for p in REPO_ROOT.rglob("*.pyc") if ".git" not in p.parts]
        pycache_dirs = [p for p in REPO_ROOT.rglob("__pycache__") if ".git" not in p.parts]
        self.assertEqual(pyc_files, [])
        self.assertEqual(pycache_dirs, [])


if __name__ == "__main__":
    unittest.main()
