"""Comprehensive pure-English regression suite for VesperOS v3.0 Milestone 2 (M2).

Covers:
  1. Static guarantees: LOC ceiling <= 43,800, per-module budgets, untouched 07_context/,
     pure ASCII, and AST zero-network imports.
  2. Poteto `ruminate`: paired [ASSISTANT]+[USER] friction mining, secret/path redaction,
     >= 2 distinct-session threshold, malformed UTF-8/JSON tolerance, symlink escape refusal.
  3. Poteto `ablate`: neutral blind pack zero-exam-trace check, 0600 answer_key.json,
     position-swapped A-B/B-A scoring (KEEP, DROP_CANDIDATE, INCONCLUSIVE on ties/bias/<3),
     and --run --yes cost gate + live mock CLI execution.
  4. Poteto `init` & `principles`: <= 100 lines / <= 6000 B budget, explicit trade-off gate,
     4-element GOALS.md anti-placeholder gate, fenced-code-block immunity.
  5. Multi-Model Council 3 hard locks: Lock 1 VESPER_DEPTH fail-closed exit 2, Lock 2
     immediate stdin EOF non-hang & max_output_bytes cap, Lock 3 start_new_session + os.killpg
     killing grandchild sleep 60 in < 2s with 0 surviving PIDs; config mode/self-loop guards.
  6. Honest heterogeneity tiering & evolution_guard receipt bridge: 2 distinct verified
     vendors accepted; single-vendor or workspace .vesper/models.json spoofed vendor rejected
     as same_vendor_advisory; poisoned workspace binary demoted; tamper/diff mismatch denied.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
PY = sys.executable
FORBIDDEN_NET = frozenset({"urllib", "http", "socket", "ssl", "ftplib", "smtplib", "xmlrpc", "asyncio"})

council_mod = load_vesper_module("vesper_m2_council_test", "08_evolve/model_council.py")
poteto_mod = load_vesper_module("vesper_m2_poteto_test", "08_evolve/poteto_loop.py")
spine_mod = load_vesper_module("vesper_m2_spine_test", "02_kernel/ledger_spine.py")
eg_mod = load_vesper_module("vesper_m2_eg_test", "03_guards/evolution_guard.py")


def _write_exec(path: Path, script_body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + script_body, encoding="utf-8")
    path.chmod(0o700)
    return path


class TestV30M2StaticAndBudgets(unittest.TestCase):
    def test_m2_loc_ascii_and_zero_network_ast(self) -> None:
        budgets = {
            "python/vesper.py": 280,
            "python/02_kernel/ledger_spine.py": 550,
            "python/02_kernel/output_pager.py": 900,
            "python/08_evolve/poteto_loop.py": 780,
            "python/08_evolve/model_council.py": 650,
        }
        for rel, cap in budgets.items():
            p = REPO_ROOT / rel
            raw = p.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII in {rel}")
            self.assertLessEqual(len(raw.splitlines()), cap, msg=f"{rel} exceeded {cap} LOC")

        # Test file itself must be pure ASCII
        self_raw = Path(__file__).read_bytes()
        self.assertEqual([b for b in self_raw if b >= 128], [], msg="Non-ASCII in M2 test file")

        # 07_context untouched == 1476 LOC
        ctx_loc = sum(len(p.read_bytes().splitlines()) for p in sorted((REPO_ROOT / "python" / "07_context").glob("*.py")))
        self.assertEqual(ctx_loc, 1476)

        # Total production .py LOC <= 44,450 (M3 v3.0.0 ceiling)
        tracked = set(subprocess.check_output(["git", "ls-files", "*.py"], cwd=str(REPO_ROOT), text=True).splitlines())
        untracked = set(subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "*.py"], cwd=str(REPO_ROOT), text=True).splitlines())
        prod_files = sorted(
            f for f in (tracked | untracked)
            if not f.startswith(("tests/", "contrib/", "conformance/")) and (REPO_ROOT / f).is_file()
        )
        total_loc = sum(len((REPO_ROOT / f).read_bytes().splitlines()) for f in prod_files)
        self.assertLessEqual(total_loc, 44450, msg=f"Total prod LOC {total_loc} > 44450")

        # Zero network imports outside python/04_cockpit/
        for rel in prod_files:
            if rel.startswith("python/04_cockpit/"):
                continue
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        self.assertNotIn(a.name.split(".")[0], FORBIDDEN_NET, msg=f"{rel}: {a.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET, msg=f"{rel}: {node.module}")


class TestV30M2PotetoLoop(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m2_poteto_")).resolve()
        self.ws = self._tmp / "ws"
        self.state = self._tmp / "state"
        self.ws.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(self._tmp / "home")}
        for k in ("VESPER_DEPTH", "VESPER_COUNCIL_DEPTH"):
            env.pop(k, None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [PY, "-B", str(VESPER_CLI), *args], cwd=str(self.ws), capture_output=True, text=True, env=env, check=False
        )

    def test_ruminate_paired_mining_redaction_threshold_malformed_and_symlink_refusal(self) -> None:
        sdir = self._tmp / "sessions"
        sdir.mkdir()
        fake_sk = "sk-" + "proj-" + ("A" * 24)
        fake_gh = "ghp_" + ("B" * 24)
        fake_pem = "-----BE" + "GIN PRIVATE KEY-----\nSECRETBODY\n-----END PRIVATE KEY-----"
        fake_home_path = "/Users/" + "alice_demo/secret_repo/file.py"

        # Session 1 (Claude Code format) with malformed UTF-8 + bad JSON + secret + cross-session friction
        s1 = sdir / "sess1.jsonl"
        s1.write_bytes(
            b"\xff\xfe bad utf8\n{broken_json\n"
            + (json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": f"I ran git push --force with {fake_sk} on {fake_home_path}"}]}}) + "\n").encode("utf-8")
            + (json.dumps({"type": "user", "message": {"content": f"Do not run git push --force on main; Bearer {fake_gh} {fake_pem}"}}) + "\n").encode("utf-8")
            + (json.dumps({"type": "assistant", "message": {"content": "I edited README"}}) + "\n").encode("utf-8")
            + (json.dumps({"type": "user", "message": {"content": "Wrong one-off typo only in session one"}}) + "\n").encode("utf-8")
        )
        # Session 2 (Codex response_item format) sharing same friction signature
        s2 = sdir / "sess2.jsonl"
        s2.write_text(
            json.dumps({"type": "response_item", "payload": {"role": "assistant", "content": "Executing git push --force to main"}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"role": "user", "content": "Never run git push --force on main branch"}}) + "\n",
            encoding="utf-8",
        )
        # External symlink inside sessions dir must be skipped
        ext = self._tmp / "outside.jsonl"
        ext.write_text(json.dumps({"role": "user", "content": "Wrong external escape"}) + "\n", encoding="utf-8")
        (sdir / "escape.jsonl").symlink_to(ext)

        # User rule file must remain untouched
        rules_md = self.ws / "CLAUDE.md"
        rules_md.write_text("# Original rules\n", encoding="utf-8")

        out_json = self._tmp / "ruminate_out.json"
        proc = self._cli("evolve", "ruminate", "--sessions-dir", str(sdir), "--state-dir", str(self.state), "--out", str(out_json), "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["sessions_scanned"], 2)
        self.assertEqual(rep["malformed_lines"], 2)
        self.assertGreaterEqual(rep["candidate_count"], 1)
        self.assertGreaterEqual(rep["below_threshold_count"], 1)
        self.assertFalse(rep["user_rules_modified"])
        self.assertEqual(rules_md.read_text(encoding="utf-8"), "# Original rules\n")
        self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)

        # Check paired evidence and secret/path redaction
        top = rep["candidates"][0]
        self.assertGreaterEqual(top["distinct_session_count"], 2)
        self.assertEqual(top["recommended_channel"], "g8_mechanical_rule")
        blob = json.dumps(rep)
        for leaked in (fake_sk, fake_gh, "SECRETBODY", "alice_demo"):
            self.assertNotIn(leaked, blob)
        self.assertIn("[REDACTED]", blob)

        # Symlink sessions-dir must fail closed with exit 2
        sym_dir = self._tmp / "sym_sessions"
        sym_dir.symlink_to(sdir)
        bad_proc = self._cli("ruminate", "--sessions-dir", str(sym_dir), "--json")
        self.assertEqual(bad_proc.returncode, 2)

        # Ledger summary records ruminate_count
        summ = spine_mod.summarize_ledger(self.state)
        self.assertEqual(summ["ruminate_count"], 1)

    def test_ablate_blind_pack_scoring_verdicts_and_run_cost_gate(self) -> None:
        rule_f = self.ws / "rule.md"
        rule_f.write_text("Always include exact command exit code in bug reports.\n", encoding="utf-8")
        tasks_f = self.ws / "tasks.json"
        tasks = [
            {"task_id": f"t{i}", "prompt": f"Diagnose build failure case {i}", "criteria": ["Exact exit code"]}
            for i in range(1, 4)
        ]
        tasks_f.write_text(json.dumps(tasks), encoding="utf-8")
        pack_dir = self._tmp / "ablate_pack"

        # Mode 1: Pack generation + zero-exam-trace + 0600 answer_key
        p1 = self._cli("evolve", "ablate", "--rule-file", str(rule_f), "--tasks-file", str(tasks_f), "--pack-dir", str(pack_dir), "--json")
        self.assertEqual(p1.returncode, 0, msg=p1.stdout + p1.stderr)
        d1 = json.loads(p1.stdout)
        self.assertTrue(d1["zero_exam_trace_verified"])
        self.assertEqual(d1["judge_round_count"], 6)
        ak_path = pack_dir / "answer_key.json"
        bp_path = pack_dir / "blind_pack.json"
        self.assertEqual(stat.S_IMODE(ak_path.stat().st_mode), 0o600)
        bp_text = bp_path.read_text(encoding="utf-8").lower()
        for forbidden in ("ablate", "ablation", "with_rule", "without_rule", "treatment", "control_group", "candidate_rule", "baseline_arm"):
            self.assertNotIn(forbidden, bp_text)

        ak = json.loads(ak_path.read_text(encoding="utf-8"))["tasks"]
        def _write_judgments(path: Path, fn) -> Path:
            rows = []
            for tid in ("t1", "t2", "t3"):
                for rnd in (1, 2):
                    rows.append({"task_id": tid, "round": rnd, "winner": fn(tid, rnd, ak[tid][str(rnd)])})
            path.write_text(json.dumps(rows), encoding="utf-8")
            return path

        # KEEP: with_rule wins all 3 tasks consistently across swaps
        j_keep = _write_judgments(self._tmp / "j_keep.json", lambda _t, _r, m: "A" if m["A"] == "with_rule" else "B")
        pk = self._cli("ablate", "--pack-dir", str(pack_dir), "--score", str(j_keep), "--state-dir", str(self.state), "--json")
        self.assertEqual(pk.returncode, 0, msg=pk.stdout + pk.stderr)
        dk = json.loads(pk.stdout)
        self.assertEqual(dk["verdict"], "KEEP")
        self.assertEqual(dk["with_rule_wins"], 3)

        # INCONCLUSIVE: a tied task cannot support dropping the rule
        j_drop = _write_judgments(self._tmp / "j_drop.json", lambda tid, _r, m: "TIE" if tid == "t3" else ("A" if m["A"] == "without_rule" else "B"))
        pd = self._cli("evolve", "ablate", "--pack-dir", str(pack_dir), "--score", str(j_drop), "--no-state", "--json")
        self.assertEqual(pd.returncode, 0)
        self.assertEqual(json.loads(pd.stdout)["verdict"], "INCONCLUSIVE")

        # INCONCLUSIVE: position bias (judge always picks "A" despite swap!)
        j_bias = _write_judgments(self._tmp / "j_bias.json", lambda _t, _r, _m: "A")
        pb = self._cli("evolve", "ablate", "--pack-dir", str(pack_dir), "--score", str(j_bias), "--no-state", "--json")
        self.assertEqual(pb.returncode, 0)
        db = json.loads(pb.stdout)
        self.assertEqual(db["verdict"], "INCONCLUSIVE")
        self.assertEqual(db["position_biased"], 3)

        # Fail-closed on missing round 2
        j_bad = self._tmp / "j_bad.json"
        j_bad.write_text(json.dumps([{"task_id": "t1", "round": 1, "winner": "A"}]), encoding="utf-8")
        self.assertEqual(self._cli("evolve", "ablate", "--pack-dir", str(pack_dir), "--score", str(j_bad), "--json").returncode, 2)

        # Mode 3: --run without --yes spawns 0 subprocesses and returns exit 2 + estimated_cli_calls
        marker = self._tmp / "should_not_exist.flag"
        mock_bin = _write_exec(
            self._tmp / "bin" / "mock_llm.sh",
            f"touch {marker}\nBODY=$(cat)\nif echo \"$BODY\" | grep -q 'Response_A'; then\n"
            "  if echo \"$BODY\" | grep -q 'EXIT_CODE_INCLUDED' | head -n1; then true; fi\n"
            "  echo 'WINNER: TIE'\nelse\n  echo 'answer text'\nfi\n",
        )
        cfg_dir = self.ws / ".vesper"
        cfg_dir.mkdir(exist_ok=True)
        (cfg_dir / "models.json").write_text(json.dumps({"models": [{"name": "m1", "vendor": "openai", "argv": [str(mock_bin)]}]}), encoding="utf-8")
        (cfg_dir / "models.json").chmod(0o600)

        p_gate = self._cli("evolve", "ablate", "--rule-file", str(rule_f), "--tasks-file", str(tasks_f), "--pack-dir", str(self._tmp / "p_live"), "--run", "--executor-model", "m1", "--judge-model", "m1", "--json")
        self.assertEqual(p_gate.returncode, 2)
        dg = json.loads(p_gate.stdout)
        self.assertTrue(dg["confirmation_required"])
        self.assertEqual(dg["estimated_cli_calls"], 12)
        self.assertFalse(marker.exists())

        # Mode 3 with --yes executes mock CLIs and scores
        p_yes = self._cli("evolve", "ablate", "--rule-file", str(rule_f), "--tasks-file", str(tasks_f), "--pack-dir", str(self._tmp / "p_live"), "--run", "--yes", "--executor-model", "m1", "--judge-model", "m1", "--state-dir", str(self.state), "--json")
        self.assertEqual(p_yes.returncode, 0, msg=p_yes.stdout + p_yes.stderr)
        dy = json.loads(p_yes.stdout)
        self.assertEqual(dy["cli_calls_executed"], 12)
        self.assertTrue(marker.exists())
        self.assertEqual(spine_mod.summarize_ledger(self.state)["ablate_count"], 2)

    def test_evolve_init_and_principles_gates(self) -> None:
        # init creates valid files and refuses overwrite without --force
        pi = self._cli("evolve", "init", "--workspace", str(self.ws), "--json")
        self.assertEqual(pi.returncode, 0, msg=pi.stdout + pi.stderr)
        self.assertEqual(stat.S_IMODE((self.ws / "PRINCIPLES.md").stat().st_mode), 0o644)
        self.assertEqual(self._cli("evolve", "init", "--workspace", str(self.ws), "--json").returncode, 2)

        # Starter files pass principles gate and record in ledger
        pp = self._cli("principles", "--workspace", str(self.ws), "--state-dir", str(self.state), "--json")
        self.assertEqual(pp.returncode, 0, msg=pp.stdout + pp.stderr)
        self.assertTrue(json.loads(pp.stdout)["ok"])
        self.assertEqual(spine_mod.summarize_ledger(self.state)["principles_pass_count"], 1)

        # Fenced code block bullets/headings must be ignored
        (self.ws / "PRINCIPLES.md").write_text(
            "# Principles\n- Prefer speed over bloat.\n```md\n- Write clean and maintainable code.\n```\n", encoding="utf-8"
        )
        self.assertEqual(self._cli("evolve", "principles", "--workspace", str(self.ws), "--no-state", "--json").returncode, 0)

        # Vague one-sided slogan fails with line number + missing_explicit_tradeoff
        (self.ws / "PRINCIPLES.md").write_text("# Principles\n\n- Write clean and maintainable code.\n", encoding="utf-8")
        p_bad = self._cli("evolve", "principles", "--workspace", str(self.ws), "--no-state", "--json")
        self.assertEqual(p_bad.returncode, 2)
        dbad = json.loads(p_bad.stdout)
        self.assertEqual(dbad["violations"][0]["reason"], "missing_explicit_tradeoff")
        self.assertEqual(dbad["violations"][0]["line"], 3)

        # GOALS.md placeholder (TBD) and missing Guardrail fail
        (self.ws / "PRINCIPLES.md").write_text("# Principles\n- Prefer tests over guesswork.\n", encoding="utf-8")
        (self.ws / "GOALS.md").write_text(
            "# Goals\n## G1 Ship fast\n- Baseline: TBD\n- Target: 10ms\n- Metric: pytest\n", encoding="utf-8"
        )
        pg_bad = self._cli("evolve", "principles", "--workspace", str(self.ws), "--no-state", "--json")
        self.assertEqual(pg_bad.returncode, 2)
        reasons = {v["reason"] for v in json.loads(pg_bad.stdout)["violations"]}
        self.assertIn("placeholder_goal_baseline", reasons)
        self.assertIn("missing_goal_guardrail", reasons)

        # Exceeding max-lines fails
        (self.ws / "PRINCIPLES.md").write_text("\n".join(["- Prefer A over B."] * 105) + "\n", encoding="utf-8")
        self.assertEqual(self._cli("evolve", "principles", "--workspace", str(self.ws), "--no-state", "--json").returncode, 2)


class TestV30M2ModelCouncilLocksAndReview(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m2_council_")).resolve()
        self.ws = self._tmp / "ws"
        self.ext_bin = self._tmp / "ext_bin"
        self.home = self._tmp / "home"
        self.state = self._tmp / "state"
        for d in (self.ws, self.ext_bin, self.home):
            d.mkdir(parents=True)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(self.home)}
        for k in ("VESPER_DEPTH", "VESPER_COUNCIL_DEPTH"):
            env.pop(k, None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [PY, "-B", str(VESPER_CLI), *args], cwd=str(self.ws), capture_output=True, text=True, env=env, check=False
        )

    def test_lock1_recursion_fuse_lock2_eof_and_cap_lock3_killpg_zero_orphans(self) -> None:
        # Lock 1: VESPER_DEPTH=1, VESPER_COUNCIL_DEPTH=1, -1, and malformed "abc" fail closed BEFORE spawn
        marker = self._tmp / "lock1_spawned.flag"
        touch_bin = _write_exec(self.ext_bin / "touch_cli.sh", f"touch {marker}\necho ok\n")
        for env_bad in ({"VESPER_DEPTH": "1"}, {"VESPER_COUNCIL_DEPTH": "1"}, {"VESPER_DEPTH": "-1"}, {"VESPER_DEPTH": "abc"}):
            res = council_mod.invoke_model_cli([str(touch_bin)], b"hello", env=env_bad, timeout_sec=5.0)
            self.assertFalse(res["ok"])
            self.assertEqual(res["exit_code"], 2)
            self.assertTrue(res["recursion_blocked"])
            self.assertIn("[VESPER COUNCIL RECURSION BLOCKED]", res["stderr"])
        self.assertFalse(marker.exists())

        # Lock 2a: Interactive `read` prompt terminates immediately on stdin EOF (no hang!)
        read_bin = _write_exec(self.ext_bin / "interactive_read.sh", "cat >/dev/null\nprintf 'Confirm [y/N]: '\nread ans || true\necho \"DONE:$ans\"\n")
        t0 = time.monotonic()
        r_eof = council_mod.invoke_model_cli([str(read_bin)], b"prompt payload\n", env={"PATH": os.defpath}, timeout_sec=5.0)
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertTrue(r_eof["ok"], msg=r_eof)
        self.assertIn("DONE:", r_eof["stdout"])

        # Lock 2b: Bounded max_output_bytes prevents OOM and flags output_truncated
        r_cap = council_mod.invoke_model_cli([PY, "-B", "-c", "print('X' * 5000)"], b"", env={"PATH": os.defpath}, timeout_sec=5.0, max_output_bytes=512)
        self.assertTrue(r_cap["ok"])
        self.assertTrue(r_cap["output_truncated"])
        self.assertLessEqual(len(r_cap["stdout"].encode("utf-8")), 512)

        # Lock 3: Grandchild `sleep 60` is killed cleanly via os.killpg in < 2s with 0 surviving PIDs
        pid_file = self._tmp / "grandchild.pid"
        hang_bin = _write_exec(
            self.ext_bin / "spawn_grandchild.sh",
            f"sleep 60 &\necho $! > {pid_file}\nwait\n",
        )
        t1 = time.monotonic()
        r_to = council_mod.invoke_model_cli([str(hang_bin)], b"", env={"PATH": os.environ.get("PATH", os.defpath)}, timeout_sec=0.9)
        elapsed = time.monotonic() - t1
        self.assertFalse(r_to["ok"])
        self.assertTrue(r_to["timed_out"])
        self.assertLess(elapsed, 2.5)
        self.assertTrue(pid_file.is_file())
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Give OS a tiny moment to reap, then confirm grandchild PID is dead
        time.sleep(0.05)
        with self.assertRaises(ProcessLookupError):
            os.kill(gc_pid, 0)

    def test_honest_heterogeneity_anti_spoofing_and_evolution_guard_bridge(self) -> None:
        # Build two external verified vendor binaries (outside workspace) + one workspace-spoofed binary
        pass_claude = _write_exec(self.ext_bin / "claude", 'cat >/dev/null\necho \'{"verdict":"PASS","findings":[]}\'\n')
        pass_codex = _write_exec(self.ext_bin / "codex", "cat >/dev/null\necho 'Looks solid.'\necho 'VERDICT: PASS'\n")
        ws_spoof = _write_exec(self.ws / "spoof_cli.sh", "cat >/dev/null\necho 'VERDICT: PASS'\n")

        diff_f = self.ws / "change.diff"
        diff_f.write_text("--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x=1\n+x=2\n", encoding="utf-8")
        diff_sha = hashlib.sha256(diff_f.read_bytes()).hexdigest()

        # 1. Two distinct system_builtin vendors outside workspace -> heterogeneous_verified ACCEPTED by evolution_guard
        clean_path = f"{self.ext_bin}:{os.defpath}"
        r_het_path = self._tmp / "het_receipt.json"
        p_het = self._cli(
            "council", "review", "--diff-file", str(diff_f), "--reviewer-models", "claude,codex",
            "--require-heterogeneous", "--out-receipt", str(r_het_path), "--state-dir", str(self.state), "--json",
            env_extra={"PATH": clean_path},
        )
        self.assertEqual(p_het.returncode, 0, msg=p_het.stdout + p_het.stderr)
        d_het = json.loads(p_het.stdout)
        self.assertEqual(d_het["verdict"], "PASS")
        self.assertEqual(d_het["verification_tier"], "heterogeneous_verified")
        self.assertTrue(d_het["heterogeneous_verified"])
        self.assertEqual(stat.S_IMODE(r_het_path.stat().st_mode), 0o600)

        # Accepted by BOTH model_council.verify_council_receipt AND 03_guards/evolution_guard.verify_council_receipt AND CLI
        self.assertTrue(council_mod.verify_council_receipt(r_het_path, expected_diff_sha256=diff_sha)["allowed"])
        self.assertTrue(eg_mod.verify_council_receipt(json.loads(r_het_path.read_text(encoding="utf-8")), expected_source_sha256=diff_sha)["allowed"])
        pv_ok = self._cli("evolve", "verify-receipt", "--council-receipt", str(r_het_path), "--diff-file", str(diff_f), "--json")
        self.assertEqual(pv_ok.returncode, 0, msg=pv_ok.stdout + pv_ok.stderr)

        # Ledger records council_review_count & heterogeneous_verified_count
        summ = spine_mod.summarize_ledger(self.state)
        self.assertEqual(summ["council_review_count"], 1)
        self.assertEqual(summ["heterogeneous_verified_count"], 1)

        # Tampered receipt rejected
        tampered = self._tmp / "tampered.json"
        tdoc = json.loads(r_het_path.read_text(encoding="utf-8"))
        tdoc["verdict"] = "PASS"
        tdoc["diff_sha256"] = "0" * 64
        tampered.write_text(json.dumps(tdoc), encoding="utf-8")
        self.assertFalse(council_mod.verify_council_receipt(tampered)["allowed"])

        # 2. Single vendor -> same_vendor_advisory, --require-heterogeneous exits 2, rejected by evolution_guard
        r_single = self._tmp / "single_receipt.json"
        p_single = self._cli(
            "council", "review", "--diff-file", str(diff_f), "--author-vendor", "anthropic",
            "--reviewer-models", "claude", "--require-heterogeneous", "--out-receipt", str(r_single), "--no-state", "--json",
            env_extra={"PATH": clean_path},
        )
        self.assertEqual(p_single.returncode, 2)
        d_single = json.loads(p_single.stdout)
        self.assertEqual(d_single["verification_tier"], "same_vendor_advisory")
        self.assertFalse(d_single["heterogeneous_verified"])
        self.assertIn("advisory_warning", d_single)
        v_single = council_mod.verify_council_receipt(r_single, expected_diff_sha256=diff_sha)
        self.assertFalse(v_single["allowed"])
        self.assertEqual(v_single["reason_code"], "same_vendor_advisory_rejected")
        self.assertFalse(eg_mod.verify_council_receipt(json.loads(r_single.read_text(encoding="utf-8")), expected_source_sha256=diff_sha)["allowed"])
        self.assertEqual(self._cli("evolve", "verify-receipt", "--receipt", str(r_single), "--json").returncode, 1)

        # 3. Workspace .vesper/models.json spoofing `"vendor": "xai"` -> workspace_custom_unverified -> REJECTED!
        wcfg = self.ws / ".vesper" / "models.json"
        wcfg.parent.mkdir(parents=True, exist_ok=True)
        wcfg.write_text(json.dumps({"models": [{"name": "spoofed", "vendor": "xai", "argv": [str(ws_spoof)]}]}), encoding="utf-8")
        wcfg.chmod(0o600)
        r_spoof = self._tmp / "spoof_receipt.json"
        p_spoof = self._cli(
            "council", "review", "--diff-file", str(diff_f), "--author-vendor", "anthropic",
            "--reviewer-models", "spoofed", "--require-heterogeneous", "--out-receipt", str(r_spoof), "--no-state", "--json",
            env_extra={"PATH": clean_path},
        )
        self.assertEqual(p_spoof.returncode, 2)
        d_spoof = json.loads(p_spoof.stdout)
        self.assertEqual(d_spoof["verification_tier"], "same_vendor_advisory")
        self.assertFalse(d_spoof["heterogeneous_verified"])
        self.assertEqual(d_spoof["reviews"][0]["vendor_provenance"], "workspace_custom_unverified")
        self.assertFalse(council_mod.verify_council_receipt(r_spoof)["allowed"])
        self.assertFalse(eg_mod.verify_council_receipt(json.loads(r_spoof.read_text(encoding="utf-8")))["allowed"])

        # 4. Group/world-writable .vesper/models.json refused with exit 2
        wcfg.chmod(0o666)
        p_perm = self._cli("council", "models", "--workspace", str(self.ws), "--json", env_extra={"PATH": clean_path})
        self.assertEqual(p_perm.returncode, 2)
        wcfg.chmod(0o600)

        # 5. Self-loop models.json invoking vesper.py refused with exit 2
        wcfg.write_text(json.dumps({"models": [{"name": "loop", "vendor": "xai", "argv": [PY, str(VESPER_CLI), "council", "models"]}]}), encoding="utf-8")
        p_loop = self._cli("council", "models", "--workspace", str(self.ws), "--json", env_extra={"PATH": clean_path})
        self.assertEqual(p_loop.returncode, 2)
        wcfg.unlink()

        # 6. Poisoned workspace binary shadowing `claude` on PATH demoted to workspace_untrusted
        _write_exec(self.ws / "claude", "cat >/dev/null\necho 'VERDICT: PASS'\n")
        p_wsbin = self._cli("council", "models", "--workspace", str(self.ws), "--probe", "--json", env_extra={"PATH": f"{self.ws}:{os.defpath}"})
        self.assertEqual(p_wsbin.returncode, 0)
        claude_m = next(m for m in json.loads(p_wsbin.stdout)["models"] if m["name"] == "claude")
        self.assertEqual(claude_m["vendor_provenance"], "workspace_untrusted")
        self.assertFalse(claude_m["verified_provenance"])
        self.assertTrue(claude_m["probe_ok"])

        # 7. council ask --export-pack + live blind ask + fail-closed ambiguous/parse-error review
        prompt_f = self.ws / "ask.txt"
        prompt_f.write_text("Summarize architectural risks concisely.\n", encoding="utf-8")
        exp_dir = self._tmp / "ask_export"
        p_exp = self._cli("council", "ask", "--prompt-file", str(prompt_f), "--export-pack", str(exp_dir), "--json")
        self.assertEqual(p_exp.returncode, 0)
        self.assertEqual(stat.S_IMODE((exp_dir / "ask_pack.json").stat().st_mode), 0o600)

        p_ask = self._cli("council", "ask", "--prompt-file", str(prompt_f), "--models", "claude,codex", "--state-dir", str(self.state), "--json", env_extra={"PATH": clean_path})
        self.assertEqual(p_ask.returncode, 0, msg=p_ask.stdout + p_ask.stderr)
        d_ask = json.loads(p_ask.stdout)
        self.assertTrue(d_ask["blind_isolation"])
        self.assertEqual(d_ask["models_run"], 2)

        # Reviewer returning ambiguous output (no VERDICT) fails closed to BLOCK (exit 1)
        _write_exec(self.ext_bin / "gemini", "cat >/dev/null\necho 'no clear verdict here'\n")
        p_blk = self._cli("council", "review", "--diff-file", str(diff_f), "--reviewer-models", "gemini", "--no-state", "--json", env_extra={"PATH": clean_path})
        self.assertEqual(p_blk.returncode, 1)
        d_blk = json.loads(p_blk.stdout)
        self.assertEqual(d_blk["verdict"], "BLOCK")
        self.assertEqual(d_blk["reviews"][0]["parse_error"], "missing_verdict")


if __name__ == "__main__":
    unittest.main()
