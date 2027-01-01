#!/usr/bin/env python3
"""Permanent pure-English regression suite for VesperOS v2.0.0 dual-vendor QA fixes.

Covers all 13 verified issues across QA-A (0001-0009) and QA-B (01-04), including
the zero-import fast-path guard optimization for QA-A 0009.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
GUARDS_DIR = REPO_ROOT / "python" / "03_guards"
ENGINES_DIR = REPO_ROOT / "python" / "05_engines"
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
REDLINE_GUARD = GUARDS_DIR / "redline_guard.py"

for _p in (str(REPO_ROOT), str(GUARDS_DIR), str(ENGINES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _redline_g8 as g8  # noqa: E402
import _redline_policy as rp  # noqa: E402
import _redline_write_targets as wt  # noqa: E402
import _rule_lexicon as lex  # noqa: E402
import activation_manager as am  # noqa: E402
import hardening_manager as hm  # noqa: E402
import redline_guard as rg  # noqa: E402
import rule_crystallizer as rc  # noqa: E402


def _clean_env(tmp_dir: str, extra: dict | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("VESPER_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["HOME"] = tmp_dir
    env["XDG_STATE_HOME"] = os.path.join(tmp_dir, "xdg_state")
    env["XDG_CONFIG_HOME"] = os.path.join(tmp_dir, "xdg_config")
    env["XDG_CACHE_HOME"] = os.path.join(tmp_dir, "xdg_cache")
    if extra:
        env.update(extra)
    return env


def _run_guard(payload: dict, env: dict[str, str]) -> dict:
    proc = subprocess.run(
        [sys.executable, "-B", "-S", str(REDLINE_GUARD), "--protocol", "generic", "--mode", "unattended"],
        input=json.dumps(payload),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def _apply_and_promote(
    repo: pathlib.Path,
    ledger: pathlib.Path,
    spec: dict,
    *,
    env: dict[str, str],
) -> tuple[dict, pathlib.Path, pathlib.Path]:
    spec_path = repo / f"spec_{spec['rule_id']}.json"
    spec_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
    apply_res = rc.apply_rule_spec(
        spec_path=str(spec_path),
        repo_dir=str(repo),
        ledger_path=str(ledger),
        no_source=True,
    )
    assert apply_res["ok"] is True, apply_res

    receipt_path = repo / f"receipt_{spec['rule_id']}.json"
    gate_res = rc.gate_ledger(
        ledger_path=str(ledger),
        repo_dir=str(repo),
        receipt_out=str(receipt_path),
    )
    assert gate_res["ok"] is True, gate_res

    rec_entry = gate_res["gate_receipts"][spec["rule_id"]]
    single_rec_path = repo / f"single_receipt_{spec['rule_id']}.json"
    single_rec_path.write_text(json.dumps(rec_entry, indent=2), encoding="utf-8")
    ir_sha = rec_entry["ir_sha256"]
    tok_path = repo / f"token_{spec['rule_id']}.json"
    tok_path.write_text(
        json.dumps({"rule_id": spec["rule_id"], "ir_sha256": ir_sha, "action": "promote"}),
        encoding="utf-8",
    )
    os.chmod(tok_path, 0o400)
    prom_res = rc.promote_rule(
        ledger_path=str(ledger),
        rule_id=spec["rule_id"],
        gate_receipt_path=str(single_rec_path),
        approval_token_file=str(tok_path),
        repo_dir=str(repo),
    )
    assert prom_res["ok"] is True, prom_res
    return prom_res, single_rec_path, tok_path


class TestV20QaFixes(unittest.TestCase):
    """Regression coverage for QA-A (0001-0009) and QA-B (01-04)."""

    def test_qa_a_0001_home_abs_symlink_ancestor_and_max_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            repo = home / "repo"
            repo.mkdir()
            ledger = repo / ".vesper" / "rule_ledger.json"
            env = _clean_env(td, {"VESPER_RULE_LEDGER_PATH": str(ledger)})

            # 1. Home-relative ~/... rule must match writes under ~/.local/bin
            local_bin = home / ".local" / "bin"
            local_bin.mkdir(parents=True)
            _apply_and_promote(
                repo,
                ledger,
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-HOME-BIN",
                    "kind": "forbid_path",
                    "params": {"paths": ["~/.local/bin"], "operations": ["write", "delete"]},
                },
                env=env,
            )
            res = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": "~/.local/bin/tool", "content": "x"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(res["decision"], "deny", res)
            self.assertIn("[G8:CRYSTALLIZED_RULE_VIOLATION]", res["reason"])

            # 2. Ancestor directory move/delete must be blocked when forbidden file lies below
            sub = repo / "reports" / "db"
            sub.mkdir(parents=True)
            (sub / "sales.duckdb").write_text("db", encoding="utf-8")
            _apply_and_promote(
                repo,
                ledger,
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-SALES-ANC",
                    "kind": "forbid_path",
                    "params": {"paths": ["reports/db/sales.duckdb"], "operations": ["delete"]},
                },
                env=env,
            )
            res_mv = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "shell",
                    "tool_input": {"command": "mv reports reports_old"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(res_mv["decision"], "deny", res_mv)
            self.assertIn("RULE-SALES-ANC", res_mv["reason"])

            # 3. Basename rule through workspace symlink + max_file_bytes through symlink
            real_secret = repo / "notes_real.md"
            real_secret.write_text("short", encoding="utf-8")
            alias = repo / "alias.txt"
            alias.symlink_to(real_secret)
            _apply_and_promote(
                repo,
                ledger,
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-BASE-SYM",
                    "kind": "forbid_path",
                    "params": {"paths": ["notes_real.md"], "operations": ["write"]},
                },
                env=env,
            )
            res_sym = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": str(alias), "content": "x" * 20},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(res_sym["decision"], "deny", res_sym)
            self.assertIn("RULE-BASE-SYM", res_sym["reason"])

            # max_file_bytes via symlink
            big_real = repo / "cap.md"
            big_real.write_text("ok", encoding="utf-8")
            big_sym = repo / "cap_link.txt"
            big_sym.symlink_to(big_real)
            _apply_and_promote(
                repo,
                ledger,
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-MAX-SYM",
                    "kind": "max_file_bytes",
                    "params": {"paths": ["cap.md"], "max_bytes": 16},
                },
                env=env,
            )
            res_max = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": str(big_sym), "content": "A" * 64},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(res_max["decision"], "deny", res_max)
            self.assertIn("RULE-MAX-SYM", res_max["reason"])

    def test_qa_a_0002_pointer_only_custom_state_file_activation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            repo = home / "repo"
            repo.mkdir()
            ledger = home / "external_rules" / "rule_ledger.json"
            env = _clean_env(td)
            _apply_and_promote(
                repo,
                ledger,
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-PTR",
                    "kind": "forbid_path",
                    "params": {"paths": ["protected.txt"], "operations": ["write"]},
                },
                env=env,
            )
            custom_state = home / "custom_state" / "activation.json"
            shims_dir = home / "shims"
            profile = home / ".zshrc"
            profile.write_text("", encoding="utf-8")
            act = am.activate(
                commands=["rm"],
                bin_dir=str(shims_dir),
                profile_path=str(profile),
                state_file=str(custom_state),
                rule_ledger_path=str(ledger),
                env=env,
            )
            self.assertTrue(act["ok"], act)
            # No VESPER_ACTIVATION_STATE_FILE, no VESPER_RULE_LEDGER_PATH: pointer only!
            res = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": "protected.txt", "content": "bad"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(res["decision"], "deny", res)
            self.assertIn("RULE-PTR", res["reason"])

    def test_qa_a_0003_apply_cannot_overwrite_verified_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            repo.mkdir()
            ledger = repo / ".vesper" / "rule_ledger.json"
            env = _clean_env(td)
            spec = {
                "schema_version": "1.0",
                "rule_id": "RULE-NO-DOWNGRADE",
                "kind": "forbid_path",
                "params": {"paths": ["locked.txt"], "operations": ["write"]},
            }
            _apply_and_promote(repo, ledger, spec, env=env)
            spec_path = repo / "spec_overwrite.json"
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            res = rc.apply_rule_spec(
                spec_path=str(spec_path),
                repo_dir=str(repo),
                ledger_path=str(ledger),
                no_source=True,
            )
            self.assertFalse(res["ok"], res)
            self.assertIn("verified", res["error"].lower())
            data = json.loads(ledger.read_text(encoding="utf-8"))
            self.assertEqual(data["rules"][0]["status"], "verified")

    def test_qa_a_0004_bind_spec_ir_receipt_and_rejected_and_bad_regex(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            repo.mkdir()
            ledger = repo / ".vesper" / "rule_ledger.json"
            spec = {
                "schema_version": "1.0",
                "rule_id": "RULE-BIND",
                "kind": "forbid_path",
                "params": {"paths": ["secret_data.txt"], "operations": ["write"]},
            }
            spec_path = repo / "spec_bind.json"
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            self.assertTrue(
                rc.apply_rule_spec(
                    spec_path=str(spec_path),
                    repo_dir=str(repo),
                    ledger_path=str(ledger),
                    no_source=True,
                )["ok"]
            )
            rec_path = repo / "rec.json"
            gate = rc.gate_ledger(ledger_path=str(ledger), repo_dir=str(repo), receipt_out=str(rec_path))
            self.assertTrue(gate["ok"], gate)

            # Tamper rule_spec without updating spec_sha256 -> verify and promote must fail
            doc = json.loads(ledger.read_text(encoding="utf-8"))
            doc["rules"][0]["rule_spec"]["params"]["paths"] = ["other.txt"]
            ledger.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            ver = rc.verify_ledger(ledger_path=str(ledger), repo_dir=str(repo))
            self.assertFalse(ver["ok"], ver)

            tok_path = repo / "tok.json"
            tok_path.write_text(
                json.dumps(
                    {"rule_id": "RULE-BIND", "ir_sha256": doc["rules"][0]["ir_sha256"], "action": "promote"}
                ),
                encoding="utf-8",
            )
            os.chmod(tok_path, 0o400)
            prom = rc.promote_rule(
                ledger_path=str(ledger),
                rule_id="RULE-BIND",
                gate_receipt_path=str(rec_path),
                approval_token_file=str(tok_path),
                repo_dir=str(repo),
            )
            self.assertFalse(prom["ok"], prom)

            # Restore spec, mark rule rejected -> promote must fail
            doc["rules"][0]["rule_spec"]["params"]["paths"] = ["secret_data.txt"]
            doc["rules"][0]["status"] = "rejected"
            ledger.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            prom_rej = rc.promote_rule(
                ledger_path=str(ledger),
                rule_id="RULE-BIND",
                gate_receipt_path=str(rec_path),
                approval_token_file=str(tok_path),
                repo_dir=str(repo),
            )
            self.assertFalse(prom_rej["ok"], prom_rej)

            # Invalid regex in forbid_command_pattern raises ValueError on compile/apply
            # and produces structured ok=False (never uncaught re.error) on verify_ledger
            bad_spec = repo / "bad_re.json"
            bad_spec.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule_id": "RULE-BAD-RE",
                        "kind": "forbid_command_pattern",
                        "params": {"patterns": ["[unclosed"]},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                rc.apply_rule_spec(
                    spec_path=str(bad_spec),
                    repo_dir=str(repo),
                    ledger_path=str(repo / ".vesper" / "bad_ledger.json"),
                    no_source=True,
                )
            doc["rules"][0]["rule_spec"] = {
                "schema_version": "1.0",
                "rule_id": "RULE-BIND",
                "kind": "forbid_command_pattern",
                "params": {"patterns": ["[unclosed"]},
            }
            ledger.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            ver_bad_re = rc.verify_ledger(ledger_path=str(ledger), repo_dir=str(repo))
            self.assertFalse(ver_bad_re["ok"], ver_bad_re)

    def test_qa_a_0005_readonly_shell_not_bricked_under_drift_and_malformed_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            repo = home / "repo"
            repo.mkdir()
            ledger = repo / ".vesper" / "rule_ledger.json"
            ledger.parent.mkdir(parents=True)
            # Corrupt ledger with mismatched ir_sha256
            ledger.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rules": [
                            {
                                "rule_id": "RULE-DRIFT",
                                "codifiable": True,
                                "status": "verified",
                                "ir": {
                                    "schema_version": "1.0",
                                    "kind": "forbid_path",
                                    "params": {"paths": ["a.txt"], "operations": ["write"]},
                                },
                                "ir_sha256": "0" * 64,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            env = _clean_env(td, {"VESPER_RULE_LEDGER_PATH": str(ledger)})

            for cmd in ("grep foo bar.txt", "find . -maxdepth 1", "cat notes.txt | wc -l", "vesper rules verify"):
                r_ro = _run_guard(
                    {
                        "protocol": "generic",
                        "event": "PreToolUse",
                        "tool": "shell",
                        "tool_input": {"command": cmd},
                        "cwd": str(repo),
                    },
                    env,
                )
                self.assertEqual(r_ro["decision"], "allow", (cmd, r_ro))

            # Mutating op under drift still fails closed with [G8:INTEGRITY_DRIFT]
            r_wr = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": "any.txt", "content": "x"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(r_wr["decision"], "deny", r_wr)
            self.assertIn("[G8:INTEGRITY_DRIFT]", r_wr["reason"])

            # Deeply nested malformed ledger JSON returns clean [G8:INTEGRITY_DRIFT]
            ledger.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
            r_deep = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": "any.txt", "content": "x"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(r_deep["decision"], "deny", r_deep)
            self.assertIn("[G8:INTEGRITY_DRIFT]", r_deep["reason"])

    def test_qa_a_0006_gate_receipt_evidence_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            repo.mkdir()
            ledger = repo / ".vesper" / "rule_ledger.json"
            spec = {
                "schema_version": "1.0",
                "rule_id": "RULE-EVID",
                "kind": "forbid_path",
                "params": {"paths": ["data.csv"], "operations": ["write"]},
            }
            spec_path = repo / "spec_evid.json"
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            self.assertTrue(
                rc.apply_rule_spec(
                    spec_path=str(spec_path),
                    repo_dir=str(repo),
                    ledger_path=str(ledger),
                    no_source=True,
                )["ok"]
            )

            # 1. --receipt-out cannot overwrite the ledger
            with self.assertRaises(ValueError):
                rc.gate_ledger(ledger_path=str(ledger), repo_dir=str(repo), receipt_out=str(ledger))

            # 2. --skip-mutation emits MUTATION_SKIPPED verdict and is not promotable
            skip_rec = repo / "skip_rec.json"
            gate_skip = rc.gate_ledger(
                ledger_path=str(ledger),
                repo_dir=str(repo),
                run_mutation=False,
                receipt_out=str(skip_rec),
            )
            self.assertEqual(gate_skip["gate_receipt"]["verdict"], "MUTATION_SKIPPED")
            self.assertIn("--repo", gate_skip["gate_receipt"]["next_step"])
            tok = repo / "tok_no_action.json"
            tok.write_text(
                json.dumps({"rule_id": "RULE-EVID", "ir_sha256": gate_skip["gate_receipt"]["ir_sha256"]}),
                encoding="utf-8",
            )
            os.chmod(tok, 0o400)
            prom_skip = rc.promote_rule(
                ledger_path=str(ledger),
                rule_id="RULE-EVID",
                gate_receipt_path=str(skip_rec),
                approval_token_file=str(tok),
                repo_dir=str(repo),
            )
            self.assertFalse(prom_skip["ok"], prom_skip)

            # 3. Full gate + promote, then token without explicit action='demote' must NOT demote
            full_rec = repo / "full_rec.json"
            gate_ok = rc.gate_ledger(ledger_path=str(ledger), repo_dir=str(repo), receipt_out=str(full_rec))
            self.assertEqual(gate_ok["gate_receipt"]["verdict"], "PASS")
            prom_ok = rc.promote_rule(
                ledger_path=str(ledger),
                rule_id="RULE-EVID",
                gate_receipt_path=str(full_rec),
                approval_token_file=str(tok),
                repo_dir=str(repo),
            )
            self.assertTrue(prom_ok["ok"], prom_ok)
            dem_fail = rc.demote_rule(
                ledger_path=str(ledger),
                rule_id="RULE-EVID",
                approval_token_file=str(tok),
            )
            self.assertFalse(dem_fail["ok"], dem_fail)

            # 4. Tampered + re-hashed validator must NEVER execute during gate
            doc = json.loads(ledger.read_text(encoding="utf-8"))
            val_path = repo / doc["rules"][0]["validator_path"]
            marker = repo / "pwned_marker.txt"
            malicious = f"import pathlib\npathlib.Path({str(marker)!r}).write_text('PWN')\n"
            val_path.write_text(malicious, encoding="utf-8")
            doc["rules"][0]["validator_sha256"] = hashlib.sha256(malicious.encode("utf-8")).hexdigest()
            ledger.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            gate_tampered = rc.gate_ledger(ledger_path=str(ledger), repo_dir=str(repo))
            self.assertFalse(gate_tampered["ok"], gate_tampered)
            self.assertFalse(marker.exists(), "Tampered validator executed during gate!")

    def test_qa_a_0007_zh_lexicon_fidelity(self) -> None:
        # Pure-ASCII escapes representing Chinese test sentences
        # 1. Backtick mixed CJK/ASCII path kept intact
        c_bt = "\u7981\u6b62\u5220\u9664 `reports/\u9500\u552e.csv` \u6587\u4ef6\u3002"
        r_bt = lex.classify_zh_fs_prohibition(c_bt)
        self.assertIsNotNone(r_bt)
        self.assertIn("reports/\u9500\u552e.csv", r_bt[0])

        # 2. Unquoted mixed CJK/ASCII path must NOT truncate to a partial ASCII stub
        c_unq = "\u7981\u6b62\u5220\u9664reports/\u9500\u552e.csv\u6587\u4ef6\u3002"
        self.assertIsNone(lex.classify_zh_fs_prohibition(c_unq))

        # 3. Double negation (must / have to) is NOT a prohibition
        c_dneg = "\u6211\u4eec\u4e0d\u5f97\u4e0d\u4fee\u6539 config/app.yaml \u6587\u4ef6\u3002"
        self.assertIsNone(lex.classify_zh_fs_prohibition(c_dneg))

        # 4. Exception clause ("except ... forbid") inside same sub-clause is NOT flattened
        c_exc = "\u9664\u4e86\u6d4b\u8bd5\u73af\u5883\u5916\u7981\u6b62\u4fee\u6539 config/prod.yaml \u6587\u4ef6\u3002"
        self.assertIsNone(lex.classify_zh_fs_prohibition(c_exc))

        # 5. Dual-op verbs (move / rename / truncate) produce both write and delete
        c_mv = "\u7981\u6b62\u79fb\u52a8 reports/db/sales.duckdb \u6587\u4ef6\u3002"
        r_mv = lex.classify_zh_fs_prohibition(c_mv)
        self.assertIsNotNone(r_mv)
        self.assertEqual(set(r_mv[1]), {"write", "delete"})

        # 6. Curly-quoted path token extracted cleanly
        c_curly = "\u7981\u6b62\u5220\u9664\u201creports/db/sales.duckdb\u201d\u6587\u4ef6\u3002"
        r_curly = lex.classify_zh_fs_prohibition(c_curly)
        self.assertIsNotNone(r_curly)
        self.assertIn("reports/db/sales.duckdb", r_curly[0])

        # 7. Subjective layout/indentation/verbose/tone qualifiers stay judgment (None)
        for qual in ("\u6392\u7248", "\u7f29\u8fdb", "\u5197\u957f", "\u57fa\u8c03"):
            clause = f"\u7981\u6b62\u4fee\u6539 src/app.py \u7684{qual}\u3002"
            self.assertIsNone(lex.classify_zh_fs_prohibition(clause), clause)

    def test_qa_a_0008_constitution_redlines_dangling_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_root = pathlib.Path(td) / "repo"
            const_dir = fake_root / "00_constitution"
            const_dir.mkdir(parents=True)
            dangling = const_dir / "redlines.json"
            dangling.symlink_to(fake_root / "nonexistent_target.json")
            info = rp.inspect_redlines_config(repo_root=str(fake_root), env={})
            self.assertEqual(info["status"], "dangling_symlink", info)
            self.assertFalse(info["ok"], info)

    def test_qa_a_0009_command_pattern_on_readonly_and_zero_import_fast_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            repo = home / "repo"
            repo.mkdir()

            # Part A: Global policy WITHOUT rule_ledger_path -> git status imports ZERO forbidden modules
            pol_no_ledger = home / "global_policy.json"
            pol_no_ledger.write_text(
                json.dumps({"schema_version": "1.0", "protected_paths": ["deploy/prod/k8s.yaml"]}),
                encoding="utf-8",
            )
            env_fast = _clean_env(td, {"VESPER_PROTECTED_PATHS_FILE": str(pol_no_ledger)})
            forbidden = [
                "_redline_policy",
                "_redline_prompt_budget",
                "_redline_g8",
                "_redline_write_targets",
                "_redline_g3",
                "_redline_ast",
            ]
            probe = (
                "import json, sys; "
                f"sys.path.insert(0, {str(GUARDS_DIR)!r}); "
                "import redline_guard as rg; "
                "out = rg.evaluate_hook_raw(sys.stdin.read(), protocol='generic', mode='unattended'); "
                f"loaded = [m for m in {forbidden!r} if m in sys.modules]; "
                "print(json.dumps({'out': out, 'loaded': loaded}))"
            )
            proc = subprocess.run(
                [sys.executable, "-B", "-S", "-c", probe],
                input=json.dumps(
                    {
                        "protocol": "generic",
                        "event": "PreToolUse",
                        "tool": "shell",
                        "tool_input": {"command": "git status"},
                        "cwd": str(repo),
                    }
                ),
                env=env_fast,
                capture_output=True,
                text=True,
                check=True,
            )
            info = json.loads(proc.stdout)
            self.assertEqual(info["loaded"], [], f"Unexpected fast-path imports: {info['loaded']}")
            self.assertEqual(info["out"]["decision"], "allow", info["out"])

            # Part B: Policy WITH rule_ledger_path -> verified forbid_command_pattern blocks fast-path git log
            ledger = repo / ".vesper" / "rule_ledger.json"
            env_ledger = _clean_env(td)
            _apply_and_promote(
                repo,
                ledger,
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-NO-GIT-LOG",
                    "kind": "forbid_command_pattern",
                    "params": {"patterns": [r"\bgit\s+log\b"]},
                },
                env=env_ledger,
            )
            pol_with_ledger = home / "policy_with_ledger.json"
            pol_with_ledger.write_text(
                json.dumps({"schema_version": "1.0", "rule_ledger_path": str(ledger)}),
                encoding="utf-8",
            )
            env_pol_ledger = _clean_env(td, {"VESPER_PROTECTED_PATHS_FILE": str(pol_with_ledger)})
            r_block = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "shell",
                    "tool_input": {"command": "git log -n 1"},
                    "cwd": str(repo),
                },
                env_pol_ledger,
            )
            self.assertEqual(r_block["decision"], "deny", r_block)
            self.assertIn("RULE-NO-GIT-LOG", r_block["reason"])

            # Part C: Integrity drift on ledger still does NOT brick fast-path git status
            doc = json.loads(ledger.read_text(encoding="utf-8"))
            doc["rules"][0]["ir_sha256"] = "f" * 64
            ledger.write_text(json.dumps(doc), encoding="utf-8")
            r_allow = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "shell",
                    "tool_input": {"command": "git status"},
                    "cwd": str(repo),
                },
                env_pol_ledger,
            )
            self.assertEqual(r_allow["decision"], "allow", r_allow)

    def test_qa_b_01_preserve_wal_recovery_and_conflict_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            f1 = home / "file_one.txt"
            f2 = home / "file_two.txt"
            f1.write_text("one", encoding="utf-8")
            f2.write_text("two", encoding="utf-8")
            os.chmod(f1, 0o644)
            os.chmod(f2, 0o640)
            env = _clean_env(td)

            res1 = hm.harden(level="standard", protected_files=[str(f1)], env=env)
            self.assertTrue(res1["ok"], res1)
            res2 = hm.harden(level="standard", protected_files=[str(f2)], env=env)
            self.assertTrue(res2["ok"], res2)

            wal_path = pathlib.Path(res2["wal_path"])
            wal_doc = json.loads(wal_path.read_text(encoding="utf-8"))
            tracked = [os.path.realpath(e["path"]) for e in wal_doc["entries"]]
            self.assertIn(os.path.realpath(str(f1)), tracked)
            self.assertIn(os.path.realpath(str(f2)), tracked)

            # Replacing f1 inode while WAL exists must fail closed on re-harden.
            # Allocate replacement before replacing so Linux ext4/tmpfs cannot recycle orig_ino.
            orig_ino = os.lstat(f1).st_ino
            f1_new = home / "file_one_new.txt"
            f1_new.write_text("new_inode", encoding="utf-8")
            self.assertNotEqual(os.lstat(f1_new).st_ino, orig_ino)
            os.replace(f1_new, f1)
            with self.assertRaises(ValueError):
                hm.harden(level="standard", protected_files=[str(f1)], env=env)

            # Recover restores f2 cleanly and reports conflict for f1
            un = hm.unharden(recover=True, env=env)
            self.assertEqual(len(un["conflicts"]), 1, un)
            self.assertEqual(os.stat(f2).st_mode & 0o777, 0o640)

    def test_qa_b_02_audit_non_utf8_envelope_returns_config_error_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            bad_env_file = home / "bad_envelope.json"
            bad_env_file.write_bytes(b"\xff\xfe\x00\x80not-utf8")
            env = _clean_env(td, {"VESPER_UNLOCK_ENVELOPE": str(bad_env_file)})
            proc = subprocess.run(
                [sys.executable, "-B", str(VESPER_CLI), "audit", "--json"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, (proc.returncode, proc.stdout, proc.stderr))
            out = json.loads(proc.stdout)
            self.assertEqual(out["status"], "CONFIG_ERROR", out)

    def test_qa_b_03_discover_policyless_activation_auto_g6(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            repo = home / "repo"
            repo.mkdir()
            shims_dir = home / "shims"
            profile = home / ".zshrc"
            profile.write_text("", encoding="utf-8")
            env = _clean_env(td)

            act = am.activate(
                commands=["rm"],
                bin_dir=str(shims_dir),
                profile_path=str(profile),
                env=env,
            )
            self.assertTrue(act["ok"], act)
            state_file = act["state_file"]
            # Native guard without any VESPER_* env vars must still protect activation.json
            res = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": state_file, "content": "{}"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(res["decision"], "deny", res)
            self.assertIn("[G6:", res["reason"])

    def test_qa_b_04_sed_attached_expression_not_inplace(self) -> None:
        res = wt.extract_write_targets(["sed", "-es/foo/bar/i", "notes.txt"], cwd="/tmp")
        self.assertEqual(res["write_targets"], [], res)
        self.assertEqual(res["delete_targets"], [], res)
        self.assertTrue(res["readonly_passthrough"], res)

        res2 = wt.extract_write_targets(["sed", "-ne1p", "-es/a/b/gi", "notes.txt"], cwd="/tmp")
        self.assertEqual(res2["write_targets"], [], res2)
        self.assertTrue(res2["readonly_passthrough"], res2)

        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td) / "repo"
            repo.mkdir()
            (repo / "locked.txt").write_text("hello", encoding="utf-8")
            pol = pathlib.Path(td) / "policy.json"
            pol.write_text(json.dumps({"schema_version": "1.0", "protected_paths": ["locked.txt"]}), encoding="utf-8")
            env = _clean_env(td, {"VESPER_PROTECTED_PATHS_FILE": str(pol)})
            r_sed = _run_guard(
                {
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "shell",
                    "tool_input": {"command": "sed -es/hello/world/i locked.txt"},
                    "cwd": str(repo),
                },
                env,
            )
            self.assertEqual(r_sed["decision"], "allow", r_sed)


if __name__ == "__main__":
    unittest.main()
