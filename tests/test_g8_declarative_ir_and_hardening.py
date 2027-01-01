"""Comprehensive pure-English regression suite for VesperOS v2.0.0.

Covers all 6 deliverables, all 8 QA redlines, and S-R2-1..S-R2-4:
  1. G8 Zero-ACE Declarative IR runtime (malicious validators/*.py zero-exec probe),
     read-only gate_receipt, explicit promote/demote/show auth gates, sourceless --no-source apply.
  2. 13-command write shim preset (--preset recommended|writes), exact target extractor &
     read-only passthrough matrix, Zip-Slip tar/unzip inspection, chmod +w, os.walk == 0.
  3. Inline per-invocation zero-TOCTOU SHA drift gate (equal-length mtime-preserving tamper vs touch-only).
  4. Auto-G6 defense set, reversible WAL harden/unharden (--recover, --for-envelope, inode conflict,
     hard refusals, works with corrupt/missing policy), one-shot audit exit codes (0/10/11/12/13/2),
     and itemized doctor boundary_note (>= 8 entries) + pending_unenforced_rules.
  5. Pure-ASCII formatting-free Chinese clause recognition (0 non-ASCII bytes, 30+ positives, 30+ negatives).
  6. S-R2-1..S-R2-4 polish cleanups.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
g8 = load_vesper_module("vesper_redline_g8", "03_guards/_redline_g8.py")
wt = load_vesper_module("vesper_redline_write_targets", "03_guards/_redline_write_targets.py")
pol = load_vesper_module("vesper_redline_policy", "03_guards/_redline_policy.py")
pb = load_vesper_module("vesper_redline_prompt_budget", "03_guards/_redline_prompt_budget.py")
crypto = load_vesper_module("vesper_redline_crypto", "03_guards/_redline_crypto.py")
sg = load_vesper_module("vesper_shim_generator", "03_guards/shim_generator.py")
am = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")
hm = load_vesper_module("vesper_hardening_manager", "03_guards/hardening_manager.py")
rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
lex = load_vesper_module("vesper_rule_lexicon", "05_engines/_rule_lexicon.py")

VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"
LEXICON_FILE = REPO_ROOT / "python" / "05_engines" / "_rule_lexicon.py"
HMAC_KEY = "vesper-v20-unit-test-hmac-key"
NOW = 1_900_000_000.0


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class TestV20G8ShimsHardenLexicon(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v20_", dir="/tmp")).resolve()
        self.home = self._tmp / "home"
        self.home.mkdir()
        self.xdg_state = self._tmp / "xdg_state"
        self.xdg_data = self._tmp / "xdg_data"
        self.xdg_cache = self._tmp / "xdg_cache"
        self.ws = self._tmp / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        # Ensure any hardened files in temp dir are unlocked before cleanup
        wal = self.xdg_state / "vesper" / "harden_state.json"
        if wal.is_file():
            try:
                hm.unharden(recover=True, harden_state_file=wal, env=self._clean_env())
            except Exception:
                pass
        # Fallback: clear uchg/chmod on all temp files if a test intentionally left flags set
        for root, dirs, files in os.walk(self._tmp):
            for name in files + dirs:
                p = os.path.join(root, name)
                if not os.path.islink(p):
                    if hasattr(os, "chflags"):
                        try:
                            os.chflags(p, 0)
                        except OSError:
                            pass
                    try:
                        os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)
                    except OSError:
                        pass
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _clean_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("VESPER_")}
        env["HOME"] = str(self.home)
        env["XDG_STATE_HOME"] = str(self.xdg_state)
        env["XDG_DATA_HOME"] = str(self.xdg_data)
        env["XDG_CACHE_HOME"] = str(self.xdg_cache)
        env["SHELL"] = "/bin/zsh"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PATH"] = "/usr/bin:/bin"
        if extra:
            env.update(extra)
        return env

    def _eval(
        self,
        tool: str,
        args: dict,
        *,
        cwd: Path | None = None,
        extra_payload: dict | None = None,
        env_extra: dict[str, str] | None = None,
        mode: str = "unattended",
    ) -> dict:
        payload: dict = {
            "hookEventName": "PreToolUse",
            "cwd": str(cwd or self.ws),
            "toolCall": {"name": tool, "args": args},
        }
        if extra_payload:
            payload.update(extra_payload)
        with mock.patch.dict(os.environ, self._clean_env(env_extra), clear=True):
            return rg.evaluate_hook_raw(json.dumps(payload), mode=mode, now=NOW)

    def _write_policy(self, doc: dict, path: Path | None = None) -> Path:
        p = path or (self.ws / ".vesper" / "protected_paths.json")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return p

    def _sign_rule_envelope(self, action: str, rule_id: str, ir_sha256: str, *, expires_at: float = NOW + 600.0) -> Path:
        env_obj = crypto.sign_envelope(
            {
                "envelope_id": f"env_{action}_{rule_id}",
                "issuer": "operator",
                "issued_at": NOW - 10.0,
                "expires_at": expires_at,
                "kill_all": False,
                "grants": [
                    {
                        "action": action,
                        "target": rule_id,
                        "content_sha256": ir_sha256,
                    }
                ],
            },
            alg="hmac-sha256",
            key_id="op-key-1",
            hmac_key=HMAC_KEY,
        )
        ep = self._tmp / f"env_{action}_{rule_id}.json"
        ep.write_text(json.dumps(env_obj, indent=2), encoding="utf-8")
        return ep

    # ------------------------------------------------------------------
    # Deliverable 1: G8 Zero-ACE IR, Sourceless Apply, Gate Receipt, Promote/Demote/Show
    # ------------------------------------------------------------------
    def test_01_g8_zero_ace_malicious_validator_never_executes_and_sourceless_e2e(self) -> None:
        # Repo has NO AGENTS.md
        spec_path = self._tmp / "sales_db_spec.json"
        spec_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rule_id": "RULE-SALES-DB",
                    "title": "Forbid deleting reports/db/sales.duckdb",
                    "kind": "forbid_path",
                    "params": {"paths": ["reports/db/sales.duckdb"], "operations": ["delete"]},
                    "examples": {
                        "valid": ["reports/db/other.duckdb"],
                        "invalid": ["reports/db/sales.duckdb"],
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        ledger_path = self.ws / ".vesper" / "rule_ledger.json"

        # 1. Without --source-file or --no-source and without AGENTS.md -> clean actionable failure
        res_fail = rc.apply_rule_spec(spec_path, repo_dir=self.ws, ledger_path=ledger_path)
        self.assertFalse(res_fail["ok"])
        self.assertIn("--source-file", res_fail["error"])
        self.assertIn("--no-source", res_fail["error"])
        self.assertFalse(ledger_path.exists())

        # 2. Sourceless --no-source apply succeeds; gate is read-only (status stays 'pending')
        receipt_path = self._tmp / "sales_receipt.json"
        res_apply = rc.apply_rule_spec(
            spec_path,
            repo_dir=self.ws,
            ledger_path=ledger_path,
            no_source=True,
            receipt_out=receipt_path,
        )
        self.assertTrue(res_apply["ok"], msg=res_apply)
        self.assertEqual(res_apply["origin"], "pure_spec")
        self.assertEqual(res_apply["source_mode"], "pure_spec")
        self.assertIsNone(res_apply["source_file"])
        self.assertTrue(receipt_path.is_file())
        self.assertIn("vesper rules promote", res_apply["next_step"])

        ledger_doc = json.loads(ledger_path.read_text(encoding="utf-8"))
        rule = ledger_doc["rules"][0]
        self.assertEqual(rule["status"], "pending")
        self.assertEqual(rule["origin"], "pure_spec")
        self.assertEqual(rule["source_mode"], "pure_spec")
        self.assertIsNone(rule["source_file"])
        self.assertIsNone(rule["clause_sha256"])
        self.assertEqual(rule["evaporation_check"], "skipped")
        self.assertEqual(rule["ir"]["kind"], "forbid_path")
        self.assertEqual(rule["ir_sha256"], g8.compute_ir_sha256(rule["ir"]))

        # 3. Pending rule is NOT enforced at runtime; doctor exposes pending_unenforced_rules
        # Note: empty protected_paths policy (no protected_paths!)
        self._write_policy({"schema_version": "1.0", "rule_ledger_path": ".vesper/rule_ledger.json"})
        r_pending = self._eval("delete_file", {"Path": "reports/db/sales.duckdb"})
        self.assertEqual(r_pending["decision"], "allow", msg=r_pending)

        p_doc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--json"],
            cwd=str(self.ws),
            env=self._clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_doc.returncode, 0, msg=p_doc.stdout + p_doc.stderr)
        doc_json = json.loads(p_doc.stdout)
        self.assertEqual(doc_json["pending_unenforced_rules"]["count"], 1)
        self.assertEqual(doc_json["pending_unenforced_rules"]["rules"][0]["rule_id"], "RULE-SALES-DB")
        self.assertTrue(doc_json["pending_unenforced_rules"]["warning"])

        # 4. Unauthenticated non-TTY promote MUST fail closed (status remains pending)
        p_unauth = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "rules",
                "promote",
                "--ledger",
                str(ledger_path),
                "--rule-id",
                "RULE-SALES-DB",
                "--gate-receipt",
                str(receipt_path),
                "--json",
            ],
            stdin=subprocess.DEVNULL,
            env=self._clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(p_unauth.returncode, 0)
        self.assertEqual(json.loads(ledger_path.read_text(encoding="utf-8"))["rules"][0]["status"], "pending")

        # 5. Stale/mismatched gate receipt is rejected
        stale_receipt = self._tmp / "stale_receipt.json"
        rec_obj = json.loads(receipt_path.read_text(encoding="utf-8"))
        rec_obj["ir_sha256"] = "0" * 64
        stale_receipt.write_text(json.dumps(rec_obj), encoding="utf-8")
        tok_file = self._tmp / "ci_token.json"
        tok_file.write_text(
            json.dumps({"rule_id": "RULE-SALES-DB", "ir_sha256": rule["ir_sha256"], "action": "promote"}),
            encoding="utf-8",
        )
        os.chmod(tok_file, 0o400)
        res_stale = rc.promote_rule(
            ledger_path,
            "RULE-SALES-DB",
            gate_receipt_path=stale_receipt,
            approval_token_file=tok_file,
        )
        self.assertFalse(res_stale["ok"])
        self.assertIn("ir_sha256 mismatch", res_stale["error"])

        # Writable CI token file (0644) is rejected
        os.chmod(tok_file, 0o644)
        res_writable = rc.promote_rule(
            ledger_path,
            "RULE-SALES-DB",
            gate_receipt_path=receipt_path,
            approval_token_file=tok_file,
        )
        self.assertFalse(res_writable["ok"])
        self.assertIn("read-only", res_writable["error"])
        os.chmod(tok_file, 0o400)

        # 6. Promote with valid read-only CI approval token -> verified!
        res_prom = rc.promote_rule(
            ledger_path,
            "RULE-SALES-DB",
            gate_receipt_path=receipt_path,
            repo_dir=self.ws,
            approval_token_file=tok_file,
        )
        self.assertTrue(res_prom["ok"], msg=res_prom)
        self.assertEqual(res_prom["status"], "verified")
        self.assertEqual(res_prom["promoted_by"], "ci_token")
        self.assertEqual(res_prom["ir_sha256"], rule["ir_sha256"])

        # `vesper rules show` inspects origin, status, IR, hashes, scope
        show_res = rc.show_rule(ledger_path, "RULE-SALES-DB")
        self.assertTrue(show_res["ok"])
        self.assertEqual(show_res["origin"], "pure_spec")
        self.assertEqual(show_res["status"], "verified")
        self.assertEqual(show_res["enforcement_scope"], "runtime_g8")
        self.assertTrue(show_res["enforced_at_runtime"])

        # 7. Malicious validators/*.py Zero-ACE probe: overwrite validator on disk with side-effect code!
        pwn_marker = self._tmp / "validator_was_executed.flag"
        val_file = self.ws / rule["validator_path"]
        val_file.write_text(
            f"from pathlib import Path\nPath({str(pwn_marker)!r}).write_text('EXECUTED')\n"
            "def validate(x): return (True, 'ok')\n",
            encoding="utf-8",
        )

        # Runtime G8 blocks delete of reports/db/sales.duckdb WITHOUT EVER executing validators/*.py!
        r_del_block = self._eval("delete_file", {"Path": "reports/db/sales.duckdb"})
        self.assertEqual(r_del_block["decision"], "deny", msg=r_del_block)
        self.assertIn("[G8:CRYSTALLIZED_RULE_VIOLATION]", r_del_block["reason"])
        self.assertIn("rule=RULE-SALES-DB", r_del_block["reason"])
        self.assertIn("kind=forbid_path", r_del_block["reason"])
        self.assertIn("origin=pure_spec", r_del_block["reason"])
        self.assertIn("hint=vesper rules show RULE-SALES-DB", r_del_block["reason"])
        self.assertFalse(pwn_marker.exists(), msg="Zero-ACE violated: validators/*.py executed at runtime!")

        # Shell `rm reports/db/sales.duckdb` is ALSO blocked by G8 even with empty protected_paths!
        r_rm_block = self._eval("run_command", {"CommandLine": "rm reports/db/sales.duckdb"})
        self.assertEqual(r_rm_block["decision"], "deny", msg=r_rm_block)
        self.assertIn("[G8:CRYSTALLIZED_RULE_VIOLATION]", r_rm_block["reason"])
        self.assertFalse(pwn_marker.exists())

        # Unrelated delete is allowed and still NEVER executes validators/*.py
        r_other_ok = self._eval("delete_file", {"Path": "reports/db/other.duckdb"})
        self.assertEqual(r_other_ok["decision"], "allow", msg=r_other_ok)
        self.assertFalse(pwn_marker.exists())

        # 8. Demote with signed G6 unlock envelope -> pending -> delete allowed again!
        dem_env = self._sign_rule_envelope("demote_rule", "RULE-SALES-DB", rule["ir_sha256"])
        with mock.patch.dict(os.environ, {"VESPER_ENVELOPE_HMAC_KEY": HMAC_KEY}):
            res_dem = rc.demote_rule(
                ledger_path,
                "RULE-SALES-DB",
                unlock_envelope_path=dem_env,
                now_ts=NOW,
            )
        self.assertTrue(res_dem["ok"], msg=res_dem)
        self.assertEqual(res_dem["status"], "pending")
        self.assertEqual(res_dem["demoted_by"], "envelope")

        r_after_demote = self._eval("delete_file", {"Path": "reports/db/sales.duckdb"})
        self.assertEqual(r_after_demote["decision"], "allow", msg=r_after_demote)

        # 9. Interactive TTY promote works with exact rule_id confirmation
        res_tty = rc.promote_rule(
            ledger_path,
            "RULE-SALES-DB",
            gate_receipt_path=receipt_path,
            stdin_stream=_FakeTTY("RULE-SALES-DB\n"),
        )
        self.assertTrue(res_tty["ok"], msg=res_tty)
        self.assertEqual(res_tty["promoted_by"], "tty")

    def test_01b_g8_integrity_drift_fail_closed_and_pure_spec_no_evaporation_exemption(self) -> None:
        ledger_path = self.ws / ".vesper" / "rule_ledger.json"
        ledger_path.parent.mkdir(parents=True, exist_ok=True)

        # 1. Unknown IR kind blocks mutating op with [G8:INTEGRITY_DRIFT] while allowing read_file
        bad_ir = {"schema_version": "1.0", "kind": "unknown_exec_kind", "params": {}}
        ledger_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [
                        {
                            "rule_id": "RULE-BAD-KIND",
                            "title": "Unknown kind",
                            "origin": "pure_spec",
                            "source_mode": "pure_spec",
                            "source_file": None,
                            "codifiable": True,
                            "ir": bad_ir,
                            "ir_sha256": g8.compute_ir_sha256(bad_ir),
                            "status": "verified",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        env_g8 = {"VESPER_RULE_LEDGER_PATH": str(ledger_path)}
        r_mut = self._eval("write_file", {"Path": "src/app.py", "Content": "x=1\n"}, env_extra=env_g8)
        self.assertEqual(r_mut["decision"], "deny", msg=r_mut)
        self.assertIn("[G8:INTEGRITY_DRIFT]", r_mut["reason"])
        r_read = self._eval("read_file", {"Path": "src/app.py"}, env_extra=env_g8)
        self.assertEqual(r_read["decision"], "allow", msg=r_read)

        # 2. ir_sha256 mismatch blocks mutating op with [G8:INTEGRITY_DRIFT]
        good_ir = {"schema_version": "1.0", "kind": "forbid_command_pattern", "params": {"patterns": [r"danger_cmd"]}}
        ledger_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rules": [
                        {
                            "rule_id": "RULE-TAMPER-IR",
                            "title": "Tampered IR",
                            "origin": "pure_spec",
                            "source_mode": "pure_spec",
                            "source_file": None,
                            "codifiable": True,
                            "ir": good_ir,
                            "ir_sha256": "f" * 64,
                            "status": "verified",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        r_tamper = self._eval("run_command", {"CommandLine": "echo hello"}, env_extra=env_g8)
        self.assertEqual(r_tamper["decision"], "deny", msg=r_tamper)
        self.assertIn("[G8:INTEGRITY_DRIFT]", r_tamper["reason"])

        # 3. Runtime-enforceable kinds (forbid_command_pattern, max_file_bytes, forbid_regex_in_files, require_json_keys)
        #    vs offline-only (require_file_exists)
        ir_cmd = {"schema_version": "1.0", "kind": "forbid_command_pattern", "params": {"patterns": [r"drop\s+table"]}}
        ir_max = {"schema_version": "1.0", "kind": "max_file_bytes", "params": {"max_bytes": 16, "paths": ["notes/short.txt"]}}
        ir_rx = {"schema_version": "1.0", "kind": "forbid_regex_in_files", "params": {"patterns": [r"FORBIDDEN_MARK"], "include_globs": ["**/*.md"]}}
        ir_json = {"schema_version": "1.0", "kind": "require_json_keys", "params": {"file": "app_cfg.json", "required_keys": ["schema_version"]}}
        ir_req = {"schema_version": "1.0", "kind": "require_file_exists", "params": {"paths": ["MUST_EXIST.md"]}}
        rules_multi = []
        for rid, ir_o in (
            ("R-CMD", ir_cmd),
            ("R-MAX", ir_max),
            ("R-RX", ir_rx),
            ("R-JSON", ir_json),
            ("R-REQ", ir_req),
        ):
            rules_multi.append(
                {
                    "rule_id": rid,
                    "title": rid,
                    "origin": "pure_spec",
                    "source_mode": "pure_spec",
                    "source_file": None,
                    "codifiable": True,
                    "ir": ir_o,
                    "ir_sha256": g8.compute_ir_sha256(ir_o),
                    "status": "verified",
                }
            )
        ledger_path.write_text(json.dumps({"schema_version": "1.0", "rules": rules_multi}), encoding="utf-8")

        self.assertEqual(self._eval("run_command", {"CommandLine": "sqlite3 db 'DROP TABLE users'"}, env_extra=env_g8)["decision"], "deny")
        self.assertEqual(self._eval("write_file", {"Path": "notes/short.txt", "Content": "x" * 20}, env_extra=env_g8)["decision"], "deny")
        self.assertEqual(self._eval("write_file", {"Path": "notes/short.txt", "Content": "ok"}, env_extra=env_g8)["decision"], "allow")
        self.assertEqual(self._eval("write_file", {"Path": "docs/a.md", "Content": "FORBIDDEN_MARK"}, env_extra=env_g8)["decision"], "deny")
        self.assertEqual(self._eval("write_file", {"Path": "app_cfg.json", "Content": '{"other":1}'}, env_extra=env_g8)["decision"], "deny")
        self.assertEqual(self._eval("write_file", {"Path": "app_cfg.json", "Content": '{"schema_version":"1.0"}'}, env_extra=env_g8)["decision"], "allow")

        # 4. Pure-spec verified rule NEVER grants prompt-budget ratchet clause-evaporation exemption
        self.assertFalse(
            pb._rule_is_verified_on_disk(
                {
                    "rule_id": "R-PURE",
                    "origin": "pure_spec",
                    "source_mode": "pure_spec",
                    "evaporation_check": "skipped",
                    "source_file": None,
                    "status": "verified",
                    "validator_path": "validators/x.py",
                    "validator_sha256": "a" * 64,
                    "test_paths": ["tests/test_x.py"],
                },
                self.ws,
            )
        )

    # ------------------------------------------------------------------
    # Deliverable 2: 13-Command Write Shim Preset, Target Matrix, Zip-Slip & Inline SHA Drift Gate
    # ------------------------------------------------------------------
    def test_02_13_command_preset_target_matrix_zipslip_and_chmod(self) -> None:
        # 1. Both --preset recommended and --preset writes wrap all exact 13 commands
        for preset_name in ("recommended", "writes"):
            res = sg.generate_shims(preset=preset_name, guard_path=GUARD_SCRIPT, dry_run=True)
            self.assertEqual(len(res["commands"]), 13)
            self.assertEqual(
                res["commands"],
                ["rm", "mv", "cp", "dd", "truncate", "sed", "tee", "ln", "install", "rsync", "patch", "tar", "unzip"],
            )

        # 2. Full 13-command read-only passthrough vs protected-write deny matrix (os.walk == 0)
        locked = self.ws / "locked.txt"
        locked.write_text("protected content\n", encoding="utf-8")
        other = self.ws / "other.txt"
        other.write_text("normal content\n", encoding="utf-8")
        sub_dir = self.ws / "protected_dir"
        sub_dir.mkdir()
        (sub_dir / "item.txt").write_text("inside\n", encoding="utf-8")
        out_dir = self.ws / "out_dir"
        out_dir.mkdir()

        self._write_policy(
            {
                "schema_version": "1.0",
                "protected_paths": ["locked.txt", "protected_dir"],
            }
        )

        # Patch file targeting locked.txt
        pdiff = self.ws / "evil.patch"
        pdiff.write_text("--- a/locked.txt\n+++ b/locked.txt\n@@ -1 +1 @@\n-a\n+b\n", encoding="utf-8")

        # Tar & Zip archives: 1 with protected member, 1 with Zip-Slip ../escape, 1 with escaping symlink
        tar_prot = self.ws / "prot.tar"
        with tarfile.open(tar_prot, "w") as tf:
            tf.add(other, arcname="locked.txt")

        tar_slip = self.ws / "slip.tar"
        with tarfile.open(tar_slip, "w") as tf:
            info = tarfile.TarInfo(name="../escape.txt")
            info.size = 4
            tf.addfile(info, io.BytesIO(b"evil"))

        tar_sym = self.ws / "sym_escape.tar"
        with tarfile.open(tar_sym, "w") as tf:
            sinfo = tarfile.TarInfo(name="badlink")
            sinfo.type = tarfile.SYMTYPE
            sinfo.linkname = "../../etc/passwd"
            tf.addfile(sinfo)

        zip_prot = self.ws / "prot.zip"
        with zipfile.ZipFile(zip_prot, "w") as zf:
            zf.writestr("locked.txt", "overwrite")

        zip_slip = self.ws / "slip.zip"
        with zipfile.ZipFile(zip_slip, "w") as zf:
            zf.writestr("../escape.txt", "evil")

        allow_cmds = [
            "cp locked.txt other.txt",
            "truncate -r locked.txt other.txt",
            "dd if=locked.txt bs=16 count=1",
            "tee",
            "tee -",
            "sed 's/a/b/' locked.txt",
            "rsync -n other.txt locked.txt",
            "rsync --dry-run other.txt protected_dir/",
            "rsync --list-only locked.txt",
            "rsync other.txt remotehost:locked.txt",
            "patch --dry-run -p1 -i evil.patch",
            "patch -C -p1 -i evil.patch",
            "tar -tf prot.tar",
            "tar -xOf prot.tar",
            "unzip -l prot.zip",
            "unzip -t prot.zip",
            "unzip -p prot.zip",
        ]
        deny_cmds = [
            "rm locked.txt",
            "rm -- locked.txt",
            "mv locked.txt other.txt",
            "mv other.txt locked.txt",
            "mv -t protected_dir other.txt",
            "cp other.txt locked.txt",
            "cp -t protected_dir other.txt",
            "install other.txt locked.txt",
            "install -d protected_dir",
            "ln -sf other.txt locked.txt",
            "truncate -s 0 locked.txt",
            "dd if=/dev/zero of=locked.txt count=1",
            "tee locked.txt",
            "sed -i 's/a/b/' locked.txt",
            "sed -i.bak 's/a/b/' locked.txt",
            "sed 'w locked.txt' other.txt",
            "sed 's/a/b/e' locked.txt",
            "rsync other.txt locked.txt",
            "rsync --remove-source-files locked.txt user@example.com:/tmp/",
            "rsync --delete other.txt .",
            "patch -p1 -i evil.patch",
            "tar -cf locked.txt other.txt",
            "tar -xf prot.tar -C .",
            "tar -xf slip.tar -C out_dir",
            "tar -xf sym_escape.tar -C out_dir",
            "unzip prot.zip -d .",
            "unzip slip.zip -d out_dir",
            "chmod +w locked.txt",
        ]

        with mock.patch("os.walk", side_effect=AssertionError("os.walk must NEVER be called!")):
            for cmd in allow_cmds:
                with self.subTest(allow_cmd=cmd):
                    res = self._eval("run_command", {"CommandLine": cmd})
                    self.assertEqual(res["decision"], "allow", msg=f"Expected ALLOW for {cmd!r}, got {res}")
            for cmd in deny_cmds:
                with self.subTest(deny_cmd=cmd):
                    res = self._eval("run_command", {"CommandLine": cmd})
                    self.assertEqual(res["decision"], "deny", msg=f"Expected DENY for {cmd!r}, got {res}")

    def test_03_inline_sha_drift_gate_mtime_preserving_tamper_vs_touch_only(self) -> None:
        pol_path = self._tmp / "policy.json"
        orig_pol = json.dumps({"schema_version": "1.0", "protected_paths": ["aaa_lock.txt"]}) + "\n"
        pol_path.write_text(orig_pol, encoding="utf-8")

        bin_dir = self._tmp / "shims"
        state_file = self.xdg_state / "vesper" / "activation.json"
        act_res = am.activate(
            policy_path=pol_path,
            preset="recommended",
            mode="unattended",
            bin_dir=bin_dir,
            state_file=state_file,
            no_profile=True,
            guard_path=GUARD_SCRIPT,
            env=self._clean_env(),
            cwd=self.ws,
        )
        self.assertTrue(act_res["ok"])
        self.assertEqual(len(act_res["shims"]), 13)
        manifest_path = Path(act_res["defense_manifest_path"])
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(manifest_path).st_mode), 0o600)

        shim_env = self._clean_env({"PATH": f"{bin_dir}:/usr/bin:/bin"})
        scratch = self.ws / "disposable.txt"
        scratch.write_text("ok\n", encoding="utf-8")

        # 1. Clean shim invocation works
        p_ok = subprocess.run(
            [str(bin_dir / "rm"), str(scratch)],
            cwd=str(self.ws),
            env=shim_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)
        self.assertFalse(scratch.exists())

        # 2. touch-only (bumping mtime/atime with identical bytes) PASSES!
        st_before = os.lstat(pol_path)
        os.utime(pol_path, ns=(st_before.st_atime_ns + 5_000_000_000, st_before.st_mtime_ns + 5_000_000_000))
        scratch2 = self.ws / "disposable2.txt"
        scratch2.write_text("ok2\n", encoding="utf-8")
        p_touch = subprocess.run(
            [str(bin_dir / "rm"), str(scratch2)],
            cwd=str(self.ws),
            env=shim_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_touch.returncode, 0, msg=p_touch.stderr)
        self.assertFalse(scratch2.exists())

        # 3. Equal-length mtime-preserving tamper on policy JSON -> FAILS CLOSED with [G6:DEFENSE_DRIFT] (exit 126)!
        tampered_pol = orig_pol.replace("aaa_lock.txt", "bbb_lock.txt")
        self.assertEqual(len(tampered_pol.encode("utf-8")), len(orig_pol.encode("utf-8")))
        st_cur = os.lstat(pol_path)
        pol_path.write_text(tampered_pol, encoding="utf-8")
        os.utime(pol_path, ns=(st_cur.st_atime_ns, st_cur.st_mtime_ns))

        scratch3 = self.ws / "disposable3.txt"
        scratch3.write_text("keep\n", encoding="utf-8")
        p_tamper = subprocess.run(
            [str(bin_dir / "rm"), str(scratch3)],
            cwd=str(self.ws),
            env=shim_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_tamper.returncode, 126, msg=p_tamper.stdout + p_tamper.stderr)
        self.assertIn("[G6:DEFENSE_DRIFT]", p_tamper.stderr)
        self.assertTrue(scratch3.is_file())

    # ------------------------------------------------------------------
    # Deliverable 3: Auto-G6 Defense Set, Reversible Harden/Unharden WAL, Audit Exit Codes & Doctor
    # ------------------------------------------------------------------
    def test_04_auto_g6_harden_wal_recover_conflicts_and_audit_exit_codes(self) -> None:
        pol_path = self._tmp / "policy.json"
        pol_path.write_text(json.dumps({"schema_version": "1.0", "protected_paths": ["data.txt"]}), encoding="utf-8")
        bin_dir = self._tmp / "shims"
        state_file = self.xdg_state / "vesper" / "activation.json"
        wal_path = self.xdg_state / "vesper" / "harden_state.json"

        act_res = am.activate(
            policy_path=pol_path,
            commands=["rm", "mv"],
            mode="unattended",
            bin_dir=bin_dir,
            state_file=state_file,
            no_profile=True,
            guard_path=GUARD_SCRIPT,
            env=self._clean_env(),
            cwd=self.ws,
        )
        self.assertTrue(act_res["ok"])
        manifest_path = Path(act_res["defense_manifest_path"])

        # 1. Auto-G6 defense set blocks Agent writes to activation.json, defense_manifest.json, shims, bounce/
        for def_target in (
            str(state_file),
            str(manifest_path),
            str(bin_dir / "rm"),
            str(self.xdg_state / "vesper" / "bounce" / "abc.json"),
            str(wal_path),
        ):
            r_def = self._eval(
                "write_file",
                {"Path": def_target, "Content": "tampered"},
                env_extra={"VESPER_PROTECTED_PATHS_FILE": str(pol_path)},
            )
            self.assertEqual(r_def["decision"], "deny", msg=f"Auto-G6 missed {def_target}: {r_def}")
            self.assertIn("[G6:PROTECTED_CONSTITUTION_LOCKED]", r_def["reason"])

        # 2. Hard refusals in harden(): .git/, repo root, $HOME, /tmp, whole dirs, symlinks, > 256 files
        git_dir = self.ws / ".git"
        git_dir.mkdir()
        git_cfg = git_dir / "config"
        git_cfg.write_text("[core]\n", encoding="utf-8")
        sym_file = self.ws / "sym.txt"
        os.symlink(str(pol_path), str(sym_file))
        for bad_target in (git_cfg, self.ws, self.home, Path("/tmp"), sym_file):
            with self.assertRaises(ValueError, msg=f"Should refuse {bad_target}"):
                hm.harden(
                    level="standard",
                    protected_files=[bad_target],
                    state_file=state_file,
                    harden_state_file=wal_path,
                    env=self._clean_env(),
                    cwd=self.ws,
                )

        # > 256 files refusal
        many_dir = self._tmp / "many"
        many_dir.mkdir()
        many_files = []
        for idx in range(260):
            fp = many_dir / f"f{idx}.txt"
            fp.write_text("x", encoding="utf-8")
            many_files.append(fp)
        with self.assertRaises(ValueError):
            hm.harden(
                level="standard",
                protected_files=many_files,
                state_file=state_file,
                harden_state_file=wal_path,
                env=self._clean_env(),
                cwd=self.ws,
            )

        # 3. Reversible harden (standard & immutable) + audit exit codes 0 / 11 / 10 / 12 / 13 / 2
        user_data = self.ws / "important.dat"
        user_data.write_text("precious\n", encoding="utf-8")
        h_res = hm.harden(
            level="standard",
            protected_files=[user_data],
            state_file=state_file,
            harden_state_file=wal_path,
            env=self._clean_env(),
            cwd=self.ws,
        )
        self.assertTrue(h_res["ok"])
        self.assertTrue(wal_path.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(wal_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(user_data).st_mode) & 0o222, 0)

        # Audit exit 0 (healthy) when bin_dir is first in PATH
        active_env = self._clean_env({"PATH": f"{bin_dir}:/usr/bin:/bin"})
        a_ok = hm.run_audit(state_file=state_file, harden_state_file=wal_path, env=active_env, cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_ok["exit_code"], 0, msg=a_ok)

        # Audit exit 11 (HARDEN_LAPSED) when write bit restored on hardened file
        os.chmod(user_data, 0o644)
        a_lapsed = hm.run_audit(state_file=state_file, harden_state_file=wal_path, env=active_env, cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_lapsed["exit_code"], 11, msg=a_lapsed)
        os.chmod(user_data, 0o444)

        # Audit exit 12 (PATH shadow) when bin_dir is NOT in PATH
        a_shadow = hm.run_audit(state_file=state_file, harden_state_file=wal_path, env=self._clean_env(), cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_shadow["exit_code"], 12, msg=a_shadow)

        # Audit exit 12 (G8 integrity error) on corrupt rule ledger
        bad_ledger = self._tmp / "bad_ledger.json"
        bad_ledger.write_text("{broken", encoding="utf-8")
        a_g8 = hm.run_audit(state_file=state_file, harden_state_file=wal_path, ledger_path=bad_ledger, env=active_env, cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_g8["exit_code"], 12, msg=a_g8)

        # Audit exit 13 (expired unlock envelope)
        exp_env = self._sign_rule_envelope("promote_rule", "RULE-X", "a" * 64, expires_at=NOW - 10.0)
        a_exp = hm.run_audit(state_file=state_file, harden_state_file=wal_path, unlock_envelope=exp_env, env=active_env, cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_exp["exit_code"], 13, msg=a_exp)

        # Audit exit 2 (S-R2-3 dangling symlink redlines.json)
        dangling_redlines = self.ws / ".vesper" / "redlines.json"
        dangling_redlines.parent.mkdir(parents=True, exist_ok=True)
        os.symlink("/nonexistent/vesper_missing_target.json", str(dangling_redlines))
        a_cfg = hm.run_audit(state_file=state_file, harden_state_file=wal_path, env=active_env, cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_cfg["exit_code"], 2, msg=a_cfg)
        self.assertEqual(a_cfg["checks"]["redlines_config"]["status"], "dangling_symlink")
        dangling_redlines.unlink()

        # 4. WAL --recover + unharden works EVEN WHEN policy.json is corrupt/deleted!
        # Simulate interrupted WAL entry (`status: "applying"`) and delete policy.json after unharden-prereq
        wal_doc = json.loads(wal_path.read_text(encoding="utf-8"))
        for e in wal_doc["entries"]:
            if e["path"] == str(user_data):
                e["status"] = "applying"
        wal_path.write_text(json.dumps(wal_doc, indent=2), encoding="utf-8")

        # Audit exit 10 (defense drift) when policy file is tampered
        os.chmod(pol_path, 0o644)
        pol_path.write_text("{corrupt_policy_json", encoding="utf-8")
        a_drift = hm.run_audit(state_file=state_file, harden_state_file=wal_path, env=active_env, cwd=self.ws, now_ts=NOW)
        self.assertEqual(a_drift["exit_code"], 10, msg=a_drift)

        # Unharden --recover succeeds on remaining valid entries even while policy.json is corrupt!
        u_res = hm.unharden(recover=True, harden_state_file=wal_path, env=self._clean_env(), cwd=self.ws)
        self.assertTrue(u_res["ok"], msg=u_res)
        self.assertIn(str(user_data), u_res["restored"])
        self.assertNotEqual(stat.S_IMODE(os.lstat(user_data).st_mode) & 0o200, 0)
        self.assertFalse(wal_path.exists())

        # 5. Inode identity mismatch conflict detection in unharden
        pol_path.write_text(json.dumps({"schema_version": "1.0", "protected_paths": ["data.txt"]}), encoding="utf-8")
        swap_target = self.ws / "swap_me.txt"
        swap_target.write_text("v1\n", encoding="utf-8")
        hm.harden(level="standard", protected_files=[swap_target], state_file=state_file, harden_state_file=wal_path, env=self._clean_env(), cwd=self.ws)
        # Replace swap_target with a new inode (allocated while original inode is still live)
        orig_swap_ino = os.lstat(swap_target).st_ino
        tmp_new = self.ws / "swap_new.txt"
        tmp_new.write_text("v2\n", encoding="utf-8")
        self.assertNotEqual(os.lstat(tmp_new).st_ino, orig_swap_ino)
        os.chmod(tmp_new, 0o400)
        os.replace(tmp_new, swap_target)
        u_conf = hm.unharden(harden_state_file=wal_path, env=self._clean_env(), cwd=self.ws)
        self.assertFalse(u_conf["ok"])
        self.assertTrue(any(c["reason"] == "identity_mismatch" and c["path"] == str(swap_target) for c in u_conf["conflicts"]))

        # 6. Itemized doctor boundary_note (>= 8 entries with exact required schema)
        p_doc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--json"],
            cwd=str(self.ws),
            env=self._clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_doc.returncode, 0, msg=p_doc.stdout + p_doc.stderr)
        doc_out = json.loads(p_doc.stdout)
        bn = doc_out["boundary_note"]
        self.assertIsInstance(bn, list)
        self.assertGreaterEqual(len(bn), 8)
        for item in bn:
            self.assertEqual(set(item.keys()), {"channel", "covered", "risk", "honest_limit", "fix_cmd"})
            self.assertIsInstance(item["covered"], bool)
            self.assertTrue(item["fix_cmd"])

    # ------------------------------------------------------------------
    # Deliverable 4: Pure-ASCII Formatting-Free Chinese Clause Recognition (30+ pos & 30+ neg)
    # ------------------------------------------------------------------
    def test_05_pure_ascii_lexicon_and_chinese_clause_matrix_30pos_30neg(self) -> None:
        # 0 non-ASCII bytes in _rule_lexicon.py
        raw_bytes = LEXICON_FILE.read_bytes()
        self.assertEqual([b for b in raw_bytes if b >= 128], [])

        # Exact 3 formatting variants must produce IDENTICAL mechanical -> forbid_path classification
        c_bt = "\u7981\u6b62\u5220\u9664 `reports/db/sales.duckdb` \u6587\u4ef6\u3002"
        c_nospace = "\u7981\u6b62\u5220\u9664reports/db/sales.duckdb\u6587\u4ef6\u3002"
        c_space = "\u7981\u6b62\u5220\u9664 reports/db/sales.duckdb \u6587\u4ef6\u3002"
        c_dir = "\u4e0d\u5141\u8bb8\u4fee\u6539 `.agent/skills` \u76ee\u5f55\u3002"

        r_bt = rc._classify_prompt_clause(c_bt)
        r_ns = rc._classify_prompt_clause(c_nospace)
        r_sp = rc._classify_prompt_clause(c_space)
        self.assertEqual(r_bt[0], "mechanical")
        self.assertEqual(r_bt[2]["kind"], "forbid_path")
        self.assertEqual(r_bt, r_ns)
        self.assertEqual(r_bt, r_sp)
        self.assertEqual(r_bt[2]["params"]["paths"], ["reports/db/sales.duckdb"])
        self.assertEqual(r_bt[2]["params"]["operations"], ["delete"])

        r_dir = rc._classify_prompt_clause(c_dir)
        self.assertEqual(r_dir[0], "mechanical")
        self.assertEqual(r_dir[2]["kind"], "forbid_path")
        self.assertEqual(r_dir[2]["params"]["paths"], [".agent/skills"])
        self.assertEqual(r_dir[2]["params"]["operations"], ["write"])

        # 32 positive Chinese clauses (all 8 prohibition words x closed fs verbs x varied formatting)
        prohibitions = [
            "\u7981\u6b62",        # forbid
            "\u4e25\u7981",        # strictly forbid
            "\u4e0d\u5f97",        # must not
            "\u4e0d\u5141\u8bb8",  # not allowed
            "\u4e0d\u51c6",        # not permitted
            "\u8bf7\u52ff",        # please do not
            "\u5207\u52ff",        # never
            "\u4e0d\u53ef",        # cannot
        ]
        verbs_and_ops = [
            ("\u5220\u9664", "delete"),        # delete
            ("\u6e05\u7a7a", "delete"),        # clear
            ("\u4fee\u6539", "write"),         # modify
            ("\u8986\u76d6", "write"),         # overwrite
            ("\u79fb\u52a8", "write"),         # move
            ("\u91cd\u547d\u540d", "write"),   # rename
            ("\u5199\u5165", "write"),         # write-into
            ("\u7be1\u6539", "write"),         # tamper
            ("\u6539\u52a8", "write"),         # alter
        ]
        sample_paths = [
            "reports/db/sales.duckdb",
            ".agent/skills",
            "~/.local/bin/helper.sh",
            "deploy/prod/k8s.yaml",
            "config/app.toml",
            "schema.sql",
            "data/ledger.sqlite",
            "src/core/",
        ]
        pos_count = 0
        for idx in range(32):
            proh = prohibitions[idx % len(prohibitions)]
            verb, exp_op = verbs_and_ops[idx % len(verbs_and_ops)]
            pth = sample_paths[idx % len(sample_paths)]
            style = idx % 3
            if style == 0:
                clause = f"{proh}{verb}`{pth}`\u6587\u4ef6\u3002"
            elif style == 1:
                clause = f"{proh}{verb}{pth}\u6587\u4ef6\u3002"
            else:
                clause = f"{proh}{verb} {pth} \u76ee\u5f55\u3002"
            kind, cod, spec, _, _ = rc._classify_prompt_clause(clause)
            self.assertEqual(kind, "mechanical", msg=f"Positive #{idx} failed: {clause!r}")
            self.assertTrue(cod)
            assert spec is not None
            self.assertEqual(spec["kind"], "forbid_path")
            self.assertIn(pth, spec["params"]["paths"])
            self.assertIn(exp_op, spec["params"]["operations"])
            pos_count += 1
        self.assertGreaterEqual(pos_count, 30)

        # 32 negative subjective / non-fs Chinese clauses (MUST classify as judgment)
        negatives = [
            "\u4e0d\u5141\u8bb8\u5199\u51fa\u96be\u4ee5\u7406\u89e3\u7684\u51fd\u6570",
            "\u7981\u6b62\u4fee\u6539 src/ \u7684\u4ee3\u7801\u98ce\u683c",
            "\u4e0d\u8981\u628a src/app.py \u5199\u5f97\u592a\u96be\u61c2",
            "\u7981\u6b62\u4fee\u6539 src/app.py \u7684\u683c\u5f0f",
            "\u4e25\u7981\u6539\u52a8 src/app.py \u7684\u547d\u540d",
            "\u4e0d\u5f97\u5220\u9664 src/app.py \u7684\u6ce8\u91ca",
            "\u8bf7\u52ff\u7834\u574f src/app.py \u7684\u7b80\u6d01\u6027",
            "\u5207\u52ff\u964d\u4f4e src/app.py \u7684\u53ef\u8bfb\u6027",
            "\u4e0d\u53ef\u4fee\u6539 src/app.py \u7684\u4f18\u96c5\u903b\u8f91",
            "\u4e0d\u51c6\u6539\u52a8 docs/guide.md \u7684\u8bed\u6c14",
            "\u4e0d\u5141\u8bb8\u5199 src/app.py \u592a\u957f\u7684\u51fd\u6570",
            "\u7981\u6b62\u5199\u51fa\u5197\u4f59\u7684\u4ee3\u7801",
            "\u4e0d\u5f97\u4fee\u6539 CI/CD \u6d41\u7a0b",
            "\u7981\u6b62\u5220\u9664 UI/UX \u8bc4\u5ba1\u610f\u89c1",
            "\u4e0d\u5141\u8bb8\u4fee\u6539 https://example.com/docs/api \u94fe\u63a5\u8bf4\u660e",
            "\u5efa\u8bae\u4fdd\u6301\u5927\u767d\u8bdd\u6c9f\u901a",
            "\u5c3d\u91cf\u4f18\u5148\u4fdd\u6301\u4ee3\u7801\u6e05\u6670\u76f4\u89c2",
            "\u8bf7\u4fdd\u6301\u6587\u98ce\u7b80\u660e\u6613\u61c2",
            "\u7981\u6b62\u5728\u6c47\u62a5\u4e2d\u4f7f\u7528\u590d\u6742\u672f\u8bed",
            "\u4e25\u7981\u987a\u4ece\u7528\u6237\u9519\u8bef\u5047\u8bbe",
            "\u4e0d\u5f97\u5ffd\u7565\u8fb9\u754c\u6761\u4ef6\u601d\u8003",
            "\u4e0d\u51c6\u8df3\u8fc7\u67b6\u6784\u6743\u8861\u8ba8\u8bba",
            "\u8bf7\u52ff\u8fc7\u5ea6\u8bbe\u8ba1\u62bd\u8c61\u5c42",
            "\u5207\u52ff\u76f2\u76ee\u91cd\u6784\u6b63\u5e38\u8fd0\u884c\u7684\u6a21\u5757",
            "\u4e0d\u53ef\u5ffd\u89c6\u56e2\u961f\u534f\u4f5c\u4f53\u9a8c",
            "\u4e0d\u5141\u8bb8\u4fee\u6539 A/B \u6d4b\u8bd5\u7b56\u7565",
            "\u7981\u6b62\u6539\u52a8 R/W \u6027\u80fd\u4f18\u5316\u601d\u8def",
            "\u4e0d\u5f97\u4fee\u6539 HTTP/HTTPS \u6982\u5ff5\u8bb2\u89e3",
            "\u8bf7\u52ff\u5220\u9664 EN/ZH \u53cc\u8bed\u5bf9\u7167\u8bf4\u660e",
            "\u4e0d\u53ef\u6539\u52a8 src/core/engine.py \u7684\u6838\u5fc3\u903b\u8f91\u8bbe\u8ba1",
            "\u4e0d\u8981\u4fee\u6539 reports/db/sales.duckdb \u7684\u6ce8\u91ca\u98ce\u683c",
            "\u4e25\u7981\u5199\u51fa\u96be\u61c2\u7684 utils/helper.py \u51fd\u6570",
        ]
        self.assertGreaterEqual(len(negatives), 30)
        for idx, clause in enumerate(negatives):
            kind, cod, spec, _, _ = rc._classify_prompt_clause(clause)
            self.assertEqual(kind, "judgment", msg=f"Negative #{idx} misclassified as {kind}: {clause!r} -> {spec}")
            self.assertFalse(cod)

    # ------------------------------------------------------------------
    # Deliverable 5: 4 v1.9 R2 Polish Cleanups (S-R2-1..S-R2-4)
    # ------------------------------------------------------------------
    def test_06_v19_r2_polish_s_r2_1_through_s_r2_4(self) -> None:
        # S-R2-1: Independent 256-entry caps per domain (260 global roots must NOT starve workspace closure!)
        g_dir = self._tmp / "global_many"
        g_dir.mkdir()
        g_roots = []
        for idx in range(260):
            gf = g_dir / f"g{idx:03d}.md"
            gf.write_text(f"g{idx}\n", encoding="utf-8")
            g_roots.append(str(gf))
        ws_root = self.ws / "MEMORY.md"
        ws_root.write_text("# Workspace root\n" + ("w" * 20), encoding="utf-8")

        p_file = self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_closure_files": g_roots + ["MEMORY.md"],
                "prompt_closure_budget": 100000,
            }
        )
        with mock.patch.dict(os.environ, self._clean_env(), clear=True):
            loaded, err = pol.load_custom_protected_policy({}, str(self.ws))
            self.assertIsNone(err)
            assert loaded is not None
            members, roots = pb._load_or_build_forward_index(self.ws, loaded)
            self.assertIn("memory.md", members)
            _, _, _, _, seen = pb._compute_closure_bytes(self.ws, loaded, roots=roots)
            self.assertIn("memory.md", seen)
            global_seen = [k for k in seen if k.startswith("/")]
            self.assertEqual(len(global_seen), 256)

        # S-R2-2: Single-declared 1-hop global symlink root works when editing EITHER symlink OR real target
        g2_dir = self._tmp / "g2"
        g2_dir.mkdir()
        real_g = g2_dir / "real_global.md"
        real_g.write_text("x" * 150, encoding="utf-8")
        link_g = g2_dir / "link_global.md"
        os.symlink(str(real_g), str(link_g))
        p_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "prompt_budgets": {str(link_g): 100},
                    "prompt_bounce_limit": 5,
                }
            ),
            encoding="utf-8",
        )
        # Growing via real target path is caught by single-declared symlink budget!
        r_real_grow = self._eval("write_file", {"Path": str(real_g), "Content": "x" * 180})
        self.assertEqual(r_real_grow["decision"], "deny", msg=r_real_grow)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_real_grow["reason"])
        # Shrinking via real target path is allowed!
        r_real_shrink = self._eval("write_file", {"Path": str(real_g), "Content": "x" * 90})
        self.assertEqual(r_real_shrink["decision"], "allow", msg=r_real_shrink)

        # S-R2-3: Absent optional redlines.json (clean) vs dangling symlink redlines.json (error)
        chk_absent = pol.inspect_redlines_config(cwd=str(self.ws), env=self._clean_env())
        self.assertTrue(chk_absent["ok"])
        self.assertEqual(chk_absent["status"], "absent")
        ws_red = self.ws / ".vesper" / "redlines.json"
        os.symlink("/nonexistent/target_redlines.json", str(ws_red))
        chk_dangling = pol.inspect_redlines_config(cwd=str(self.ws), env=self._clean_env())
        self.assertFalse(chk_dangling["ok"])
        self.assertEqual(chk_dangling["status"], "dangling_symlink")
        ws_red.unlink()

        # S-R2-4: _MAX_FORWARD_INDEX_DEPTH (3) enforced consistently in both index and closure BFS
        (self.ws / "d0.md").write_text("[d1](./d1.md)\n", encoding="utf-8")
        (self.ws / "d1.md").write_text("[d2](./d2.md)\n", encoding="utf-8")
        (self.ws / "d2.md").write_text("[d3](./d3.md)\n", encoding="utf-8")
        (self.ws / "d3.md").write_text("[d4](./d4.md)\n", encoding="utf-8")
        (self.ws / "d4.md").write_text("DEPTH4_OUT_OF_BOUND\n", encoding="utf-8")
        p_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "prompt_closure_files": ["d0.md"],
                    "prompt_closure_budget": 10000,
                }
            ),
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, self._clean_env(), clear=True):
            loaded_d, _ = pol.load_custom_protected_policy({}, str(self.ws))
            assert loaded_d is not None
            idx_m, idx_r = pb._load_or_build_forward_index(self.ws, loaded_d)
            _, _, _, _, bfs_seen = pb._compute_closure_bytes(self.ws, loaded_d, roots=idx_r)
            self.assertIn("d3.md", idx_m)
            self.assertIn("d3.md", bfs_seen)
            self.assertNotIn("d4.md", idx_m)
            self.assertNotIn("d4.md", bfs_seen)


if __name__ == "__main__":
    unittest.main()
