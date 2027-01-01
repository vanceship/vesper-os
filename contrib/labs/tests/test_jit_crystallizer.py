"""Unit and adversarial tests for `05_engines/jit_crystallizer.py` and `01_contracts/jit_receipt.schema.json`."""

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

if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import REPO_ROOT, load_vesper_module

jit_mod = load_vesper_module("vesper_jit_crystallizer", "contrib/labs/jit_crystallizer.py")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestJitCrystallizer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper-jit-test-")).resolve()
        self.db_path = self._tmp / "jit_ledger.sqlite"
        self.bank_path = self._tmp / "immunity_bank.jsonl"
        self.tool_ok = self._tmp / "tool_ok.py"
        self.tool_ok.write_text(
            "import json, os, sys\n"
            "print(json.dumps({'status': 'ok', 'args': sys.argv[1:], 'secret_present': 'VESPER_SECRET_TEST_LEAK' in os.environ}))\n",
            encoding="utf-8",
        )
        self.in_hash = _sha256(b"canonical-input-v1")
        self.out_artifact = self._tmp / "artifact.json"
        self.out_artifact.write_bytes(b'{"result": 42}\n')
        self.out_hash = _sha256(self.out_artifact.read_bytes())

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_schema_contract_structure(self) -> None:
        schema_path = REPO_ROOT / "python" / "01_contracts" / "jit_receipt.schema.json"
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        defs = doc["$defs"]
        self.assertIn("JitReceipt", defs)
        self.assertIn("JitCheckResult", defs)
        self.assertIn("JitDeoptRecord", defs)
        req = set(defs["JitReceipt"]["required"])
        self.assertTrue(
            {
                "task_key",
                "input_hash",
                "operator_version",
                "rule_version",
                "tool_sha256",
                "output_sha256",
                "success_count",
                "status",
                "expires_at",
                "created_at",
            }
            <= req
        )

    def test_wal_0600_permissions_and_symlink_refusal(self) -> None:
        with jit_mod.JitCrystallizer(self.db_path) as jit:
            self.assertEqual(jit.journal_mode(), "wal")
        mode = stat.S_IMODE(os.lstat(self.db_path).st_mode)
        self.assertEqual(mode, 0o600)

        sym_db = self._tmp / "sym.sqlite"
        os.symlink(str(self.db_path), str(sym_db))
        with self.assertRaises(jit_mod.JitSecurityError):
            jit_mod.JitCrystallizer(sym_db)

    def test_auto_promote_at_two_successes_and_exact_reuse_and_all_fail_closed_misses(self) -> None:
        with jit_mod.JitCrystallizer(self.db_path) as jit:
            with self.assertRaises(ValueError):
                jit.observe(
                    task_key="t.invalid",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="rule-1",
                    min_successes=1,
                )

            r1 = jit.observe(
                task_key="report.build",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="rule-1",
                tool_path=self.tool_ok,
                output_path=self.out_artifact,
                ttl_seconds=300.0,
                now=1000.0,
            )
            self.assertEqual(r1["status"], "observed")
            self.assertEqual(r1["success_count"], 1)

            c_obs = jit.check(
                task_key="report.build",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="rule-1",
                now=1001.0,
            )
            self.assertEqual(c_obs["decision"], "MISS_RECOMPUTE")
            self.assertEqual(c_obs["reason_code"], "MISS_NOT_CRYSTALLIZED")

            r2 = jit.observe(
                task_key="report.build",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="rule-1",
                tool_path=self.tool_ok,
                output_path=self.out_artifact,
                ttl_seconds=300.0,
                now=1002.0,
            )
            self.assertEqual(r2["status"], "crystallized")
            self.assertEqual(r2["success_count"], 2)

            # Exact 0-token hit
            hit = jit.check(
                task_key="report.build",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="rule-1",
                now=1100.0,
            )
            self.assertEqual(hit["decision"], "REUSE_RECEIPT")
            self.assertEqual(hit["reason_code"], "RECEIPT_EXACT_MATCH")

            # Fail-closed checks: input_hash, operator_version, rule_version, expiry
            self.assertEqual(
                jit.check(
                    task_key="report.build",
                    input_hash=_sha256(b"different-input"),
                    operator_version="op-1",
                    rule_version="rule-1",
                    now=1100.0,
                )["reason_code"],
                "MISS_INPUT_HASH_MISMATCH",
            )
            self.assertEqual(
                jit.check(
                    task_key="report.build",
                    input_hash=self.in_hash,
                    operator_version="op-2",
                    rule_version="rule-1",
                    now=1100.0,
                )["reason_code"],
                "MISS_OPERATOR_VERSION_MISMATCH",
            )
            self.assertEqual(
                jit.check(
                    task_key="report.build",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="rule-2",
                    now=1100.0,
                )["reason_code"],
                "MISS_RULE_VERSION_MISMATCH",
            )
            self.assertEqual(
                jit.check(
                    task_key="report.build",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="rule-1",
                    now=1400.0,
                )["reason_code"],
                "MISS_EXPIRED",
            )

            # 1-byte tamper of existing output artifact fails closed
            orig_art = self.out_artifact.read_bytes()
            self.out_artifact.write_bytes(b'{"result": 43}\n')
            m_out = jit.check(
                task_key="report.build",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="rule-1",
                now=1100.0,
            )
            self.assertEqual(m_out["decision"], "MISS_RECOMPUTE")
            self.assertEqual(m_out["reason_code"], "MISS_OUTPUT_HASH_MISMATCH")
            self.out_artifact.write_bytes(orig_art)

            # 1-byte tamper of crystallized tool fails closed
            self.tool_ok.write_text(self.tool_ok.read_text(encoding="utf-8") + "# tamper\n", encoding="utf-8")
            m_tool = jit.check(
                task_key="report.build",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="rule-1",
                now=1100.0,
            )
            self.assertEqual(m_tool["decision"], "MISS_RECOMPUTE")
            self.assertEqual(m_tool["reason_code"], "MISS_TOOL_HASH_MISMATCH")

    def test_explicit_promote_requires_min_successes_and_rejects_symlink_tool(self) -> None:
        sym_tool = self._tmp / "sym_tool.py"
        os.symlink(str(self.tool_ok), str(sym_tool))
        with jit_mod.JitCrystallizer(self.db_path) as jit:
            jit.observe(
                task_key="manual.pro",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="r-1",
                output_sha256=self.out_hash,
                now=100.0,
            )
            with self.assertRaises(jit_mod.JitCrystallizerError):
                jit.promote(task_key="manual.pro", tool_path=self.tool_ok, now=101.0)

            jit.observe(
                task_key="manual.pro",
                input_hash=self.in_hash,
                operator_version="op-1",
                rule_version="r-1",
                output_sha256=self.out_hash,
                now=102.0,
            )
            with self.assertRaises(jit_mod.JitSecurityError):
                jit.promote(task_key="manual.pro", tool_path=sym_tool, now=103.0)

            pro = jit.promote(task_key="manual.pro", tool_path=self.tool_ok, now=104.0)
            self.assertEqual(pro["status"], "crystallized")
            self.assertEqual(pro["tool_sha256"], _sha256(self.tool_ok.read_bytes()))

    def test_run_or_deopt_scrubbed_env_and_auto_deopt_vectors(self) -> None:
        os.environ["VESPER_SECRET_TEST_LEAK"] = "do-not-expose"
        try:
            with jit_mod.JitCrystallizer(self.db_path) as jit:
                # 1. Healthy run verifies scrubbed environment
                for step in range(2):
                    jit.observe(
                        task_key="hygiene.ok",
                        input_hash=self.in_hash,
                        operator_version="op-1",
                        rule_version="r-1",
                        tool_path=self.tool_ok,
                        output_sha256=self.out_hash,
                        now=1000.0 + step,
                    )
                res_ok = jit.run_or_deopt(
                    task_key="hygiene.ok",
                    input_hash=_sha256(b"next-input"),
                    operator_version="op-1",
                    rule_version="r-1",
                    tool_args=["--ping"],
                    expected_json_keys=["status", "secret_present"],
                    timeout_sec=5.0,
                    now=1005.0,
                )
                self.assertEqual(res_ok["decision"], "TOOL_EXECUTED")
                self.assertFalse(res_ok["parsed_json"]["secret_present"])
                self.assertEqual(res_ok["parsed_json"]["args"], ["--ping"])

                # 2. Non-zero exit -> DEOPT_FALLBACK + Immunity Bank seed
                tool_fail = self._tmp / "tool_fail.py"
                tool_fail.write_text("import sys; sys.stderr.write('boom'); sys.exit(3)\n", encoding="utf-8")
                for step in range(2):
                    jit.observe(
                        task_key="deopt.rc",
                        input_hash=self.in_hash,
                        operator_version="op-1",
                        rule_version="r-1",
                        tool_path=tool_fail,
                        output_sha256=self.out_hash,
                        now=1000.0 + step,
                    )
                d_rc = jit.run_or_deopt(
                    task_key="deopt.rc",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    immunity_bank_path=self.bank_path,
                    now=1010.0,
                )
                self.assertEqual(d_rc["decision"], "DEOPT_FALLBACK")
                self.assertEqual(d_rc["reason_code"], "DEOPT_NONZERO_EXIT")
                self.assertIsNotNone(d_rc["immunity_seed_id"])
                self.assertEqual(jit.status("deopt.rc")["receipt"]["status"], "deopted")
                self.assertEqual(len(self.bank_path.read_text(encoding="utf-8").strip().splitlines()), 1)

                # 3. Timeout -> DEOPT_TIMEOUT
                tool_slow = self._tmp / "tool_slow.py"
                tool_slow.write_text("import time; time.sleep(5)\n", encoding="utf-8")
                for step in range(2):
                    jit.observe(
                        task_key="deopt.timeout",
                        input_hash=self.in_hash,
                        operator_version="op-1",
                        rule_version="r-1",
                        tool_path=tool_slow,
                        output_sha256=self.out_hash,
                        now=1000.0 + step,
                    )
                d_to = jit.run_or_deopt(
                    task_key="deopt.timeout",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    timeout_sec=0.25,
                    now=1010.0,
                )
                self.assertEqual(d_to["decision"], "DEOPT_FALLBACK")
                self.assertEqual(d_to["reason_code"], "DEOPT_TIMEOUT")

                # 4. Empty output -> DEOPT_EMPTY_OUTPUT (non-vacuous check)
                tool_empty = self._tmp / "tool_empty.py"
                tool_empty.write_text("pass\n", encoding="utf-8")
                for step in range(2):
                    jit.observe(
                        task_key="deopt.empty",
                        input_hash=self.in_hash,
                        operator_version="op-1",
                        rule_version="r-1",
                        tool_path=tool_empty,
                        output_sha256=self.out_hash,
                        now=1000.0 + step,
                    )
                d_emp = jit.run_or_deopt(
                    task_key="deopt.empty",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    now=1010.0,
                )
                self.assertEqual(d_emp["decision"], "DEOPT_FALLBACK")
                self.assertEqual(d_emp["reason_code"], "DEOPT_EMPTY_OUTPUT")

                # 5. Schema mismatch -> DEOPT_SCHEMA_MISMATCH
                d_sch = jit.run_or_deopt(
                    task_key="hygiene.ok",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    expected_json_keys=["missing_required_field"],
                    now=1010.0,
                )
                self.assertEqual(d_sch["decision"], "DEOPT_FALLBACK")
                self.assertEqual(d_sch["reason_code"], "DEOPT_SCHEMA_MISMATCH")
                self.assertEqual(jit.status("hygiene.ok")["receipt"]["status"], "deopted")

                # Re-observing after deopt starts fresh at count=1 (cannot immediately crystallize)
                reobs = jit.observe(
                    task_key="hygiene.ok",
                    input_hash=self.in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    tool_path=self.tool_ok,
                    output_sha256=self.out_hash,
                    now=1020.0,
                )
                self.assertEqual(reobs["status"], "observed")
                self.assertEqual(reobs["success_count"], 1)
        finally:
            os.environ.pop("VESPER_SECRET_TEST_LEAK", None)

    def test_vesper_cli_jit_dispatch_roundtrip(self) -> None:
        state_dir = self._tmp / "state"
        for _ in range(2):
            p = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "vesper.py"),
                    "--state-dir",
                    str(state_dir),
                    "jit",
                    "observe",
                    "--task-key",
                    "cli.demo",
                    "--input-hash",
                    self.in_hash,
                    "--operator-version",
                    "op-1",
                    "--rule-version",
                    "r-1",
                    "--tool-path",
                    str(self.tool_ok),
                    "--output-sha256",
                    self.out_hash,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(p.stdout)
            self.assertEqual(data["task_key"], "cli.demo")

        chk = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "vesper.py"),
                "--state-dir",
                str(state_dir),
                "jit",
                "check",
                "--task-key",
                "cli.demo",
                "--input-hash",
                self.in_hash,
                "--operator-version",
                "op-1",
                "--rule-version",
                "r-1",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(chk.stdout)["decision"], "REUSE_RECEIPT")


if __name__ == "__main__":
    unittest.main()
