"""Permanent pure-English tests for Prompt-Budget Closure Ratchet, Rule Conservation & 2-Bounce Breaker (v1.7.0)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"
SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "protected_paths.schema.json"
ENVELOPE_SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "envelope.schema.json"
NOW = 1_800_000_000.0
HMAC_KEY = "vesper-v17-test-hmac-key"


def _eval_tool(
    tool: str,
    args: dict,
    *,
    cwd: str,
    extra_payload: dict | None = None,
    mode: str = "unattended",
    now: float = NOW,
) -> dict:
    payload: dict = {
        "hookEventName": "PreToolUse",
        "toolCall": {"name": tool, "args": args},
        "cwd": cwd,
    }
    if extra_payload:
        payload.update(extra_payload)
    return rg.evaluate_hook_raw(json.dumps(payload), mode=mode, now=now)


def _extract_contract(reason: str) -> dict:
    marker = "contract="
    assert marker in reason, f"Missing machine-readable contract in reason: {reason}"
    return json.loads(reason.split(marker, 1)[1])


def _sign_grant(target: str, content: str, action: str, *, key: str = HMAC_KEY) -> dict:
    sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    draft = {
        "envelope_id": f"env-{action}-v17",
        "issuer": "test-human",
        "issued_at": NOW - 10.0,
        "expires_at": NOW + 300.0,
        "kill_all": False,
        "grants": [{"action": action, "target": target, "content_sha256": sha}],
    }
    return rg.sign_envelope(draft, alg="hmac-sha256", key_id="ops-v17", hmac_key=key)


class TestPromptBudgetRatchet(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_pbr_")).resolve()
        self.ws = self._tmp / "ws"
        self.ws.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _write_policy(self, doc: dict, path: Path | None = None) -> Path:
        p = path or (self.ws / ".vesper" / "protected_paths.json")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return p

    def test_schema_and_strict_policy_validation(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["additionalProperties"], False)
        for field in (
            "prompt_budgets",
            "prompt_closure_budget",
            "prompt_closure_files",
            "rule_ledger_path",
            "prompt_bounce_limit",
            "prompt_bounce_state_path",
        ):
            self.assertIn(field, schema["properties"])

        env_schema = json.loads(ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertIn(
            "retire_prompt_rule",
            env_schema["properties"]["grants"]["items"]["properties"]["action"]["examples"],
        )

        # Invalid field types/ranges must fail closed with PROTECTED_PATHS_POLICY_INVALID
        bad_docs = [
            {"schema_version": "1.0", "prompt_budgets": {"MEMORY.md": True}},
            {"schema_version": "1.0", "prompt_budgets": {"MEMORY.md": 32}},
            {"schema_version": "1.0", "prompt_budgets": {"MEMORY.md": 2_000_000}},
            {"schema_version": "1.0", "prompt_budgets": {"": 256}},
            {"schema_version": "1.0", "prompt_budgets": {"bad\x00.md": 256}},
            {"schema_version": "1.0", "prompt_closure_budget": False},
            {"schema_version": "1.0", "prompt_closure_budget": 64},
            {"schema_version": "1.0", "prompt_closure_budget": 5_000_000},
            {"schema_version": "1.0", "prompt_bounce_limit": 0},
            {"schema_version": "1.0", "prompt_bounce_limit": True},
            {"schema_version": "1.0", "prompt_closure_files": [""]},
            {"schema_version": "1.0", "rule_ledger_path": "  "},
            {"schema_version": "1.0", "prompt_bounce_state_path": "bad\x00.json"},
        ]
        for idx, doc in enumerate(bad_docs):
            with self.subTest(idx=idx, doc=doc):
                pol = self._write_policy(doc, self._tmp / f"bad_{idx}.json")
                res = _eval_tool(
                    "write_file",
                    {"Path": "MEMORY.md", "Content": "ok"},
                    cwd=str(self.ws),
                    extra_payload={"protectedPathsFile": str(pol)},
                )
                self.assertEqual(res["decision"], "deny")
                self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", res["reason"])

    def test_legacy_bloated_file_read_allowed_shrink_allowed_grow_denied_with_contract(self) -> None:
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 1024},
                "prompt_closure_budget": 4096,
                "prompt_bounce_limit": 3,
            }
        )
        mem = self.ws / "MEMORY.md"
        legacy_20kb = "# Memory\n" + ("rule-line-padding-0123456789\n" * 700)
        mem.write_text(legacy_20kb, encoding="utf-8")
        old_size = mem.stat().st_size
        self.assertGreater(old_size, 18000)

        # 1. Reading bloated file is ALWAYS allowed
        r_read = _eval_tool("read_file", {"Path": "MEMORY.md"}, cwd=str(self.ws))
        self.assertEqual(r_read["decision"], "allow", msg=r_read)

        # 2. Growing write is DENIED with structured compile contract
        r_grow = _eval_tool(
            "write_file",
            {"Path": "MEMORY.md", "Content": legacy_20kb + "extra bloat\n"},
            cwd=str(self.ws),
        )
        self.assertEqual(r_grow["decision"], "deny", msg=r_grow)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_grow["reason"])
        contract = _extract_contract(r_grow["reason"])
        self.assertEqual(contract["code"], "PROMPT_BUDGET_EXCEEDED")
        self.assertEqual(contract["target"], "MEMORY.md")
        self.assertEqual(contract["old_bytes"], old_size)
        self.assertGreater(contract["projected_bytes"], old_size)
        self.assertEqual(contract["budget_bytes"], 1024)
        self.assertGreater(contract["excess_bytes"], 0)
        self.assertEqual(contract["closure_budget"], 4096)
        self.assertTrue(any("vesper rules scan" in step for step in contract["remediation"]))

        # 3. True no-op (identical content) is ALLOWED without bouncing;
        #    content-changing flat (equal-byte) write on over-budget file is DENIED
        r_noop = _eval_tool(
            "write_file",
            {"Path": "MEMORY.md", "Content": legacy_20kb},
            cwd=str(self.ws),
        )
        self.assertEqual(r_noop["decision"], "allow", msg=r_noop)

        flat_changed = legacy_20kb.replace("# Memory", "# MEMORY", 1)
        self.assertEqual(len(flat_changed.encode("utf-8")), old_size)
        r_flat = _eval_tool(
            "write_file",
            {"Path": "MEMORY.md", "Content": flat_changed},
            cwd=str(self.ws),
        )
        self.assertEqual(r_flat["decision"], "deny", msg=r_flat)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_flat["reason"])

        # 4. Strictly shrinking write_file is ALLOWED (zero deadlock!)
        shrunk = "# Memory\n" + ("rule-line-padding-0123456789\n" * 400)
        r_shrink = _eval_tool(
            "write_file",
            {"Path": "MEMORY.md", "Content": shrunk},
            cwd=str(self.ws),
        )
        self.assertEqual(r_shrink["decision"], "allow", msg=r_shrink)

        # 5. Strictly shrinking edit_file (in-memory projection) is ALLOWED; growing edit_file is DENIED
        r_edit_shrink = _eval_tool(
            "edit_file",
            {"Path": "MEMORY.md", "Target": "rule-line-padding-0123456789\n", "Replacement": "short\n"},
            cwd=str(self.ws),
        )
        self.assertEqual(r_edit_shrink["decision"], "allow", msg=r_edit_shrink)

        r_edit_grow = _eval_tool(
            "edit_file",
            {"Path": "MEMORY.md", "Target": "# Memory", "Replacement": "# Memory " + ("X" * 200)},
            cwd=str(self.ws),
        )
        self.assertEqual(r_edit_grow["decision"], "deny", msg=r_edit_grow)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_edit_grow["reason"])

        # 6. Normal non-prompt file is untouched by prompt budget
        r_src = _eval_tool("write_file", {"Path": "src/app.py", "Content": "x = 1\n" * 2000}, cwd=str(self.ws))
        self.assertEqual(r_src["decision"], "allow", msg=r_src)

    def test_closure_budget_blocks_splitting_one_file_into_ten_linked_files(self) -> None:
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 2048},
                "prompt_closure_budget": 2048,
                "prompt_bounce_limit": 5,
            }
        )
        # Seed MEMORY.md linking 10 sub-files via Markdown links, @-imports, and include directives
        links = [
            f"- [Part {i}](./parts/sub_{i}.md)" if i < 4 else (
                f"- @./parts/sub_{i}.md" if i < 7 else f"include: parts/sub_{i}.md"
            )
            for i in range(10)
        ]
        (self.ws / "MEMORY.md").write_text("# Root\n" + "\n".join(links) + "\n", encoding="utf-8")
        parts_dir = self.ws / "parts"
        parts_dir.mkdir()
        # Create first 9 sub-files totaling ~1800 unique bytes
        for i in range(9):
            (parts_dir / f"sub_{i}.md").write_text(f"# Part {i}\n" + (f"unique_content_{i}_" * 10) + "\n", encoding="utf-8")

        # Creating the 10th linked file (400 bytes) crosses 2048-byte closure budget -> BLOCKED!
        r_10 = _eval_tool(
            "write_file",
            {"Path": "parts/sub_9.md", "Content": "# Part 9\n" + ("unique_bloat_9_" * 30) + "\n"},
            cwd=str(self.ws),
        )
        self.assertEqual(r_10["decision"], "deny", msg=r_10)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_10["reason"])
        contract = _extract_contract(r_10["reason"])
        self.assertGreater(contract["projected_closure_bytes"], 2048)
        self.assertEqual(contract["closure_budget"], 2048)

        # Identical duplicate content is deduplicated by SHA-256 (does not double-count)
        dup_body = (parts_dir / "sub_0.md").read_text(encoding="utf-8")
        r_dup = _eval_tool(
            "write_file",
            {"Path": "parts/sub_9.md", "Content": dup_body},
            cwd=str(self.ws),
        )
        self.assertEqual(r_dup["decision"], "allow", msg=r_dup)

    def test_rule_conservation_lock_verified_vs_unverified_and_retire_envelope(self) -> None:
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"MEMORY.md": 4096},
                "rule_ledger_path": ".vesper/rule_ledger.json",
                "prompt_bounce_limit": 5,
            }
        )
        mem = self.ws / "MEMORY.md"
        mem.write_text(
            "# Workspace Rules\n"
            "- Never read .env files directly.\n"
            "- Keep replies concise and direct.\n",
            encoding="utf-8",
        )
        val_file = self.ws / "validators" / "check_env.py"
        val_file.parent.mkdir(parents=True)
        val_file.write_text("def validate(p):\n    return ('.env' not in p, 'ok')\n", encoding="utf-8")
        test_file = self.ws / "tests" / "test_check_env.py"
        test_file.parent.mkdir(parents=True)
        test_file.write_text("assert True\n", encoding="utf-8")

        r1_sha = rc.compute_line_slice_sha256(mem, 2, 2)
        r2_sha = rc.compute_line_slice_sha256(mem, 3, 3)
        val_sha = rc.compute_file_sha256(val_file)

        ledger_path = self.ws / ".vesper" / "rule_ledger.json"
        env_ir = {"schema_version": "1.0", "kind": "forbid_path", "params": {"paths": [".env"]}}
        ledger_doc = {
            "schema_version": "1.0",
            "rules": [
                {
                    "rule_id": "RULE-ENV",
                    "title": "Forbid reading .env",
                    "source_file": "MEMORY.md",
                    "line_start": 2,
                    "line_end": 2,
                    "source_sha256": r1_sha,
                    "codifiable": True,
                    "ir": env_ir,
                    "ir_sha256": rc.compute_ir_sha256(env_ir),
                    "validator_path": "validators/check_env.py",
                    "validator_sha256": val_sha,
                    "test_paths": ["tests/test_check_env.py"],
                    "status": "pending",
                },
                {
                    "rule_id": "RULE-TONE",
                    "title": "Concise replies",
                    "source_file": "MEMORY.md",
                    "line_start": 3,
                    "line_end": 3,
                    "source_sha256": r2_sha,
                    "codifiable": False,
                    "protected_judgment": True,
                    "non_codifiable_reason": "Editorial tone is subjective.",
                },
            ],
        }
        ledger_path.write_text(json.dumps(ledger_doc, indent=2), encoding="utf-8")

        # 1. Removing pending mechanical rule is BLOCKED by Rule Conservation Law
        shrunk_no_r1 = "# Workspace Rules\n- Keep replies concise and direct.\n"
        r_block = _eval_tool("write_file", {"Path": "MEMORY.md", "Content": shrunk_no_r1}, cwd=str(self.ws))
        self.assertEqual(r_block["decision"], "deny", msg=r_block)
        self.assertIn("[G5:RULE_EVAPORATION_BLOCKED]", r_block["reason"])
        self.assertEqual(_extract_contract(r_block["reason"])["missing_rule_ids"], ["RULE-ENV"])

        # 2. A write_protected_rule grant CANNOT unlock rule retirement (strict action separation!)
        wrong_env = _sign_grant("MEMORY.md", shrunk_no_r1, "write_protected_rule")
        with mock.patch.dict(os.environ, {"VESPER_ENVELOPE_HMAC_KEY": HMAC_KEY}):
            r_wrong = _eval_tool(
                "write_file",
                {"Path": "MEMORY.md", "Content": shrunk_no_r1},
                cwd=str(self.ws),
                extra_payload={"unlockEnvelope": wrong_env},
            )
            self.assertEqual(r_wrong["decision"], "deny", msg=r_wrong)
            self.assertIn("[G5:RULE_EVAPORATION_BLOCKED]", r_wrong["reason"])

            # 3. Signed retire_prompt_rule grant matching exact projected bytes ALLOWS retirement!
            retire_env = _sign_grant("MEMORY.md", shrunk_no_r1, "retire_prompt_rule")
            r_retire_ok = _eval_tool(
                "write_file",
                {"Path": "MEMORY.md", "Content": shrunk_no_r1},
                cwd=str(self.ws),
                extra_payload={"unlockEnvelope": retire_env},
            )
            self.assertEqual(r_retire_ok["decision"], "allow", msg=r_retire_ok)

            # 4. retire_prompt_rule CANNOT unlock a G6 protected write to AGENTS.md!
            g6_retire_env = _sign_grant("AGENTS.md", "# small\n", "retire_prompt_rule")
            r_g6_sep = _eval_tool(
                "write_file",
                {"Path": "AGENTS.md", "Content": "# small\n"},
                cwd=str(self.ws),
                extra_payload={"unlockEnvelope": g6_retire_env},
            )
            self.assertEqual(r_g6_sep["decision"], "deny", msg=r_g6_sep)
            self.assertIn("[G6:PROTECTED_CONSTITUTION_LOCKED]", r_g6_sep["reason"])

        # 5. Mark RULE-ENV as verified -> removing RULE-ENV is ALLOWED even while RULE-TONE shifts up!
        ledger_doc["rules"][0]["status"] = "verified"
        ledger_path.write_text(json.dumps(ledger_doc, indent=2), encoding="utf-8")
        r_ver_ok = _eval_tool("write_file", {"Path": "MEMORY.md", "Content": shrunk_no_r1}, cwd=str(self.ws))
        self.assertEqual(r_ver_ok["decision"], "allow", msg=r_ver_ok)

        # 6. Tampering validator on disk invalidates verified conservation -> BLOCKED!
        val_file.write_text("# tampered\n", encoding="utf-8")
        r_tamper = _eval_tool("write_file", {"Path": "MEMORY.md", "Content": shrunk_no_r1}, cwd=str(self.ws))
        self.assertEqual(r_tamper["decision"], "deny", msg=r_tamper)
        self.assertIn("[G5:RULE_EVAPORATION_BLOCKED]", r_tamper["reason"])
        val_file.write_text("def validate(p):\n    return ('.env' not in p, 'ok')\n", encoding="utf-8")

        # 7. Deleting protected_judgment rule without retire_prompt_rule envelope -> BLOCKED!
        no_judgment = "# Workspace Rules\n"
        r_judg = _eval_tool("write_file", {"Path": "MEMORY.md", "Content": no_judgment}, cwd=str(self.ws))
        self.assertEqual(r_judg["decision"], "deny", msg=r_judg)
        self.assertIn("[G5:RULE_EVAPORATION_BLOCKED]", r_judg["reason"])
        self.assertEqual(_extract_contract(r_judg["reason"])["missing_rule_ids"], ["RULE-TONE"])

    def test_shell_write_guard_and_two_bounce_circuit_breaker_with_reset(self) -> None:
        bounce_file = self.ws / ".vesper" / "custom_bounce.json"
        self._write_policy(
            {
                "schema_version": "1.0",
                "prompt_budgets": {"SKILL.md": 128},
                "prompt_bounce_limit": 2,
                "prompt_bounce_state_path": str(bounce_file),
            }
        )
        skill = self.ws / "SKILL.md"
        skill.write_text("# Skill\n" + ("x" * 200) + "\n", encoding="utf-8")

        # Read-only shell command allowed
        r_cat = _eval_tool("run_command", {"CommandLine": "cat SKILL.md"}, cwd=str(self.ws))
        self.assertEqual(r_cat["decision"], "allow", msg=r_cat)

        # Blind shell write (>>) denied (bounce 1)
        r_b1 = _eval_tool("run_command", {"CommandLine": "echo bloat >> SKILL.md"}, cwd=str(self.ws))
        self.assertEqual(r_b1["decision"], "deny", msg=r_b1)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_b1["reason"])
        self.assertEqual(_extract_contract(r_b1["reason"])["bounces_remaining"], 1)

        # Bounce 2 via growing write_file
        r_b2 = _eval_tool("write_file", {"Path": "SKILL.md", "Content": "x" * 300}, cwd=str(self.ws))
        self.assertEqual(r_b2["decision"], "deny", msg=r_b2)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_b2["reason"])
        self.assertEqual(_extract_contract(r_b2["reason"])["bounces_remaining"], 0)

        # Bounce 3 -> trips PROMPT_BOUNCE_BREAKER with COOLDOWN_DEFER!
        r_b3 = _eval_tool("write_file", {"Path": "SKILL.md", "Content": "x" * 300}, cwd=str(self.ws))
        self.assertEqual(r_b3["decision"], "deny", msg=r_b3)
        self.assertIn("[G5:PROMPT_BOUNCE_BREAKER]", r_b3["reason"])
        c3 = _extract_contract(r_b3["reason"])
        self.assertEqual(c3["status"], "COOLDOWN_DEFER")
        self.assertEqual(c3["bounces"], 3)

        # Compliant shrinking edit is ALLOWED and resets bounce counter to 0
        r_ok = _eval_tool("write_file", {"Path": "SKILL.md", "Content": "# Skill\nshort\n"}, cwd=str(self.ws))
        self.assertEqual(r_ok["decision"], "allow", msg=r_ok)

        # Next denial starts fresh at bounce 1 (not COOLDOWN_DEFER)
        r_fresh = _eval_tool("write_file", {"Path": "SKILL.md", "Content": "y" * 300}, cwd=str(self.ws))
        self.assertEqual(r_fresh["decision"], "deny", msg=r_fresh)
        self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", r_fresh["reason"])
        self.assertEqual(_extract_contract(r_fresh["reason"])["bounces"], 1)

    def test_zero_cross_call_leak_and_zero_fast_path_import_when_unset(self) -> None:
        # Call 1: workspace with budget active
        self._write_policy({"schema_version": "1.0", "prompt_budgets": {"MEMORY.md": 128}})
        r1 = _eval_tool("write_file", {"Path": "MEMORY.md", "Content": "z" * 300}, cwd=str(self.ws))
        self.assertEqual(r1["decision"], "deny")

        # Call 2: clean workspace without policy must NOT inherit budget
        clean_ws = self._tmp / "clean_ws"
        clean_ws.mkdir()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VESPER_PROTECTED_PATHS_FILE", None)
            r2 = _eval_tool("write_file", {"Path": "MEMORY.md", "Content": "z" * 300}, cwd=str(clean_ws))
            self.assertEqual(r2["decision"], "allow", msg=r2)

        # Verify zero lazy import of _redline_prompt_budget when policy is unset
        probe = (
            "import json, sys\n"
            "import importlib.util\n"
            f"spec = importlib.util.spec_from_file_location('rg', {str(GUARD_SCRIPT)!r})\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            f"payload = json.dumps({{'hookEventName': 'PreToolUse', 'cwd': {str(clean_ws)!r}, "
            "'toolCall': {'name': 'read_file', 'args': {'Path': 'README.md'}}})\n"
            "res = mod.evaluate_hook_raw(payload)\n"
            "assert res['decision'] == 'allow', res\n"
            "assert 'vesper_redline_prompt_budget' not in sys.modules\n"
            "assert 'vesper_redline_policy' not in sys.modules\n"
            "print('FAST_PATH_CLEAN')\n"
        )
        env = {k: v for k, v in os.environ.items() if k != "VESPER_PROTECTED_PATHS_FILE"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("FAST_PATH_CLEAN", proc.stdout)


if __name__ == "__main__":
    unittest.main()
