"""Permanent regression tests for the VesperOS v1.5.0 Codex QA self-healing patches (QA-01 through QA-05).

100% Python 3.9+ stdlib, pure English, zero personal paths or secrets:
  - QA-01: Generic request schema_version and explicit non-object tool_input validation + schema PreToolUse tool constraint
  - QA-02: Auto-detection of minimal neutral Stop/PreInvocation envelopes without regressing claude-code or antigravity
  - QA-03: Release documentation (`README.zh-CN.md`, `CHANGELOG.md`, `docs/HOOK_PROTOCOL.md`) wheel packaging contract
  - QA-04: Case-distinct custom protected paths policy source preservation on case-sensitive filesystems
  - QA-05: Strict separation between write and delete unlock envelope grant actions
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock
import zipfile

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "hook_protocol.schema.json"
NOW = 1_800_000_000.0


def _load_build_backend():
    spec = importlib.util.spec_from_file_location("vesper_build_v15_qa", str(REPO_ROOT / "python" / "_vesper_build.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestV15QaFixes(unittest.TestCase):
    def test_qa01_generic_request_schema_version_and_tool_input_validation(self) -> None:
        base = {"event": "PreToolUse", "tool": "read"}

        # Omitted schema_version and omitted tool_input default cleanly and allow
        ok_default = rg.evaluate_hook_raw(json.dumps(base), protocol="generic")
        self.assertEqual(ok_default["protocol"], "generic")
        self.assertEqual(ok_default["decision"], "allow")

        ok_explicit = rg.evaluate_hook_raw(
            json.dumps({**base, "schema_version": "1.0", "tool_input": {"path": "README.md"}}),
            protocol="generic",
        )
        self.assertEqual(ok_explicit["decision"], "allow")

        # Invalid schema_version must fail closed
        for bad_ver in ("2.0", "0.9", "", None, 1, True):
            with self.subTest(schema_version=bad_ver):
                out = rg.evaluate_hook_raw(
                    json.dumps({**base, "schema_version": bad_ver}),
                    protocol="generic",
                )
                self.assertEqual(out["protocol"], "generic")
                self.assertEqual(out["schema_version"], "1.0")
                self.assertEqual(out["decision"], "deny")
                self.assertIn("FAIL_CLOSED", out["reason"])

        # Explicit non-object tool_input (including null, list, string, int) must fail closed
        for bad_input in (None, [], "README.md", 0, True):
            with self.subTest(tool_input=bad_input):
                out = rg.evaluate_hook_raw(
                    json.dumps({**base, "tool_input": bad_input}),
                    protocol="generic",
                )
                self.assertEqual(out["protocol"], "generic")
                self.assertEqual(out["decision"], "deny")
                self.assertIn("FAIL_CLOSED", out["reason"])

        # Verify JSON Schema enforces non-blank `tool` when event == "PreToolUse"
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        req_def = schema["$defs"]["GenericHookRequest"]
        self.assertEqual(req_def["if"]["properties"]["event"]["const"], "PreToolUse")
        self.assertEqual(req_def["then"]["required"], ["tool"])
        self.assertEqual(req_def["properties"]["tool"]["pattern"], r"\S")

    def test_qa02_auto_detect_minimal_neutral_envelopes_without_protocol_collision(self) -> None:
        minimal_envelopes = (
            {"event": "Stop"},
            {"event": "PreInvocation", "previous_step_external": True},
            {"event": "PreInvocation"},
        )
        for body in minimal_envelopes:
            with self.subTest(body=body):
                explicit = rg.evaluate_hook_raw(json.dumps(body), protocol="generic")
                detected = rg.evaluate_hook_raw(json.dumps(body), protocol="auto")
                self.assertEqual(detected, explicit)
                self.assertEqual(detected["protocol"], "generic")
                self.assertEqual(detected["event"], body["event"])
                self.assertEqual(detected["decision"], "allow")

        # PreInvocation with previous_step_external=True must still emit inject_messages on auto-detect
        pi_out = rg.evaluate_hook_raw(json.dumps({"event": "PreInvocation", "previous_step_external": True}))
        self.assertTrue(pi_out.get("inject_messages"))

        # Existing Claude Code and Antigravity payloads must NOT be misrouted to generic
        ag_payload = {"hookEventName": "PreToolUse", "toolCall": {"name": "read_file", "args": {"Path": "README.md"}}}
        self.assertEqual(rg.evaluate_hook_raw(json.dumps(ag_payload)), {"decision": "allow"})

        ag_stop = {"terminationReason": "NO_TOOL_CALL", "executionNum": 1, "lastAssistantMessage": "Done."}
        self.assertEqual(rg.evaluate_hook_raw(json.dumps(ag_stop)), {"decision": "allow"})

        cc_payload = {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "README.md"}}
        cc_out = rg.evaluate_hook_raw(json.dumps(cc_payload))
        self.assertIn("hookSpecificOutput", cc_out)
        self.assertEqual(cc_out["hookSpecificOutput"]["permissionDecision"], "allow")

        cc_stop = {"hook_event_name": "Stop", "last_assistant_message": "Done.", "stop_hook_active": False}
        self.assertEqual(rg.evaluate_hook_raw(json.dumps(cc_stop)), {})

    def test_qa03_release_docs_packaged_in_wheel_contract(self) -> None:
        backend = _load_build_backend()
        expected_docs = ("README.zh-CN.md", "CHANGELOG.md", "docs/HOOK_PROTOCOL.md")
        for rel in expected_docs:
            self.assertIn(rel, backend.PACKAGE_ROOT_FILES)
            self.assertTrue((REPO_ROOT / rel).is_file(), msg=f"Missing release doc: {rel}")

        with tempfile.TemporaryDirectory(prefix="vesper_qa03_whl_") as tmp:
            whl_path = Path(tmp) / backend.build_wheel(tmp)
            with zipfile.ZipFile(whl_path, "r") as zf:
                names = set(zf.namelist())
                for rel in expected_docs:
                    arcname = f"vesper_os/{rel}"
                    self.assertIn(arcname, names)
                    self.assertEqual(zf.read(arcname), (REPO_ROOT / rel).read_bytes())
                self.assertEqual(
                    {n for n in names if n.startswith("vesper_os/docs/")},
                    {"vesper_os/docs/HOOK_PROTOCOL.md"},
                )

    def test_qa04_case_distinct_policy_sources_are_both_loaded_and_merged(self) -> None:
        policy_mod = rg._load_policy()
        with tempfile.TemporaryDirectory(prefix="vesper_qa04_case_") as tmp:
            root = Path(tmp).resolve()
            first = root / "backing_upper.json"
            second = root / "backing_lower.json"
            first.write_text(
                json.dumps({"schema_version": "1.0", "protected_basenames": ["alpha_rule.py"]}),
                encoding="utf-8",
            )
            second.write_text(
                json.dumps({"schema_version": "1.0", "protected_basenames": ["beta_rule.py"]}),
                encoding="utf-8",
            )

            # Simulate a case-sensitive filesystem mapping Policy.json and policy.json to distinct files
            mapped = {
                str(root / "Policy.json"): first,
                str(root / "policy.json"): second,
            }
            real_lstat = os.lstat
            real_open = os.open
            fake_os = types.SimpleNamespace(**vars(os))
            fake_os.lstat = lambda p: real_lstat(mapped.get(str(p), p))
            fake_os.open = lambda p, flags: real_open(mapped.get(str(p), p), flags)

            with mock.patch.object(policy_mod, "os", fake_os), mock.patch.dict(
                os.environ, {"VESPER_PROTECTED_PATHS_FILE": "policy.json"}
            ):
                combined, err = policy_mod.load_custom_protected_policy(
                    {"protected_paths_file": "Policy.json"},
                    str(root),
                )

            self.assertIsNone(err)
            assert combined is not None
            self.assertEqual(combined["basenames"], frozenset({"alpha_rule.py", "beta_rule.py"}))

            # Exact identical path still deduplicates cleanly without error
            with mock.patch.object(policy_mod, "os", fake_os), mock.patch.dict(
                os.environ, {"VESPER_PROTECTED_PATHS_FILE": "policy.json"}
            ):
                deduped, err2 = policy_mod.load_custom_protected_policy(
                    {"protected_paths_file": "policy.json"},
                    str(root),
                )
            self.assertIsNone(err2)
            assert deduped is not None
            self.assertEqual(deduped["basenames"], frozenset({"beta_rule.py"}))

    def test_qa05_unlock_envelope_strictly_separates_write_and_delete_grants(self) -> None:
        crypto = rg._load_crypto()
        empty_sha = hashlib.sha256(b"").hexdigest()
        hello_sha = hashlib.sha256(b"hello").hexdigest()
        target = "prod/rules.py"

        def _make_env(*grants: dict) -> dict:
            return {
                "envelope_id": "qa05-action-sep",
                "issued_at": NOW - 30.0,
                "expires_at": NOW + 300.0,
                "grants": list(grants),
            }

        write_grant_empty = {"action": "write_protected_rule", "target": target, "content_sha256": empty_sha}
        write_grant_hello = {"action": "unlock_protected_write", "target": target, "content_sha256": hello_sha}
        mod_grant_empty = {"action": "modify_constitution", "target": target, "content_sha256": empty_sha}
        delete_grant = {"action": "delete_protected_rule", "target": target, "content_sha256": empty_sha}

        with mock.patch.object(crypto, "verify_envelope_signature", return_value=(True, "verified")):
            # 1. Delete grant authorizes delete (actual_sha is None, allow_delete_grant=True), NOT write (even empty "")
            ok_del, _ = crypto.verify_unlock_envelope(
                _make_env(delete_grant), target, None, "/tmp/ws", NOW, allow_delete_grant=True
            )
            self.assertTrue(ok_del)

            ok_wr_with_del, _ = crypto.verify_unlock_envelope(
                _make_env(delete_grant), target, "", "/tmp/ws", NOW, allow_delete_grant=False
            )
            self.assertFalse(ok_wr_with_del)

            ok_wr_with_del_flag, _ = crypto.verify_unlock_envelope(
                _make_env(delete_grant), target, "", "/tmp/ws", NOW, allow_delete_grant=True
            )
            self.assertFalse(ok_wr_with_del_flag)

            # 2. Write grants authorize write, NOT delete (even when hash matches empty sha256)
            for wg in (write_grant_empty, mod_grant_empty):
                ok_del_with_wr, _ = crypto.verify_unlock_envelope(
                    _make_env(wg), target, None, "/tmp/ws", NOW, allow_delete_grant=True
                )
                self.assertFalse(ok_del_with_wr, msg=wg)

            # 3. Multi-grant envelope containing both delete and write grants routes each to its matching grant
            both_env = _make_env(delete_grant, write_grant_hello)
            self.assertTrue(
                crypto.verify_unlock_envelope(both_env, target, "hello", "/tmp/ws", NOW, allow_delete_grant=False)[0]
            )
            self.assertTrue(
                crypto.verify_unlock_envelope(both_env, target, None, "/tmp/ws", NOW, allow_delete_grant=True)[0]
            )
            self.assertFalse(
                crypto.verify_unlock_envelope(both_env, target, "", "/tmp/ws", NOW, allow_delete_grant=False)[0]
            )

            # Reverse grant order (write first, delete second) must also skip the non-matching write grant and match delete!
            rev_env = _make_env(write_grant_hello, delete_grant)
            self.assertTrue(
                crypto.verify_unlock_envelope(rev_env, target, None, "/tmp/ws", NOW, allow_delete_grant=True)[0]
            )
            self.assertTrue(
                crypto.verify_unlock_envelope(rev_env, target, "hello", "/tmp/ws", NOW, allow_delete_grant=False)[0]
            )


if __name__ == "__main__":
    unittest.main()
