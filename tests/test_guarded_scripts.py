"""Permanent pure-English tests for `guarded_script_patterns` and `run_guarded_script` G6 boundary (v1.6.0)."""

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
PROTECTED_SCHEMA = REPO_ROOT / "python" / "01_contracts" / "protected_paths.schema.json"
ENVELOPE_SCHEMA = REPO_ROOT / "python" / "01_contracts" / "envelope.schema.json"
NOW = 1_800_000_000.0


def _eval_shell(
    cmd: str,
    *,
    cwd: str,
    mode: str = "unattended",
    protocol: str = "antigravity",
    extra_payload: dict | None = None,
    now: float = NOW,
) -> dict:
    if protocol == "generic":
        payload: dict = {
            "protocol": "generic",
            "schema_version": "1.0",
            "event": "PreToolUse",
            "tool": "shell",
            "tool_input": {"command": cmd},
            "cwd": cwd,
        }
    elif protocol == "claude-code":
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "cwd": cwd,
        }
    else:
        payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
            "cwd": cwd,
        }
    if extra_payload:
        payload.update(extra_payload)
    return rg.evaluate_hook_raw(json.dumps(payload), mode=mode, protocol=protocol, now=now)


def _signed_hmac_envelope(
    *,
    action: str,
    target: str,
    content_sha256: str,
    hmac_key: str,
    now_ts: float = NOW,
) -> dict:
    draft = {
        "envelope_id": f"env-script-{action}",
        "issuer": "human-ops",
        "issued_at": now_ts - 30.0,
        "expires_at": now_ts + 300.0,
        "kill_all": False,
        "grants": [
            {
                "action": action,
                "target": target,
                "content_sha256": content_sha256,
            }
        ],
    }
    return rg.sign_envelope(draft, alg="hmac-sha256", key_id="ops-v16", hmac_key=hmac_key)


class TestGuardedScripts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_guarded_scripts_")).resolve()
        self.ws = self._tmp / "workspace"
        self.ws.mkdir()
        (self.ws / "scripts").mkdir()
        self.promote_py = self.ws / "promote.py"
        self.promote_py.write_text("print('promoting release')\n", encoding="utf-8")
        self.deploy_sh = self.ws / "scripts" / "deploy_prod.sh"
        self.deploy_sh.write_text("#!/bin/sh\necho deploy\n", encoding="utf-8")
        self.release_js = self.ws / "scripts" / "release.js"
        self.release_js.write_text("console.log('release');\n", encoding="utf-8")
        self.migrate_pl = self.ws / "scripts" / "migrate.pl"
        self.migrate_pl.write_text("print 'migrate';\n", encoding="utf-8")
        self.ship_rb = self.ws / "scripts" / "ship.rb"
        self.ship_rb.write_text("puts 'ship'\n", encoding="utf-8")

        self.policy_file = self._tmp / "policy.json"
        self.policy_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "protected_paths": ["deploy/prod.yaml"],
                    "guarded_script_patterns": [
                        "promote.py",
                        "scripts/deploy_*.sh",
                        "scripts/release.js",
                        "scripts/migrate.pl",
                        "scripts/ship.rb",
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_schemas_support_guarded_script_patterns_and_run_guarded_script(self) -> None:
        ps = json.loads(PROTECTED_SCHEMA.read_text(encoding="utf-8"))
        self.assertEqual(ps["additionalProperties"], False)
        self.assertIn("guarded_script_patterns", ps["properties"])

        es = json.loads(ENVELOPE_SCHEMA.read_text(encoding="utf-8"))
        action_prop = es["properties"]["grants"]["items"]["properties"]["action"]
        self.assertIn("run_guarded_script", action_prop.get("examples", []))

    def test_invocation_forms_detected_across_interpreters_wrappers_and_chains(self) -> None:
        invocations = (
            "./promote.py",
            f"{self.promote_py}",
            "python promote.py",
            "python3 promote.py",
            "python3.12 promote.py --dry-run",
            "python3 -B -S promote.py",
            "python3 -BS -u -E -O -s promote.py",
            "python3 -W ignore -X utf8 promote.py",
            "python3 -uWignore -Xutf8 promote.py",
            "python3 -- promote.py",
            "bash scripts/deploy_prod.sh",
            "sh scripts/deploy_prod.sh",
            "zsh scripts/deploy_prod.sh",
            "dash scripts/deploy_prod.sh",
            "bash -euo pipefail scripts/deploy_prod.sh",
            "source scripts/deploy_prod.sh",
            ". ./scripts/deploy_prod.sh",
            "node scripts/release.js",
            "node --no-warnings scripts/release.js",
            "perl -w scripts/migrate.pl",
            "ruby -w scripts/ship.rb",
            "git status && ./promote.py",
            "echo ok; python3 promote.py",
            "false || bash scripts/deploy_prod.sh",
            "echo hi | bash scripts/deploy_prod.sh",
            "env FOO=1 python3 -BS promote.py",
            "timeout 30 python3 promote.py",
            "nohup nice -n 5 ./promote.py",
            "sudo -u ops ./promote.py",
            "doas ./promote.py",
            "command ./promote.py",
            "exec ./promote.py",
            "sh -c 'python3 promote.py'",
            "bash -lc './promote.py'",
            "zsh -c 'bash scripts/deploy_prod.sh'",
        )
        for cmd in invocations:
            with self.subTest(cmd=cmd):
                out_un = _eval_shell(
                    cmd,
                    cwd=str(self.ws),
                    mode="unattended",
                    extra_payload={"protectedPathsFile": str(self.policy_file)},
                )
                self.assertEqual(out_un["decision"], "deny", msg=f"{cmd}: {out_un}")
                self.assertIn("[G6:GUARDED_SCRIPT_BLOCKED]", out_un["reason"])

                out_int = _eval_shell(
                    cmd,
                    cwd=str(self.ws),
                    mode="interactive",
                    extra_payload={"protectedPathsFile": str(self.policy_file)},
                )
                self.assertEqual(out_int["decision"], "force_ask", msg=f"{cmd}: {out_int}")
                self.assertIn("[G6:GUARDED_SCRIPT_CONFIRM]", out_int["reason"])

    def test_interactive_renders_ask_in_generic_and_claude_code(self) -> None:
        out_gen = _eval_shell(
            "python3 promote.py",
            cwd=str(self.ws),
            mode="interactive",
            protocol="generic",
            extra_payload={"protected_paths_file": str(self.policy_file)},
        )
        self.assertEqual(out_gen["protocol"], "generic")
        self.assertEqual(out_gen["decision"], "ask")
        self.assertIn("[G6:GUARDED_SCRIPT_CONFIRM]", out_gen["reason"])

        out_cc = _eval_shell(
            "python3 promote.py",
            cwd=str(self.ws),
            mode="interactive",
            protocol="claude-code",
            extra_payload={"protected_paths_file": str(self.policy_file)},
        )
        hso = out_cc["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "ask")
        self.assertIn("[G6:GUARDED_SCRIPT_CONFIRM]", hso["permissionDecisionReason"])

    def test_signed_run_guarded_script_unlock_and_tamper_detection(self) -> None:
        secret = "vesper-v16-guarded-script-hmac-secret"
        script_sha = hashlib.sha256(self.promote_py.read_bytes()).hexdigest()
        env_ok = _signed_hmac_envelope(
            action="run_guarded_script",
            target="promote.py",
            content_sha256=script_sha,
            hmac_key=secret,
        )

        with mock.patch.dict(os.environ, {"VESPER_ENVELOPE_HMAC_KEY": secret}):
            # Allowed in unattended and interactive modes with valid signed envelope
            for cmd in ("python3 -BS promote.py", "./promote.py", f"python3 {self.promote_py}"):
                out = _eval_shell(
                    cmd,
                    cwd=str(self.ws),
                    mode="unattended",
                    extra_payload={
                        "protectedPathsFile": str(self.policy_file),
                        "unlockEnvelope": env_ok,
                    },
                )
                self.assertEqual(out["decision"], "allow", msg=f"{cmd}: {out}")

            # Tamper script by 1 byte -> SHA-256 mismatch -> DENY
            self.promote_py.write_text("print('promoting release!')\n", encoding="utf-8")
            out_tampered = _eval_shell(
                "python3 promote.py",
                cwd=str(self.ws),
                mode="unattended",
                extra_payload={
                    "protectedPathsFile": str(self.policy_file),
                    "unlockEnvelope": env_ok,
                },
            )
            self.assertEqual(out_tampered["decision"], "deny", msg=out_tampered)
            self.assertIn("[G6:GUARDED_SCRIPT_BLOCKED]", out_tampered["reason"])

            # Symlink target must fail closed even if pointing to matching bytes
            real_copy = self.ws / "real_promote.py"
            real_copy.write_text("print('promoting release')\n", encoding="utf-8")
            self.promote_py.unlink()
            os.symlink(str(real_copy), str(self.promote_py))
            out_sym = _eval_shell(
                "python3 promote.py",
                cwd=str(self.ws),
                mode="unattended",
                extra_payload={
                    "protectedPathsFile": str(self.policy_file),
                    "unlockEnvelope": env_ok,
                },
            )
            self.assertEqual(out_sym["decision"], "deny", msg=out_sym)
            self.assertIn("symlink", out_sym["reason"].lower())

    def test_strict_action_separation_between_write_delete_and_run_guarded_script(self) -> None:
        secret = "vesper-v16-action-separation-secret"
        script_bytes = self.promote_py.read_bytes()
        script_sha = hashlib.sha256(script_bytes).hexdigest()
        empty_sha = hashlib.sha256(b"").hexdigest()

        with mock.patch.dict(os.environ, {"VESPER_ENVELOPE_HMAC_KEY": secret}):
            # 1. Write/delete grants CANNOT unlock guarded script execution
            for bad_action, sha in (
                ("write_protected_rule", script_sha),
                ("unlock_protected_write", script_sha),
                ("modify_constitution", script_sha),
                ("delete_protected_rule", empty_sha),
            ):
                env_wr = _signed_hmac_envelope(
                    action=bad_action,
                    target="promote.py",
                    content_sha256=sha,
                    hmac_key=secret,
                )
                out = _eval_shell(
                    "python3 promote.py",
                    cwd=str(self.ws),
                    mode="unattended",
                    extra_payload={
                        "protectedPathsFile": str(self.policy_file),
                        "unlockEnvelope": env_wr,
                    },
                )
                self.assertEqual(out["decision"], "deny", msg=f"{bad_action}: {out}")
                self.assertIn("[G6:GUARDED_SCRIPT_BLOCKED]", out["reason"])

            # 2. run_guarded_script grant CANNOT unlock file writes or deletes on protected paths
            target_file = "deploy/prod.yaml"
            new_text = "replicas: 99\n"
            env_run_write = _signed_hmac_envelope(
                action="run_guarded_script",
                target=target_file,
                content_sha256=hashlib.sha256(new_text.encode("utf-8")).hexdigest(),
                hmac_key=secret,
            )
            write_payload = {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "write_file", "args": {"Path": target_file, "Content": new_text}},
                "cwd": str(self.ws),
                "protectedPathsFile": str(self.policy_file),
                "unlockEnvelope": env_run_write,
            }
            out_w = rg.evaluate_hook_raw(json.dumps(write_payload), mode="unattended", now=NOW)
            self.assertEqual(out_w["decision"], "deny", msg=out_w)
            self.assertIn("[G6:PROTECTED_CONSTITUTION_LOCKED]", out_w["reason"])

            env_run_del = _signed_hmac_envelope(
                action="run_guarded_script",
                target=target_file,
                content_sha256=empty_sha,
                hmac_key=secret,
            )
            del_payload = {
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "delete_file", "args": {"Path": target_file}},
                "cwd": str(self.ws),
                "protectedPathsFile": str(self.policy_file),
                "unlockEnvelope": env_run_del,
            }
            out_d = rg.evaluate_hook_raw(json.dumps(del_payload), mode="unattended", now=NOW)
            self.assertEqual(out_d["decision"], "deny", msg=out_d)
            self.assertIn("[G6:PROTECTED_CONSTITUTION_LOCKED]", out_d["reason"])

    def test_read_only_commands_and_inline_python_unaffected(self) -> None:
        benign_cmds = (
            "cat promote.py",
            "grep foo promote.py",
            "ls -la promote.py",
            "head -n 5 scripts/deploy_prod.sh",
            "python3 -c \"print('promote.py')\"",
            "python3 -m unittest promote.py",
            "node -e \"console.log('release.js')\"",
            "perl -e \"print 'migrate.pl'\"",
            "ruby -e \"puts 'ship.rb'\"",
        )
        for cmd in benign_cmds:
            with self.subTest(cmd=cmd):
                out = _eval_shell(
                    cmd,
                    cwd=str(self.ws),
                    mode="unattended",
                    extra_payload={"protectedPathsFile": str(self.policy_file)},
                )
                self.assertEqual(out["decision"], "allow", msg=f"{cmd}: {out}")

        # Inline python reading .env is still caught by G1 AST analyzer
        bad_inline = _eval_shell(
            "python3 -c \"print(open('.env').read())\"",
            cwd=str(self.ws),
            mode="unattended",
            extra_payload={"protectedPathsFile": str(self.policy_file)},
        )
        self.assertEqual(bad_inline["decision"], "deny")
        self.assertIn("G1", bad_inline["reason"])

    def test_fast_path_skips_fnmatch_when_guarded_script_patterns_unset(self) -> None:
        code = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r})\n"
            "import redline_guard as rg\n"
            f"payload = json.dumps({{'hookEventName': 'PreToolUse', 'cwd': {str(self.ws)!r}, "
            "'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'git status'}}})\n"
            "res = rg.evaluate_hook_raw(payload)\n"
            "print(json.dumps({'decision': res['decision'], 'fnmatch': 'fnmatch' in sys.modules, 'ast': 'ast' in sys.modules}))\n"
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("VESPER_PROTECTED_PATHS_FILE", None)
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", code],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        info = json.loads(proc.stdout)
        self.assertEqual(info["decision"], "allow")
        self.assertFalse(info["fnmatch"])
        self.assertFalse(info["ast"])


if __name__ == "__main__":
    unittest.main()
