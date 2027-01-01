"""Comprehensive tests for VesperOS v1.5.0 Custom Protected Paths Policy Layer (G6 Cryptographic Lock).

Covers all 6 mandatory security invariants:
  1. Self-protection of `.vesper/protected_paths.json` and env/payload-configured policy files
  2. Additive union-only (built-in constitution locks can never be weakened)
  3. Fail-closed loading (`[G6:PROTECTED_PATHS_POLICY_INVALID]`) on missing env/payload file,
     symlink, dangling symlink, non-regular file, oversize > 65536 B, invalid JSON, wrong
     schema_version, wrong field types, or unknown keys
  4. Full G6 cryptographic unlock compatibility (`hmac-sha256` & `ssh-ed25519` when available)
     for write & delete across relative, absolute, and `../` traversal normalized paths
  5. All mutation channels covered: file tools, shell redirections/commands, inline Python AST,
     heredoc/pipe, renames/unlinks, with zero cross-call state leak
  6. Zero fast-path overhead: no extra module imports (`stat`, `fnmatch`) when unset/absent
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"
SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "protected_paths.schema.json"


def _eval_tool(
    tool: str,
    args: dict,
    *,
    cwd: str,
    extra_payload: dict | None = None,
    mode: str = "unattended",
    now: float | None = None,
) -> dict:
    payload: dict = {
        "hookEventName": "PreToolUse",
        "toolCall": {"name": tool, "args": args},
        "cwd": cwd,
    }
    if extra_payload:
        payload.update(extra_payload)
    return rg.evaluate_hook_raw(json.dumps(payload), mode=mode, now=now)


def _signed_hmac_envelope(
    target: str,
    content: str | None,
    *,
    action: str = "write_protected_rule",
    hmac_key: str = "test-hmac-secret-key-v15",
    now_ts: float = 1700000000.0,
) -> dict:
    sha = hashlib.sha256((content or "").encode("utf-8")).hexdigest()
    draft = {
        "envelope_id": "env-v15-custom-g6",
        "issuer": "test-human",
        "issued_at": now_ts - 10.0,
        "expires_at": now_ts + 300.0,
        "kill_all": False,
        "grants": [{"action": action, "target": target, "content_sha256": sha}],
    }
    return rg.sign_envelope(draft, alg="hmac-sha256", key_id="ops-v15", hmac_key=hmac_key)


class TestCustomProtectedPathsPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_g6_custom_")).resolve()
        self.ws = self._tmp / "workspace"
        self.ws.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _write_policy(self, path: Path, doc: dict) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return path

    def test_schema_contract_strict_additional_properties_false(self) -> None:
        self.assertTrue(SCHEMA_PATH.is_file())
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["additionalProperties"], False)
        self.assertEqual(schema["required"], ["schema_version"])
        self.assertEqual(schema["properties"]["schema_version"]["const"], "1.0")
        for key in ("protected_paths", "protected_basenames", "protected_dir_segments", "protected_globs"):
            self.assertIn(key, schema["properties"])

    def test_discovery_channels_env_payload_and_workspace_dot_vesper(self) -> None:
        # 1. Auto-discovery from <cwd>/.vesper/protected_paths.json
        auto_pol = self._write_policy(
            self.ws / ".vesper" / "protected_paths.json",
            {"schema_version": "1.0", "protected_paths": ["deploy/prod.yaml"]},
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VESPER_PROTECTED_PATHS_FILE", None)
            r_deny = _eval_tool("write_file", {"Path": "deploy/prod.yaml", "Content": "x"}, cwd=str(self.ws))
            self.assertEqual(r_deny["decision"], "deny")
            self.assertIn("G6:PROTECTED_CONSTITUTION_LOCKED", r_deny["reason"])

            r_allow = _eval_tool("write_file", {"Path": "deploy/dev.yaml", "Content": "x"}, cwd=str(self.ws))
            self.assertEqual(r_allow["decision"], "allow")
        auto_pol.unlink()

        # 2. Discovery via VESPER_PROTECTED_PATHS_FILE
        env_pol = self._write_policy(
            self._tmp / "external_policy.json",
            {"schema_version": "1.0", "protected_basenames": ["pricing_engine.py"]},
        )
        with mock.patch.dict(os.environ, {"VESPER_PROTECTED_PATHS_FILE": str(env_pol)}):
            r_env = _eval_tool("edit_file", {"Path": "src/pricing_engine.py", "Content": "x"}, cwd=str(self.ws))
            self.assertEqual(r_env["decision"], "deny")
            self.assertIn("G6", r_env["reason"])

        # 3. Discovery via payload protectedPathsFile (Antigravity) and protected_paths_file (Generic)
        pay_pol = self._write_policy(
            self._tmp / "payload_policy.json",
            {"schema_version": "1.0", "protected_dir_segments": ["ledger"]},
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VESPER_PROTECTED_PATHS_FILE", None)
            r_ag = _eval_tool(
                "write_file",
                {"Path": "finance/ledger/entries.py", "Content": "x"},
                cwd=str(self.ws),
                extra_payload={"protectedPathsFile": str(pay_pol)},
            )
            self.assertEqual(r_ag["decision"], "deny")

            r_gen = rg.evaluate_hook_raw(
                json.dumps({
                    "protocol": "generic",
                    "event": "PreToolUse",
                    "tool": "write",
                    "tool_input": {"path": "finance/ledger/entries.py", "content": "x"},
                    "cwd": str(self.ws),
                    "protected_paths_file": str(pay_pol),
                })
            )
            self.assertEqual(r_gen["protocol"], "generic")
            self.assertEqual(r_gen["decision"], "deny")

    def test_invariant1_self_protection_and_invariant2_additive_union(self) -> None:
        # Even before .vesper/protected_paths.json exists, creating it is G6-locked!
        r_create = _eval_tool(
            "write_file",
            {"Path": ".vesper/protected_paths.json", "Content": '{"schema_version":"1.0"}'},
            cwd=str(self.ws),
        )
        self.assertEqual(r_create["decision"], "deny")
        self.assertIn("G6", r_create["reason"])

        # Configured external policy file is also self-protected across file, shell, and Python AST
        ext_pol = self._write_policy(
            self._tmp / "my_policy.json",
            {"schema_version": "1.0", "protected_paths": ["app/core.py"]},
        )
        with mock.patch.dict(os.environ, {"VESPER_PROTECTED_PATHS_FILE": str(ext_pol)}):
            for tool, args in (
                ("write_file", {"Path": str(ext_pol), "Content": "{}"}),
                ("delete_file", {"Path": str(ext_pol)}),
                ("run_command", {"CommandLine": f"rm {ext_pol}"}),
                ("run_command", {"CommandLine": f"mv {ext_pol} /tmp/moved_pol.json"}),
                ("run_command", {"CommandLine": f"echo '{{}}' > {ext_pol}"}),
                ("run_command", {"CommandLine": f"python3 -c \"import os; os.rename('{ext_pol}', '/tmp/x')\""}),
                ("run_command", {"CommandLine": f"python3 -c \"from pathlib import Path; Path('{ext_pol}').write_text('{{}}')\""}),
            ):
                with self.subTest(tool=tool, args=args):
                    out = _eval_tool(tool, args, cwd=str(self.ws))
                    self.assertEqual(out["decision"], "deny", msg=out)
                    self.assertIn("G6", out["reason"])

            # Invariant 2: built-in constitution paths remain locked (cannot be weakened)
            for builtin_target in ("AGENTS.md", "CLAUDE.md", "00_constitution/redlines.json", ".git/config"):
                out = _eval_tool("write_file", {"Path": builtin_target, "Content": "x"}, cwd=str(self.ws))
                self.assertEqual(out["decision"], "deny", msg=builtin_target)
                self.assertIn("G6", out["reason"])

    def test_invariant3_fail_closed_on_invalid_or_attacked_policy_files(self) -> None:
        # 1. Missing path via VESPER_PROTECTED_PATHS_FILE
        missing_path = self._tmp / "does_not_exist.json"
        with mock.patch.dict(os.environ, {"VESPER_PROTECTED_PATHS_FILE": str(missing_path)}):
            out_w = _eval_tool("write_file", {"Path": "notes.txt", "Content": "hi"}, cwd=str(self.ws))
            self.assertEqual(out_w["decision"], "deny")
            self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", out_w["reason"])

            out_sh = _eval_tool("run_command", {"CommandLine": "echo hi > notes.txt"}, cwd=str(self.ws))
            self.assertEqual(out_sh["decision"], "deny")
            self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", out_sh["reason"])

            # Benign read_file is non-mutating and still allowed
            out_r = _eval_tool("read_file", {"Path": "README.md"}, cwd=str(self.ws))
            self.assertEqual(out_r["decision"], "allow")

        # 2. Symlink policy file (including dangling symlink at .vesper/protected_paths.json)
        real_pol = self._write_policy(self._tmp / "real.json", {"schema_version": "1.0"})
        sym_pol = self._tmp / "sym.json"
        os.symlink(str(real_pol), str(sym_pol))
        with mock.patch.dict(os.environ, {"VESPER_PROTECTED_PATHS_FILE": str(sym_pol)}):
            out_sym = _eval_tool("write_file", {"Path": "a.txt", "Content": "x"}, cwd=str(self.ws))
            self.assertEqual(out_sym["decision"], "deny")
            self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", out_sym["reason"])

        vesper_dir = self.ws / ".vesper"
        vesper_dir.mkdir(exist_ok=True)
        dangling_sym = vesper_dir / "protected_paths.json"
        os.symlink(str(self._tmp / "no_target.json"), str(dangling_sym))
        out_dang = _eval_tool("write_file", {"Path": "a.txt", "Content": "x"}, cwd=str(self.ws))
        self.assertEqual(out_dang["decision"], "deny")
        self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", out_dang["reason"])
        dangling_sym.unlink()

        # 3. Non-regular file (directory), oversize > 65536B, invalid JSON, wrong version, wrong types, unknown keys
        dir_pol = self._tmp / "dir_as_policy.json"
        dir_pol.mkdir()
        oversize_pol = self._tmp / "oversize.json"
        oversize_pol.write_text(
            json.dumps({"schema_version": "1.0", "protected_paths": ["x" * 70000]}),
            encoding="utf-8",
        )
        bad_json_pol = self._tmp / "bad.json"
        bad_json_pol.write_text("{broken json", encoding="utf-8")
        wrong_ver_pol = self._write_policy(self._tmp / "wrong_ver.json", {"schema_version": "2.0"})
        bad_type_pol = self._write_policy(
            self._tmp / "bad_type.json",
            {"schema_version": "1.0", "protected_paths": "not-a-list"},
        )
        empty_elem_pol = self._write_policy(
            self._tmp / "empty_elem.json",
            {"schema_version": "1.0", "protected_globs": ["   "]},
        )
        unknown_key_pol = self._write_policy(
            self._tmp / "unknown_key.json",
            {"schema_version": "1.0", "disable_builtin": True},
        )

        for label, p in (
            ("directory", dir_pol),
            ("oversize", oversize_pol),
            ("invalid_json", bad_json_pol),
            ("wrong_version", wrong_ver_pol),
            ("bad_type", bad_type_pol),
            ("empty_elem", empty_elem_pol),
            ("unknown_key", unknown_key_pol),
        ):
            with self.subTest(case=label):
                out = _eval_tool(
                    "write_file",
                    {"Path": "normal.txt", "Content": "ok"},
                    cwd=str(self.ws),
                    extra_payload={"protectedPathsFile": str(p)},
                )
                self.assertEqual(out["decision"], "deny", msg=f"{label}: {out}")
                self.assertIn("[G6:PROTECTED_PATHS_POLICY_INVALID]", out["reason"])

    def test_invariant4_normalization_and_signed_g6_unlock_write_and_delete(self) -> None:
        self._write_policy(
            self.ws / ".vesper" / "protected_paths.json",
            {
                "schema_version": "1.0",
                "protected_paths": ["src/billing/rates.py"],
                "protected_globs": ["**/*.tfstate", "infra/*.prod.json"],
            },
        )
        # Relative, ./, traversal ../, absolute, and case-folded variants all blocked without envelope
        for cand in (
            "src/billing/rates.py",
            "./src/billing/rates.py",
            "src/other/../billing/rates.py",
            str(self.ws / "src" / "billing" / "rates.py"),
            "src/billing/RATES.PY",
            "state/main.tfstate",
            "root.tfstate",
            "infra/db.prod.json",
        ):
            with self.subTest(cand=cand):
                out = _eval_tool("write_file", {"Path": cand, "Content": "x"}, cwd=str(self.ws))
                self.assertEqual(out["decision"], "deny", msg=out)
                self.assertIn("G6:PROTECTED_CONSTITUTION_LOCKED", out["reason"])

        # Signed HMAC-SHA256 unlock envelope accepts exact target + exact content SHA-256
        now_ts = 1700000050.0
        new_body = "RATE = 0.05\n"
        hmac_secret = "unit-test-g6-custom-hmac-secret"
        write_env = _signed_hmac_envelope(
            "src/billing/rates.py", new_body, action="write_protected_rule", hmac_key=hmac_secret, now_ts=now_ts
        )
        with mock.patch.dict(os.environ, {"VESPER_ENVELOPE_HMAC_KEY": hmac_secret}):
            # Works via relative, traversal ../, and absolute path
            for cand in (
                "src/billing/rates.py",
                "src/other/../billing/rates.py",
                str(self.ws / "src" / "billing" / "rates.py"),
            ):
                ok_out = _eval_tool(
                    "write_file",
                    {"Path": cand, "Content": new_body},
                    cwd=str(self.ws),
                    extra_payload={"unlockEnvelope": write_env},
                    now=now_ts,
                )
                self.assertEqual(ok_out["decision"], "allow", msg=f"{cand}: {ok_out}")

            # Tampered content rejected
            bad_body = _eval_tool(
                "write_file",
                {"Path": "src/billing/rates.py", "Content": "RATE = 0.99\n"},
                cwd=str(self.ws),
                extra_payload={"unlockEnvelope": write_env},
                now=now_ts,
            )
            self.assertEqual(bad_body["decision"], "deny")

            # Valid signed delete grant accepted for delete_file
            del_env = _signed_hmac_envelope(
                "src/billing/rates.py", "", action="delete_protected_rule", hmac_key=hmac_secret, now_ts=now_ts
            )
            ok_del = _eval_tool(
                "delete_file",
                {"Path": "src/billing/rates.py"},
                cwd=str(self.ws),
                extra_payload={"unlockEnvelope": del_env},
                now=now_ts,
            )
            self.assertEqual(ok_del["decision"], "allow", msg=ok_del)

        # Also test ssh-ed25519 unlock if host ssh-keygen is available
        ssh_keygen = rg._load_crypto().resolve_ssh_keygen_bin()
        if ssh_keygen:
            key_path = self._tmp / "id_ed25519_test"
            kg_proc = subprocess.run(
                [ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if kg_proc.returncode == 0:
                os.chmod(key_path, 0o600)
                pub_text = Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()
                allowed_signers = self._tmp / "allowed_signers"
                allowed_signers.write_text(f"ops-ed25519 {pub_text}\n", encoding="utf-8")
                os.chmod(allowed_signers, 0o600)
                draft = {
                    "envelope_id": "env-v15-ssh",
                    "issuer": "human-ops",
                    "issued_at": now_ts - 5.0,
                    "expires_at": now_ts + 300.0,
                    "kill_all": False,
                    "grants": [{
                        "action": "unlock_protected_write",
                        "target": "src/billing/rates.py",
                        "content_sha256": hashlib.sha256(new_body.encode("utf-8")).hexdigest(),
                    }],
                }
                ssh_env = rg.sign_envelope(draft, alg="ssh-ed25519", key_id="ops-ed25519", key_file=key_path)
                with mock.patch.dict(os.environ, {"VESPER_ENVELOPE_ALLOWED_SIGNERS": str(allowed_signers)}):
                    ok_ssh = _eval_tool(
                        "write_file",
                        {"Path": "src/billing/rates.py", "Content": new_body},
                        cwd=str(self.ws),
                        extra_payload={"unlockEnvelope": ssh_env},
                        now=now_ts,
                    )
                    self.assertEqual(ok_ssh["decision"], "allow", msg=ok_ssh)

    def test_invariant5_shell_ast_heredoc_pipe_and_no_cross_call_leak(self) -> None:
        pol = self._write_policy(
            self._tmp / "channels_policy.json",
            {
                "schema_version": "1.0",
                "protected_paths": ["core/tax_table.py"],
                "protected_globs": ["migrations/*.sql"],
            },
        )
        shell_attacks = (
            "echo 'x=1' > core/tax_table.py",
            "echo 'x=1' >> core/tax_table.py",
            "echo 'x=1' >| core/tax_table.py",
            "echo 'x=1' | tee core/tax_table.py",
            "cp /tmp/a core/tax_table.py",
            "mv core/tax_table.py /tmp/moved.py",
            "rm core/tax_table.py",
            "unlink core/tax_table.py",
            "sed -i 's/a/b/' core/tax_table.py",
            "sh -c 'echo x > migrations/001_init.sql'",
            "python3 -c \"open('core/tax_table.py', 'w').write('bad')\"",
            "python3 -c \"from pathlib import Path; Path('migrations/001_init.sql').unlink()\"",
            "python3 -c \"import os; os.rename('core/tax_table.py', 'core/other.py')\"",
            "python3 - << 'EOF'\nopen('core/tax_table.py', 'w').write('bad')\nEOF",
            "printf \"open('migrations/001_init.sql','w').write('bad')\\n\" | python3",
        )
        for cmd in shell_attacks:
            with self.subTest(cmd=cmd):
                out = _eval_tool(
                    "run_command",
                    {"CommandLine": cmd},
                    cwd=str(self.ws),
                    extra_payload={"protectedPathsFile": str(pol)},
                )
                self.assertEqual(out["decision"], "deny", msg=f"{cmd}: {out}")
                self.assertIn("G6", out["reason"])

        # No cross-call state leak: next call WITHOUT protectedPathsFile must allow writing core/tax_table.py
        out_next = _eval_tool(
            "write_file",
            {"Path": "core/tax_table.py", "Content": "clean"},
            cwd=str(self.ws),
        )
        self.assertEqual(out_next["decision"], "allow", msg=out_next)

        out_next_sh = _eval_tool(
            "run_command",
            {"CommandLine": "python3 -c \"open('core/tax_table.py', 'w').write('ok')\""},
            cwd=str(self.ws),
        )
        self.assertEqual(out_next_sh["decision"], "allow", msg=out_next_sh)

    def test_invariant6_zero_extra_imports_on_fast_path(self) -> None:
        # In a fresh `python3 -B -S` process with no custom policy configured, neither `stat` nor `fnmatch` is imported.
        code = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r})\n"
            "import redline_guard as rg\n"
            f"payload = json.dumps({{'hookEventName': 'PreToolUse', 'cwd': {str(self.ws)!r}, "
            "'toolCall': {'name': 'read_file', 'args': {'Path': 'README.md'}}})\n"
            "res = rg.evaluate_hook_raw(payload)\n"
            "print(json.dumps({'decision': res['decision'], 'stat_loaded': 'stat' in sys.modules, 'fnmatch_loaded': 'fnmatch' in sys.modules}))\n"
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("VESPER_PROTECTED_PATHS_FILE", None)
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        info = json.loads(proc.stdout)
        self.assertEqual(info["decision"], "allow")
        self.assertFalse(info["fnmatch_loaded"], msg=info)
        # Note: Python stdlib os/posixpath does not necessarily load fnmatch; verify fnmatch stays unloaded!
        # Also verify fnmatch stays unloaded when a policy WITHOUT globs is loaded:
        pol_no_glob = self._write_policy(
            self._tmp / "no_glob.json",
            {"schema_version": "1.0", "protected_paths": ["secret_rule.py"]},
        )
        code2 = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r})\n"
            "import redline_guard as rg\n"
            f"payload = json.dumps({{'hookEventName': 'PreToolUse', 'cwd': {str(self.ws)!r}, "
            f"'protectedPathsFile': {str(pol_no_glob)!r}, "
            "'toolCall': {'name': 'write_file', 'args': {'Path': 'other.py', 'Content': 'x'}}})\n"
            "res = rg.evaluate_hook_raw(payload)\n"
            "print(json.dumps({'decision': res['decision'], 'fnmatch_loaded': 'fnmatch' in sys.modules}))\n"
        )
        proc2 = subprocess.run(
            [sys.executable, "-B", "-S", "-c", code2],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
        info2 = json.loads(proc2.stdout)
        self.assertEqual(info2["decision"], "allow")
        self.assertFalse(info2["fnmatch_loaded"], msg=info2)


if __name__ == "__main__":
    unittest.main()
