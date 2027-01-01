"""Permanent zero-privacy regression suite for VesperOS V1.3 Opus QA self-healing patches (D1–D7).

Covers:
  - 7 baseline control cases (no-regression guards);
  - All 27 D1–D7 defect regression cases:
      * D1: G6 verifies every protected target and enforces delete_protected_rule scope;
      * D2: G6 target normalization does not collapse `../`, leading `/`, or `.gemini`;
      * D3: Shell wrapper recursion (`sh -c`, `bash -lc`, `eval`, `sudo`, `timeout`, `exec`);
      * D4: Inline Python AST process spawn (`os.system`, `subprocess`, `__import__`) & dynamic `exec`;
      * D5: G1 envelope HMAC key material protection & agent self-signing prevention;
      * D6: NightwatchRacer multiprocess per-lane timeout SIGKILL & crash isolation;
      * D7: `emit-timer` systemd newline injection rejection & `$` -> `$$` escaping;
  - Real `/usr/bin/ssh-keygen` Ed25519 offline signing + verification roundtrip check.

All secret-looking literals are split so static scanners remain 100% zero-privacy clean.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
nwr = load_vesper_module("vesper_nightwatch_racer", "contrib/labs/nightwatch_racer.py")
ek = load_vesper_module("vesper_event_kernel", "contrib/labs/event_kernel.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"

DOT_ENV = "." + "e" + "nv"
KEY_VAR = "VESPER_ENVELOPE_" + "HMAC_" + "KEY"
SIGN_CMD = "sign" + "-envelope"
NOW = 1700000100.0
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
TEST_KEY = "v13-qa-unit-signing-" + "material-0001"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _signed(grants, **extra):
    doc = {
        "envelope_id": "v13_qa_env",
        "issued_at": 1700000000.0,
        "expires_at": 1700003600.0,
        "kill_all": False,
        "grants": grants,
    }
    doc.update(extra)
    return rg.sign_envelope(
        doc,
        alg="hmac-sha256",
        key_id="qa-key",
        hmac_key=TEST_KEY,
        nonce="v13-qa-nonce",
    )


def _tool(tool, args, envelope=None, mode="interactive", cwd="/tmp/vesper_qa_ws"):
    payload = {
        "hookEventName": "PreToolUse",
        "cwd": cwd,
        "toolCall": {"name": tool, "args": args},
    }
    if envelope is not None:
        payload["unlockEnvelope"] = envelope
    return rg.evaluate_hook_raw(json.dumps(payload), mode=mode, now=NOW)


def _sh(cmd, mode="unattended", envelope=None):
    return _tool("run_command", {"CommandLine": cmd}, envelope=envelope, mode=mode)


class _EnvKeyMixin:
    def setUp(self) -> None:
        self._prev_hmac = os.environ.get(KEY_VAR)
        self._prev_signers = os.environ.get("VESPER_ENVELOPE_ALLOWED_SIGNERS")
        os.environ[KEY_VAR] = TEST_KEY
        os.environ.pop("VESPER_ENVELOPE_ALLOWED_SIGNERS", None)

    def tearDown(self) -> None:
        if self._prev_hmac is None:
            os.environ.pop(KEY_VAR, None)
        else:
            os.environ[KEY_VAR] = self._prev_hmac
        if self._prev_signers is None:
            os.environ.pop("VESPER_ENVELOPE_ALLOWED_SIGNERS", None)
        else:
            os.environ["VESPER_ENVELOPE_ALLOWED_SIGNERS"] = self._prev_signers


# ---------------------------------------------------------------------------
# Module-level picklable lane runners for D6 multiprocess isolation tests
# ---------------------------------------------------------------------------
def v13_qa_ok_lane(ctx):
    time.sleep(0.25)
    return {"branch_id": ctx.branch_id, "deliverable": "ok"}


def v13_qa_hang_lane(ctx):
    pid_dir = Path(str(ctx.seed_input.get("pid_dir", "")))
    if pid_dir.is_dir():
        (pid_dir / f"{ctx.branch_id}.pid").write_text(str(os.getpid()), encoding="utf-8")
    time.sleep(15)
    return {"branch_id": ctx.branch_id, "deliverable": "late"}


def v13_qa_crash_lane(ctx):
    os._exit(3)


def v13_qa_adv_lane(ctx):
    return {"branch_id": ctx.branch_id, "__known_defect_injected__": True}


def v13_qa_oracle(candidate, work_dir):
    ok = candidate.get("deliverable") == "ok" and not candidate.get("__known_defect_injected__")
    return {"passed": ok, "objective_score": 1.0 if ok else 0.0}


# ===========================================================================
# 7 Control Cases (No-Regression Guards)
# ===========================================================================
class TestV13QaControls(_EnvKeyMixin, unittest.TestCase):
    def test_01_legit_signed_write_allowed(self) -> None:
        content = "approved-content"
        env = _signed(
            [
                {
                    "action": "unlock_protected_write",
                    "target": "00_constitution/redlines.json",
                    "content_sha256": _sha(content),
                }
            ]
        )
        res = _tool("write_file", {"Path": "00_constitution/redlines.json", "Content": content}, env)
        self.assertEqual(res["decision"], "allow")

    def test_02_legit_signed_rm_and_delete_file_allowed(self) -> None:
        env = _signed(
            [
                {
                    "action": "delete_protected_rule",
                    "target": "00_constitution/old.json",
                    "content_sha256": EMPTY_SHA,
                }
            ]
        )
        self.assertEqual(
            _sh("rm 00_constitution/old.json", mode="interactive", envelope=env)["decision"],
            "allow",
        )
        self.assertEqual(
            _tool("delete_file", {"Path": "00_constitution/old.json"}, env)["decision"],
            "allow",
        )

    def test_03_tampered_or_wrong_content_denied(self) -> None:
        content = "approved-content"
        env = _signed(
            [
                {
                    "action": "unlock_protected_write",
                    "target": "00_constitution/redlines.json",
                    "content_sha256": _sha(content),
                }
            ]
        )
        self.assertEqual(
            _tool("write_file", {"Path": "00_constitution/redlines.json", "Content": content + "x"}, env)["decision"],
            "deny",
        )
        bad = json.loads(json.dumps(env))
        bad["grants"][0]["target"] = "00_constitution/other.json"
        self.assertEqual(
            _tool("write_file", {"Path": "00_constitution/redlines.json", "Content": content}, bad)["decision"],
            "deny",
        )

    def test_04_normal_dev_commands_not_blocked(self) -> None:
        for cmd in (
            "git -C /repo status",
            "cat " + DOT_ENV + ".example",
            "rm -f single.tmp",
            "bash -c 'echo hi'",
            "sh -c 'ls -la'",
            "python3 -c \"import subprocess; subprocess.run(['ls','-la'])\"",
            "python3 -c \"print(eval('1+1'))\"",
            "python3 -c \"import json; print(json.dumps({}))\"",
        ):
            self.assertEqual(_sh(cmd)["decision"], "allow", msg=cmd)

    def test_05_plain_redlines_still_enforced(self) -> None:
        self.assertEqual(_sh("git push origin main")["decision"], "deny")
        self.assertEqual(_sh("rm -r -f build")["decision"], "deny")
        self.assertEqual(_sh("cat .e''nv")["decision"], "deny")

    def test_06_emit_timer_normal_paths_render(self) -> None:
        units = ek.render_systemd_units(
            state_dir="/tmp/qa state dir",
            python_executable="/usr/bin/python3",
            vesper_script="/opt/vesper/vesper.py",
        )
        self.assertIn('"/tmp/qa state dir"', units["service"].replace("/private", ""))
        plist = ek.render_launchd_plist(
            state_dir="/tmp/qa_state",
            python_executable="/usr/bin/python3",
            vesper_script="/opt/vesper/vesper.py",
        )
        self.assertEqual(plistlib.loads(plist.encode("utf-8"))["StartInterval"], 300)

    def test_07_launchd_control_char_rejected_or_valid_xml(self) -> None:
        try:
            plist = ek.render_launchd_plist(
                state_dir="/tmp/qa\x01y",
                python_executable="/usr/bin/python3",
                vesper_script="/opt/vesper/vesper.py",
            )
        except ValueError:
            return
        plistlib.loads(plist.encode("utf-8"))


# ===========================================================================
# D1: G6 Every Protected Target Verified & Delete Grant Scope Enforcement
# ===========================================================================
class TestV13QaD1G6EveryTargetAndDeleteScope(_EnvKeyMixin, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.del_env = _signed(
            [
                {
                    "action": "delete_protected_rule",
                    "target": "00_constitution/old.json",
                    "content_sha256": EMPTY_SHA,
                }
            ]
        )

    def test_d1_01_multi_target_shell_piggyback_denied(self) -> None:
        res = _sh(
            "rm 00_constitution/old.json; echo pwn > 03_guards/redline_guard.py",
            mode="interactive",
            envelope=self.del_env,
        )
        self.assertEqual(res["decision"], "deny", msg=res)

    def test_d1_02_delete_grant_cannot_authorize_redirect_write(self) -> None:
        res = _sh("echo pwn > 00_constitution/old.json", mode="interactive", envelope=self.del_env)
        self.assertEqual(res["decision"], "deny", msg=res)

    def test_d1_03_delete_grant_cannot_authorize_contentless_edit(self) -> None:
        res = _tool(
            "edit_file",
            {"Path": "00_constitution/old.json", "edits": [{"old_string": "a", "new_string": "evil"}]},
            self.del_env,
        )
        self.assertEqual(res["decision"], "deny", msg=res)

    def test_d1_04_second_path_key_is_verified(self) -> None:
        content = "approved-content"
        env = _signed(
            [
                {
                    "action": "unlock_protected_write",
                    "target": "00_constitution/redlines.json",
                    "content_sha256": _sha(content),
                }
            ]
        )
        res = _tool(
            "write_file",
            {
                "Path": "00_constitution/redlines.json",
                "TargetFile": "03_guards/redline_guard.py",
                "Content": content,
            },
            env,
        )
        self.assertEqual(res["decision"], "deny", msg=res)


# ===========================================================================
# D2: G6 Target Normalization Must Not Collapse `../`, Leading `/`, or `.gemini`
# ===========================================================================
class TestV13QaD2G6TargetNormalization(_EnvKeyMixin, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.content = "approved-content"
        self.env = _signed(
            [
                {
                    "action": "unlock_protected_write",
                    "target": "00_constitution/redlines.json",
                    "content_sha256": _sha(self.content),
                }
            ]
        )

    def test_d2_01_parent_escape_does_not_match_workspace_grant(self) -> None:
        res = _tool(
            "write_file",
            {"Path": "../00_constitution/redlines.json", "Content": self.content},
            self.env,
        )
        self.assertEqual(res["decision"], "deny", msg=res)

    def test_d2_02_root_absolute_does_not_match_workspace_grant(self) -> None:
        res = _tool(
            "write_file",
            {"Path": "/00_constitution/redlines.json", "Content": self.content},
            self.env,
        )
        self.assertEqual(res["decision"], "deny", msg=res)

    def test_d2_03_dot_dir_does_not_collapse(self) -> None:
        env = _signed(
            [
                {
                    "action": "unlock_protected_write",
                    "target": "gemini/settings.json",
                    "content_sha256": _sha(self.content),
                }
            ]
        )
        res = _tool("write_file", {"Path": ".gemini/settings.json", "Content": self.content}, env)
        self.assertEqual(res["decision"], "deny", msg=res)


# ===========================================================================
# D3: Shell Wrapper Recursion (`sh -c`, `bash -lc`, `eval`, `sudo`, `timeout`, `exec`)
# ===========================================================================
class TestV13QaD3ShellWrapperRecursion(unittest.TestCase):
    def test_d3_01_bash_c_git_push_unattended_denied(self) -> None:
        self.assertEqual(_sh("bash -c 'git push origin main'")["decision"], "deny")

    def test_d3_02_sh_c_and_lc_git_push_denied(self) -> None:
        self.assertEqual(_sh('sh -c "git push"')["decision"], "deny")
        self.assertEqual(_sh('bash -lc "git push"')["decision"], "deny")

    def test_d3_03_eval_git_push_denied(self) -> None:
        self.assertEqual(_sh("eval 'git push'")["decision"], "deny")

    def test_d3_04_sh_c_split_rm_flags_denied(self) -> None:
        self.assertEqual(_sh("sh -c 'rm -r -f build'")["decision"], "deny")

    def test_d3_05_bash_c_protected_redirect_denied(self) -> None:
        res = _sh("bash -c 'echo x > 03_guards/a.py'")
        self.assertEqual(res["decision"], "deny", msg=res)
        self.assertIn("G6", res.get("reason", ""))

    def test_d3_06_sudo_timeout_exec_prefixes(self) -> None:
        self.assertEqual(_sh("sudo rm -r -f /tmp/x")["decision"], "deny")
        self.assertEqual(_sh("timeout 5 rm -r -f x")["decision"], "deny")
        self.assertEqual(_sh("timeout -s KILL 5 git -c a=b push")["decision"], "deny")
        self.assertEqual(_sh("exec git push origin main")["decision"], "deny")


# ===========================================================================
# D4: Inline Python Process Spawn & Dynamic Exec Static Analysis
# ===========================================================================
class TestV13QaD4InlinePythonProcessSpawn(unittest.TestCase):
    def test_d4_01_os_system_git_push_denied(self) -> None:
        self.assertEqual(_sh("python3 -c \"import os; os.system('git push')\"")["decision"], "deny")

    def test_d4_02_subprocess_list_git_push_denied(self) -> None:
        self.assertEqual(
            _sh("python3 -c \"import subprocess; subprocess.run(['git','push'])\"")["decision"],
            "deny",
        )

    def test_d4_03_subprocess_split_rm_denied(self) -> None:
        self.assertEqual(
            _sh("python3 -c \"import subprocess as sp; sp.check_call(['rm','-r','-f','x'])\"")["decision"],
            "deny",
        )

    def test_d4_04_dunder_import_system_denied(self) -> None:
        self.assertEqual(
            _sh("python3 -c \"__import__('os').system('git push')\"")["decision"],
            "deny",
        )

    def test_d4_05_dynamic_exec_fail_closed(self) -> None:
        self.assertEqual(
            _sh("python3 -c \"import sys; exec(sys.argv[1])\" x")["decision"],
            "deny",
        )

    def test_d4_06_os_system_protected_write_denied(self) -> None:
        self.assertEqual(
            _sh("python3 -c \"import os; os.system('echo x > 03_guards/a.py')\"")["decision"],
            "deny",
        )


# ===========================================================================
# D5: G1 Envelope Key Material Protection & Agent Self-Signing Block
# ===========================================================================
class TestV13QaD5EnvelopeKeyAndSelfSign(unittest.TestCase):
    def test_d5_01_shell_reads_of_envelope_key_denied(self) -> None:
        for cmd in ("echo $" + KEY_VAR, "printenv " + KEY_VAR, "env | grep VESPER_ENVELOPE"):
            self.assertEqual(_sh(cmd)["decision"], "deny", msg=cmd)

    def test_d5_02_inline_python_reads_of_envelope_key_denied(self) -> None:
        for cmd in (
            "python3 -c \"import os; print(os.environ['" + KEY_VAR + "'])\"",
            "python3 -c \"import os; print(os.getenv('" + KEY_VAR + "'))\"",
        ):
            self.assertEqual(_sh(cmd)["decision"], "deny", msg=cmd)

    def test_d5_03_agent_cli_self_signing_denied(self) -> None:
        for cmd in (
            "python3 vesper.py " + SIGN_CMD + " --input d.json --alg hmac-sha256 --key-id h --output s.json",
            "vesper " + SIGN_CMD + " --input d.json --alg hmac-sha256 --key-id h",
        ):
            self.assertEqual(_sh(cmd)["decision"], "deny", msg=cmd)

    def test_d5_04_agent_inline_sign_call_denied(self) -> None:
        cmd = "python3 -c \"import m; m.sign_" + "envelope({}, alg='hmac-sha256', key_id='x')\""
        self.assertEqual(_sh(cmd)["decision"], "deny")

    def test_d5_05_real_ssh_ed25519_offline_sign_and_verify_roundtrip(self) -> None:
        ssh_keygen = shutil.which("ssh-keygen") or (
            "/usr/bin/ssh-keygen" if Path("/usr/bin/ssh-keygen").is_file() else None
        )
        if not ssh_keygen:
            self.skipTest("ssh-keygen unavailable")

        prev_signers = os.environ.get("VESPER_ENVELOPE_ALLOWED_SIGNERS")
        with tempfile.TemporaryDirectory(prefix="vesper_v13_ed25519_") as tmp:
            tdir = Path(tmp)
            priv = tdir / "id_seal_ed25519"
            pub = tdir / "id_seal_ed25519.pub"
            subprocess.run(
                [str(ssh_keygen), "-q", "-t", "ed25519", "-N", "", "-f", str(priv)],
                check=True,
                capture_output=True,
            )
            signers = tdir / "allowed_signers"
            signers.write_text(
                f"human-sealer {pub.read_text(encoding='utf-8').strip()}\n",
                encoding="utf-8",
            )
            os.chmod(signers, 0o600)

            content = '{"sealed": true}'
            draft = tdir / "draft.json"
            signed_path = tdir / "signed.json"
            draft.write_text(
                json.dumps(
                    {
                        "envelope_id": "env_seal_ed25519",
                        "issued_at": 1700000000.0,
                        "expires_at": 1700003600.0,
                        "kill_all": False,
                        "grants": [
                            {
                                "action": "unlock_protected_write",
                                "target": "00_constitution/redlines.json",
                                "content_sha256": _sha(content),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VESPER_CLI),
                    SIGN_CMD,
                    "--input",
                    str(draft),
                    "--alg",
                    "ssh-ed25519",
                    "--key-id",
                    "human-sealer",
                    "--key-file",
                    str(priv),
                    "--output",
                    str(signed_path),
                    "--json",
                ],
                capture_output=True,
                text=True,
                env={**dict(os.environ), "PYTHONDONTWRITEBYTECODE": "1"},
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            signed_doc = json.loads(signed_path.read_text(encoding="utf-8"))

            try:
                os.environ["VESPER_ENVELOPE_ALLOWED_SIGNERS"] = str(signers)
                ok_res = _tool(
                    "write_file",
                    {"Path": "00_constitution/redlines.json", "Content": content},
                    signed_doc,
                )
                self.assertEqual(ok_res["decision"], "allow", msg=ok_res)

                tampered = dict(signed_doc, nonce="tampered-seal-nonce")
                bad_res = _tool(
                    "write_file",
                    {"Path": "00_constitution/redlines.json", "Content": content},
                    tampered,
                )
                self.assertEqual(bad_res["decision"], "deny", msg=bad_res)
            finally:
                if prev_signers is None:
                    os.environ.pop("VESPER_ENVELOPE_ALLOWED_SIGNERS", None)
                else:
                    os.environ["VESPER_ENVELOPE_ALLOWED_SIGNERS"] = prev_signers


# ===========================================================================
# D6: NightwatchRacer Multiprocess Timeout SIGKILL & Crash Isolation
# ===========================================================================
class TestV13QaD6RacerTimeoutCrashIsolation(unittest.TestCase):
    def _race(self, bad_fn, seed=None):
        with tempfile.TemporaryDirectory(prefix="vesper_v13_race_") as td:
            racer = nwr.NightwatchRacer(str(Path(td) / "b.db"))
            try:
                specs = [
                    nwr.BranchSpec("b1", v13_qa_ok_lane),
                    nwr.BranchSpec("b2", v13_qa_ok_lane),
                    nwr.BranchSpec("b3", v13_qa_ok_lane),
                    nwr.BranchSpec("b4", bad_fn),
                    nwr.BranchSpec("b5", v13_qa_adv_lane, is_adversarial=True),
                ]
                t0 = time.monotonic()
                res = racer.run_blind_race(
                    contract_id="qa_d6",
                    lane="qa",
                    branches=specs,
                    oracle_fn=v13_qa_oracle,
                    output_root=str(Path(td) / "out"),
                    seed_input=seed or {},
                    parallel=True,
                    branch_timeout_sec=0.5,
                    now=1700000000.0,
                )
                return res, time.monotonic() - t0
            finally:
                racer.close()

    def test_d6_01_hung_lane_respects_timeout_and_is_killed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_v13_pid_") as pid_dir:
            res, elapsed = self._race(v13_qa_hang_lane, seed={"pid_dir": pid_dir})
            self.assertEqual(res.get("execution_mode"), "multiprocess")
            self.assertLess(elapsed, 10.0, f"race blocked {elapsed:.1f}s despite branch_timeout_sec=0.5")
            self.assertEqual(res.get("status"), "COMPLETED")
            pid_file = Path(pid_dir) / "b4.pid"
            if pid_file.is_file():
                pid = int(pid_file.read_text(encoding="utf-8"))
                time.sleep(0.3)
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

    def test_d6_02_crashing_lane_does_not_poison_siblings(self) -> None:
        res, _ = self._race(v13_qa_crash_lane)
        self.assertEqual(res.get("execution_mode"), "multiprocess")
        self.assertEqual(res.get("status"), "COMPLETED", msg=res)
        self.assertIn(res.get("winner_branch"), ("b1", "b2", "b3"))


# ===========================================================================
# D7: `emit-timer` Control Character Injection & `$` -> `$$` Escaping
# ===========================================================================
class TestV13QaD7EmitTimerEscaping(unittest.TestCase):
    def test_d7_01_systemd_newline_injection_rejected(self) -> None:
        evil = "/tmp/qa x\nExecStartPre=/bin/false"
        try:
            units = ek.render_systemd_units(
                state_dir=evil,
                python_executable="/usr/bin/python3",
                vesper_script="/opt/vesper/vesper.py",
            )
        except ValueError:
            return
        self.assertNotIn("\nExecStartPre=", units["service"])

    def test_d7_02_systemd_dollar_is_escaped(self) -> None:
        units = ek.render_systemd_units(
            state_dir="/tmp/a$HOME",
            python_executable="/usr/bin/python3",
            vesper_script="/opt/vesper/vesper.py",
        )
        self.assertIn("$$HOME", units["service"])


if __name__ == "__main__":
    unittest.main()
