"""Permanent pure-English tests for v1.8.0 policy validation, activation lifecycle, and truthful doctor."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

pol = load_vesper_module("vesper_redline_policy", "03_guards/_redline_policy.py")
sg = load_vesper_module("vesper_shim_generator", "03_guards/shim_generator.py")
am = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"


class TestV18ActivationAndPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v18_act_")).resolve()
        self.home = self._tmp / "home"
        self.home.mkdir()
        self.bin_dir = self._tmp / "shims"
        self.state_file = self._tmp / "state" / "activation.json"
        self.profile = self.home / ".zshrc"
        self.valid_policy = self._tmp / "protected_paths.json"
        self.valid_policy.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "protected_paths": ["deploy/prod/k8s.yaml"],
                    "scratch_roots": [str(self._tmp / "team_scratch")],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self.bad_policy_no_ver = self._tmp / "bad_no_ver.json"
        self.bad_policy_no_ver.write_text(
            json.dumps({"protected_paths": ["deploy/prod/k8s.yaml"]}) + "\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _base_env(self, *, path_prefix: str = "") -> dict[str, str]:
        env = dict(os.environ)
        env["HOME"] = str(self.home)
        env["SHELL"] = "/bin/zsh"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["VESPER_ACTIVATION_STATE_FILE"] = str(self.state_file)
        env.pop("VESPER_REQUIRE_ACTIVE", None)
        env.pop("VESPER_PROTECTED_PATHS_FILE", None)
        base_path = "/usr/bin:/bin"
        env["PATH"] = f"{path_prefix}:{base_path}" if path_prefix else base_path
        return env

    def test_policy_validate_cli_and_shared_rules(self) -> None:
        # Valid policy exits 0
        p_ok = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "policy", "validate", str(self.valid_policy), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stdout + p_ok.stderr)
        data_ok = json.loads(p_ok.stdout)
        self.assertTrue(data_ok["ok"])
        self.assertEqual(data_ok["schema_version"], "1.0")
        self.assertIn("scratch_roots", data_ok["keys"])
        self.assertEqual(len(data_ok["sha256"]), 64)

        # Missing schema_version exits 2 with minimal valid JSON example
        p_bad = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "policy", "validate", str(self.bad_policy_no_ver), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_bad.returncode, 2)
        data_bad = json.loads(p_bad.stdout)
        self.assertFalse(data_bad["ok"])
        self.assertIn("schema_version", data_bad["error"])
        self.assertEqual(data_bad["minimal_valid_example"]["schema_version"], "1.0")

        # Symlink, unknown key, bad scratch_roots all rejected
        sym_pol = self._tmp / "sym_pol.json"
        os.symlink(str(self.valid_policy), str(sym_pol))
        self.assertFalse(pol.validate_policy_file(sym_pol)["ok"])

        bad_unknown = self._tmp / "unknown.json"
        bad_unknown.write_text(json.dumps({"schema_version": "1.0", "bogus": 1}), encoding="utf-8")
        self.assertFalse(pol.validate_policy_file(bad_unknown)["ok"])

        bad_sr = self._tmp / "bad_sr.json"
        bad_sr.write_text(json.dumps({"schema_version": "1.0", "scratch_roots": [""]}), encoding="utf-8")
        self.assertFalse(pol.validate_policy_file(bad_sr)["ok"])

    def test_invalid_policy_causes_zero_writes_in_install_shims_and_activate(self) -> None:
        out_shims = self._tmp / "zero_write_shims"
        with self.assertRaises(ValueError) as ctx:
            sg.generate_shims(
                ["rm"],
                guard_path=GUARD_SCRIPT,
                policy_path=self.bad_policy_no_ver,
                output_dir=out_shims,
                dry_run=False,
            )
        self.assertIn("schema_version", str(ctx.exception))
        self.assertIn('"schema_version": "1.0"', str(ctx.exception))
        self.assertFalse(out_shims.exists())

        # activate CLI also exits 2 with zero files written
        p_act = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "activate",
                "--policy",
                str(self.bad_policy_no_ver),
                "--bin-dir",
                str(out_shims),
                "--state-file",
                str(self.state_file),
                "--profile",
                str(self.profile),
                "--json",
            ],
            env=self._base_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_act.returncode, 2)
        self.assertFalse(out_shims.exists())
        self.assertFalse(self.profile.exists())
        self.assertFalse(self.state_file.exists())

    def test_activate_idempotent_persist_hint_print_env_and_byte_exact_deactivate(self) -> None:
        # Profile without trailing newline to verify byte-for-byte preservation on deactivate
        orig_profile_bytes = b"export EDITOR=vim\n# user custom comment"
        self.profile.write_bytes(orig_profile_bytes)

        res1 = am.activate(
            policy_path=self.valid_policy,
            commands=["rm", "mv"],
            mode="interactive",
            bin_dir=self.bin_dir,
            state_file=self.state_file,
            profile_path=self.profile,
            persist_hint=True,
            print_env=True,
            guard_path=GUARD_SCRIPT,
            env=self._base_env(),
        )
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["probe_ok"])
        self.assertTrue(res1["live_probe"]["ok"])
        self.assertEqual(res1["version"], "0.0.14")
        self.assertEqual(stat.S_IMODE(os.lstat(self.state_file).st_mode), 0o600)
        self.assertIn("export PATH=", res1["env_export"])
        self.assertIn("VESPER_PROTECTED_PATHS_FILE", res1["env_export"])
        self.assertIn("ENV PATH=", res1["persist_hint"]["dockerfile_env_snippet"])
        self.assertIn("vesper activate --no-profile", res1["persist_hint"]["entrypoint_restore_script"])

        # Repeat activate is strictly idempotent (single marker pair)
        res2 = am.activate(
            policy_path=self.valid_policy,
            commands=["rm", "mv"],
            mode="interactive",
            bin_dir=self.bin_dir,
            state_file=self.state_file,
            profile_path=self.profile,
            guard_path=GUARD_SCRIPT,
            env=self._base_env(),
        )
        self.assertTrue(res2["ok"])
        prof_text = self.profile.read_text(encoding="utf-8")
        self.assertEqual(prof_text.count(am.PROFILE_MARKER_START), 1)
        self.assertEqual(prof_text.count(am.PROFILE_MARKER_END), 1)

        # User edits managed block -> deactivate refuses with ProfileConflictError unless --force
        tampered = prof_text.replace("export PATH=", "export PATH_EDITED=")
        self.profile.write_text(tampered, encoding="utf-8")
        with self.assertRaises(am.ProfileConflictError):
            am.deactivate(state_file=self.state_file, force=False, env=self._base_env())
        # State file and shims untouched on conflict
        self.assertTrue(self.state_file.is_file())
        self.assertTrue((self.bin_dir / "rm").is_file())

        # Restore clean managed block and also drop an unmanaged file in bin_dir
        self.profile.write_text(prof_text, encoding="utf-8")
        unmanaged = self.bin_dir / "custom_tool"
        unmanaged.write_text("#!/bin/sh\necho keep\n", encoding="utf-8")

        d1 = am.deactivate(state_file=self.state_file, env=self._base_env())
        self.assertTrue(d1["ok"])
        self.assertFalse(d1["already_inactive"])
        self.assertFalse((self.bin_dir / "rm").exists())
        self.assertFalse((self.bin_dir / "mv").exists())
        self.assertTrue(unmanaged.is_file())
        self.assertFalse(self.state_file.exists())
        # Exact byte-for-byte preservation of original profile!
        self.assertEqual(self.profile.read_bytes(), orig_profile_bytes)

        # Repeat deactivate is idempotent
        d2 = am.deactivate(state_file=self.state_file, env=self._base_env())
        self.assertTrue(d2["ok"])
        self.assertTrue(d2["already_inactive"])

    def test_activate_lifo_rollback_on_live_probe_failure(self) -> None:
        orig_bytes = b"# keep intact\n"
        self.profile.write_bytes(orig_bytes)

        with mock.patch.object(
            am,
            "run_live_probe",
            return_value={
                "ok": False,
                "guard_deny_ok": False,
                "guard_allow_ok": True,
                "shim_block_ok": False,
                "shim_command": "rm",
                "detail": "injected probe failure",
            },
        ):
            with self.assertRaises(RuntimeError):
                am.activate(
                    policy_path=self.valid_policy,
                    commands=["rm", "mv"],
                    mode="interactive",
                    bin_dir=self.bin_dir,
                    state_file=self.state_file,
                    profile_path=self.profile,
                    guard_path=GUARD_SCRIPT,
                    env=self._base_env(),
                )

        # Everything rolled back cleanly
        self.assertFalse(self.bin_dir.exists())
        self.assertEqual(self.profile.read_bytes(), orig_bytes)
        self.assertFalse(self.state_file.exists())

    def test_doctor_dual_mode_inactive_active_partial_drift_and_require_active(self) -> None:
        # 1. Clean unactivated environment: default doctor ok=True & INACTIVE; --require-active exits 2
        env_clean = self._base_env()
        p_def = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--state-file", str(self.state_file), "--json"],
            env=env_clean,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_def.returncode, 0, msg=p_def.stdout + p_def.stderr)
        doc_def = json.loads(p_def.stdout)
        self.assertTrue(doc_def["ok"])
        self.assertEqual(doc_def["activation_status"], "INACTIVE")
        self.assertEqual(doc_def["protection_level"], "L0_INACTIVE")
        self.assertIsInstance(doc_def["coverage"]["boundary_note"], list)
        self.assertGreaterEqual(len(doc_def["coverage"]["boundary_note"]), 8)
        self.assertIn("advisory L1", doc_def["coverage"]["boundary_summary"])
        self.assertTrue(any("vesper activate" in w for w in doc_def["warnings"]))

        p_req = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "doctor",
                "--require-active",
                "--state-file",
                str(self.state_file),
                "--json",
            ],
            env=env_clean,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_req.returncode, 2)
        self.assertFalse(json.loads(p_req.stdout)["ok"])

        # VESPER_REQUIRE_ACTIVE=1 also forces exit 2
        env_req = dict(env_clean, VESPER_REQUIRE_ACTIVE="1")
        p_env_req = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--state-file", str(self.state_file), "--json"],
            env=env_req,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_env_req.returncode, 2)
        self.assertFalse(json.loads(p_env_req.stdout)["ok"])

        # 2. Activate shims and test ACTIVE when bin_dir is first in PATH
        am.activate(
            policy_path=self.valid_policy,
            commands=["rm", "mv"],
            mode="interactive",
            bin_dir=self.bin_dir,
            state_file=self.state_file,
            no_profile=True,
            guard_path=GUARD_SCRIPT,
            env=env_clean,
        )
        env_active = self._base_env(path_prefix=str(self.bin_dir))
        st_active = am.inspect_activation_status(state_file=self.state_file, env=env_active)
        self.assertEqual(st_active["activation_status"], "ACTIVE")
        self.assertEqual(st_active["protection_level"], "L1_SHIMS_ONLY")
        self.assertEqual(st_active["coverage"]["coverage_ratio"], 1.0)
        self.assertEqual(st_active["coverage"]["path_shadowed_commands"], [])

        # Native Claude Code hook present -> L2_HOOKS_AND_SHIMS
        claude_cfg = self.home / ".claude" / "settings.json"
        claude_cfg.parent.mkdir(parents=True, exist_ok=True)
        claude_cfg.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"command": "python3 -B -S 03_guards/redline_guard.py"}]}}),
            encoding="utf-8",
        )
        st_l2 = am.inspect_activation_status(state_file=self.state_file, env=env_active)
        self.assertEqual(st_l2["protection_level"], "L2_HOOKS_AND_SHIMS")
        self.assertEqual(len(st_l2["coverage"]["hooks_detected"]), 1)

        # 3. Shadow one command in PATH -> PARTIAL with path_shadowed_commands=["rm"]
        shadow_dir = self._tmp / "shadow_bin"
        shadow_dir.mkdir()
        fake_rm = shadow_dir / "rm"
        fake_rm.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fake_rm, 0o755)
        env_shadow = self._base_env(path_prefix=f"{shadow_dir}:{self.bin_dir}")
        st_partial = am.inspect_activation_status(state_file=self.state_file, env=env_shadow)
        self.assertEqual(st_partial["activation_status"], "PARTIAL")
        self.assertEqual(st_partial["coverage"]["path_shadowed_commands"], ["rm"])
        self.assertEqual(st_partial["coverage"]["shims_active_in_path"], 1)

        # 4. Modify policy on disk -> DRIFT (policy_drift=True)
        self.valid_policy.write_text(
            json.dumps({"schema_version": "1.0", "protected_paths": ["deploy/prod/changed.yaml"]}) + "\n",
            encoding="utf-8",
        )
        st_pdrift = am.inspect_activation_status(state_file=self.state_file, env=env_active)
        self.assertEqual(st_pdrift["activation_status"], "DRIFT")
        self.assertTrue(st_pdrift["coverage"]["policy_drift"])

        # 5. Modify shim on disk -> DRIFT (shim_drift=True)
        (self.bin_dir / "rm").write_text("# VesperOS-Managed-Shim: v1\n# tampered\n", encoding="utf-8")
        st_sdrift = am.inspect_activation_status(state_file=self.state_file, env=env_active)
        self.assertEqual(st_sdrift["activation_status"], "DRIFT")
        self.assertTrue(st_sdrift["coverage"]["shim_drift"])

    def test_persist_hint_dockerfile_quoting_with_spaces_and_quotes(self) -> None:
        tricky_bin = self._tmp / 'bin with "double" and \'single\''
        tricky_pol = self._tmp / 'policy with "double" and \'single\'.json'
        tricky_pol.write_text('{"schema_version":"1.0"}\n', encoding="utf-8")
        res = am.activate(
            policy_path=tricky_pol,
            commands=["rm", "mv"],
            mode="interactive",
            bin_dir=tricky_bin,
            state_file=self.state_file,
            profile_path=self.profile,
            persist_hint=True,
            print_env=True,
            dry_run=True,
            guard_path=GUARD_SCRIPT,
            env=self._base_env(),
        )
        self.assertTrue(res["ok"])
        docker_lines = res["persist_hint"]["dockerfile_env_snippet"].splitlines()
        self.assertEqual(
            [shlex.split(line)[1] for line in docker_lines],
            [
                f"PATH={tricky_bin}:$PATH",
                f"VESPER_PROTECTED_PATHS_FILE={tricky_pol}",
                f"VESPER_ACTIVATION_STATE_FILE={self.state_file}",
            ],
        )

    def test_activate_force_rollback_restores_existing_symlink_and_file_mode(self) -> None:
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        user_target = self._tmp / "user-command"
        user_target.write_bytes(b"user-binary-bytes")
        mv_link = self.bin_dir / "mv"
        os.symlink(str(user_target), str(mv_link))
        rm_orig = self.bin_dir / "rm"
        rm_orig.write_bytes(b"#!/bin/sh\necho orig-rm\n")
        os.chmod(rm_orig, 0o750)

        with mock.patch.object(
            am,
            "run_live_probe",
            return_value={"ok": False, "detail": "injected live probe failure"},
        ):
            with self.assertRaises(RuntimeError):
                am.activate(
                    policy_path=self.valid_policy,
                    commands=["rm", "mv"],
                    mode="interactive",
                    bin_dir=self.bin_dir,
                    state_file=self.state_file,
                    profile_path=self.profile,
                    force=True,
                    guard_path=GUARD_SCRIPT,
                    env=self._base_env(),
                )

        self.assertTrue(mv_link.is_symlink())
        self.assertEqual(os.readlink(mv_link), str(user_target))
        self.assertTrue(rm_orig.is_file() and not rm_orig.is_symlink())
        self.assertEqual(rm_orig.read_bytes(), b"#!/bin/sh\necho orig-rm\n")
        self.assertEqual(stat.S_IMODE(os.lstat(rm_orig).st_mode), 0o750)
        self.assertFalse(self.state_file.exists())


if __name__ == "__main__":
    unittest.main()
