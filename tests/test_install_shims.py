"""Permanent pure-English tests for `03_guards/shim_generator.py` and `vesper install-shims` (v1.6.0)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

sg = load_vesper_module("vesper_shim_generator", "03_guards/shim_generator.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"


class TestInstallShims(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_shims_test_")).resolve()
        self.ws = self._tmp / "workspace"
        self.ws.mkdir()
        self.shim_dir = self._tmp / "shims"
        self.policy_file = self._tmp / "protected.json"
        self.policy_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "protected_paths": ["locked.txt"],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_command_name_validation_rejects_unsafe_names(self) -> None:
        for ok_name in ("rm", "git", "curl", "my_tool-1.2"):
            self.assertEqual(sg.validate_command_name(ok_name), ok_name)

        for bad_name in ("", ".", "..", "a/b", "/bin/rm", "rm -rf", "rm;id", "rm$1", " rm", "rm\x00", "a\\b"):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(ValueError):
                    sg.validate_command_name(bad_name)

    def test_dry_run_default_and_overwrite_protection(self) -> None:
        # 1. Omitted --output-dir defaults to dry-run preview without creating files
        p_dry = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "install-shims", "rm", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_dry.returncode, 0, msg=p_dry.stderr)
        data = json.loads(p_dry.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["dry_run"])
        self.assertIn("PATH-resolved", data["boundary_note"])
        self.assertIn(sg.SHIM_MARKER, data["shims"][0]["content"])

        # 2. Explicit --dry-run with --output-dir must not write anything
        p_dry2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "install-shims",
                "rm",
                "--output-dir",
                str(self.shim_dir),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_dry2.returncode, 0, msg=p_dry2.stderr)
        self.assertFalse(self.shim_dir.exists())
        self.assertIn("PATH-resolved", p_dry2.stdout)

        # 3. Refuse overwriting an existing non-VesperOS file unless --force is passed
        self.shim_dir.mkdir()
        existing = self.shim_dir / "rm"
        existing.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")

        p_refuse = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "install-shims",
                "rm",
                "--output-dir",
                str(self.shim_dir),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_refuse.returncode, 1)
        self.assertIn("echo custom", existing.read_text(encoding="utf-8"))

        # 4. --force overrides non-VesperOS file atomically with 0755 permissions
        p_force = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "install-shims",
                "rm",
                "--output-dir",
                str(self.shim_dir),
                "--force",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_force.returncode, 0, msg=p_force.stdout + p_force.stderr)
        mode = stat.S_IMODE(os.lstat(existing).st_mode)
        self.assertEqual(mode, 0o755)
        self.assertIn(sg.SHIM_MARKER, existing.read_text(encoding="utf-8"))

        # 5. Re-installing over an existing VesperOS-managed shim succeeds without --force
        p_upgrade = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "install-shims",
                "rm",
                "--output-dir",
                str(self.shim_dir),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_upgrade.returncode, 0, msg=p_upgrade.stdout + p_upgrade.stderr)

    def test_real_rm_shim_blocks_protected_file_and_allows_normal_file(self) -> None:
        proc_inst = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "install-shims",
                "rm",
                "--policy",
                str(self.policy_file),
                "--mode",
                "unattended",
                "--output-dir",
                str(self.shim_dir),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_inst.returncode, 0, msg=proc_inst.stdout + proc_inst.stderr)

        locked_file = self.ws / "locked.txt"
        locked_file.write_text("do not delete\n", encoding="utf-8")
        normal_file = self.ws / "temp_note.txt"
        normal_file.write_text("disposable\n", encoding="utf-8")

        env = dict(os.environ)
        env["PATH"] = f"{self.shim_dir}:{env.get('PATH', '/usr/bin:/bin')}"

        # 1. Protected file removal is blocked (exit 126) and file remains intact
        r_deny = subprocess.run(
            ["/bin/sh", "-c", "rm locked.txt"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_deny.returncode, 126, msg=r_deny.stdout + r_deny.stderr)
        self.assertIn("vesper-shim", r_deny.stderr)
        self.assertTrue(locked_file.is_file())
        self.assertEqual(locked_file.read_text(encoding="utf-8"), "do not delete\n")

        # 2. Normal file removal is allowed (exit 0) and file is deleted
        r_allow = subprocess.run(
            ["/bin/sh", "-c", "rm temp_note.txt"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_allow.returncode, 0, msg=r_allow.stdout + r_allow.stderr)
        self.assertFalse(normal_file.exists())

    def test_argv_spaces_quotes_stdin_stdout_and_exit_code_preserved(self) -> None:
        real_bin_dir = self._tmp / "real_bin"
        real_bin_dir.mkdir()
        tool = real_bin_dir / "echo_probe"
        tool.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "stdin_data = sys.stdin.read()\n"
            "print(json.dumps({'argv': sys.argv[1:], 'stdin': stdin_data}))\n"
            "sys.exit(42)\n",
            encoding="utf-8",
        )
        os.chmod(tool, 0o755)

        sg.generate_shims(
            ["echo_probe"],
            guard_path=GUARD_SCRIPT,
            mode="unattended",
            output_dir=self.shim_dir,
        )

        # Also symlink shim_dir and prepend both literal + symlinked shim dirs to verify recursion prevention
        shim_sym = self._tmp / "shims_link"
        os.symlink(str(self.shim_dir), str(shim_sym))

        env = dict(os.environ)
        env["PATH"] = f"{shim_sym}:{self.shim_dir}:{real_bin_dir}:/usr/bin:/bin"

        proc = subprocess.run(
            [
                str(shim_sym / "echo_probe"),
                "hello world",
                "it's \"quoted\"",
                "",
                "--flag=val",
            ],
            cwd=str(self.ws),
            env=env,
            input="stdin-payload-123",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 42, msg=proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["argv"], ["hello world", "it's \"quoted\"", "", "--flag=val"])
        self.assertEqual(parsed["stdin"], "stdin-payload-123")

    def test_recursion_and_missing_or_broken_guard_fail_closed_126(self) -> None:
        # 1. No underlying real binary in PATH -> fail closed (exit 126), no infinite recursion
        sg.generate_shims(
            ["nonexistent_vesper_tool_xyz"],
            guard_path=GUARD_SCRIPT,
            mode="unattended",
            output_dir=self.shim_dir,
        )
        env_only_shim = dict(os.environ, PATH=f"{self.shim_dir}:{self.shim_dir}")
        r_missing = subprocess.run(
            [str(self.shim_dir / "nonexistent_vesper_tool_xyz"), "arg1"],
            cwd=str(self.ws),
            env=env_only_shim,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_missing.returncode, 126)
        self.assertIn("not found", r_missing.stderr.lower())

        # 2. Broken guard returning invalid JSON -> fail closed (exit 126)
        broken_guard = self._tmp / "broken_guard.py"
        broken_guard.write_text("print('not-json')\n", encoding="utf-8")
        real_bin_dir = self._tmp / "real_bin2"
        real_bin_dir.mkdir()
        sentinel = self._tmp / "should_not_run.flag"
        real_tool = real_bin_dir / "safe_tool"
        real_tool.write_text(
            f"#!{sys.executable}\n"
            f"from pathlib import Path\n"
            f"Path({str(sentinel)!r}).write_text('RAN')\n",
            encoding="utf-8",
        )
        os.chmod(real_tool, 0o755)

        sg.generate_shims(
            ["safe_tool"],
            guard_path=broken_guard,
            mode="unattended",
            output_dir=self.shim_dir,
        )
        env_broken = dict(os.environ, PATH=f"{self.shim_dir}:{real_bin_dir}:/usr/bin:/bin")
        r_broken = subprocess.run(
            [str(self.shim_dir / "safe_tool")],
            cwd=str(self.ws),
            env=env_broken,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_broken.returncode, 126)
        self.assertFalse(sentinel.exists())

        # 3. Deleted guard file -> fail closed (exit 126)
        broken_guard.unlink()
        r_gone = subprocess.run(
            [str(self.shim_dir / "safe_tool")],
            cwd=str(self.ws),
            env=env_broken,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_gone.returncode, 126)
        self.assertFalse(sentinel.exists())


if __name__ == "__main__":
    unittest.main()
