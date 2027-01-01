"""Permanent pure-English tests for v1.8.0 G3 recursive deletion tiering & deterministic escape prevention."""

from __future__ import annotations

import ast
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
g3 = load_vesper_module("vesper_redline_g3", "03_guards/_redline_g3.py")
GUARD_SCRIPT = REPO_ROOT / "python" / "03_guards" / "redline_guard.py"
G3_SCRIPT = REPO_ROOT / "python" / "03_guards" / "_redline_g3.py"


class TestV18G3TieringAndEscapePrevention(unittest.TestCase):
    def setUp(self) -> None:
        # Place temp workspace under /tmp so default scratch-root checks test real filesystem paths.
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v18_g3_", dir="/tmp"))
        self._tmp_real = self._tmp.resolve()
        self.scratch_child = self._tmp / "build_cache"
        self.scratch_child.mkdir()
        (self.scratch_child / "item.txt").write_text("temp\n", encoding="utf-8")

        self.custom_root = Path(tempfile.mkdtemp(prefix="vesper_v18_custom_"))
        self.custom_child = self.custom_root / "sub_cache"
        self.custom_child.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)
        shutil.rmtree(self.custom_root, ignore_errors=True)

    def _eval_generic(
        self,
        command: str,
        *,
        mode: str = "interactive",
        cwd: str | None = None,
        policy_file: Path | None = None,
        extra: dict | None = None,
    ) -> dict:
        payload: dict = {
            "protocol": "generic",
            "schema_version": "1.0",
            "event": "PreToolUse",
            "tool": "shell",
            "tool_input": {"command": command},
        }
        if cwd is not None:
            payload["cwd"] = cwd
        if policy_file is not None:
            payload["protected_paths_file"] = str(policy_file)
        if extra:
            payload.update(extra)
        return rg.evaluate_hook_raw(json.dumps(payload), protocol="generic", mode=mode)

    def test_g3_module_top_level_imports_and_lazy_loading(self) -> None:
        # 1. Verify top-level imports of _redline_g3.py are strictly os, posixpath, stat
        tree = ast.parse(G3_SCRIPT.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                imported.add(str(node.module))
        self.assertEqual(imported, {"os", "posixpath", "stat"})

        # 2. Fresh subprocess running benign read_file or git status must NEVER import _redline_g3
        probe = (
            "import json, sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'python' / '03_guards')!r}); "
            "import redline_guard as rg; "
            "rg.evaluate_hook_raw(json.dumps({'protocol':'generic','event':'PreToolUse','tool':'read','tool_input':{'path':'README.md'}}), protocol='generic'); "
            "rg.evaluate_hook_raw(json.dumps({'protocol':'generic','event':'PreToolUse','tool':'shell','tool_input':{'command':'git status'}}), protocol='generic'); "
            "print('LOADED' if 'vesper_redline_g3' in sys.modules or '_redline_g3' in sys.modules else 'NOT_LOADED')"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "NOT_LOADED")

    def test_interactive_scratch_recursive_without_force_downgrades_to_ask(self) -> None:
        for flag in ("-r", "-R", "--recursive"):
            with self.subTest(flag=flag):
                out = self._eval_generic(f"rm {flag} {self.scratch_child}", mode="interactive")
                self.assertEqual(out["decision"], "ask", msg=out)
                self.assertIn("[G3:SCRATCH_RECURSIVE_CONFIRM]", out["reason"])
                self.assertIn(str(self.scratch_child.resolve()), out["reason"])

        # Antigravity protocol returns force_ask
        ag = rg.evaluate_hook_raw(
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f"rm --recursive {self.scratch_child}"}},
                }
            ),
            mode="interactive",
        )
        self.assertEqual(ag["decision"], "force_ask", msg=ag)
        self.assertIn("[G3:SCRATCH_RECURSIVE_CONFIRM]", ag["reason"])

    def test_unattended_unknown_mode_and_force_flags_strict_deny(self) -> None:
        # Unattended mode denies even safe scratch child
        out_un = self._eval_generic(f"rm -r {self.scratch_child}", mode="unattended")
        self.assertEqual(out_un["decision"], "deny", msg=out_un)
        self.assertIn("[G3:DESTRUCTIVE_MUTATION_BLOCKED]", out_un["reason"])

        # Unknown mode or unknown runMode treated as unattended (strict deny)
        out_unk = self._eval_generic(f"rm -r {self.scratch_child}", mode="unknown_mode")
        self.assertEqual(out_unk["decision"], "deny", msg=out_unk)
        out_unk_rm = self._eval_generic(
            f"rm -r {self.scratch_child}",
            mode="auto",
            extra={"run_mode": "mystery"},
        )
        self.assertEqual(out_unk_rm["decision"], "deny", msg=out_unk_rm)

        # Any -f / --force / --no-preserve-root is always strict deny
        for cmd in (
            f"rm -rf {self.scratch_child}",
            f"rm -fr {self.scratch_child}",
            f"rm -r -f {self.scratch_child}",
            f"rm --recursive --force {self.scratch_child}",
            f"rm -r --no-preserve-root {self.scratch_child}",
        ):
            with self.subTest(cmd=cmd):
                out = self._eval_generic(cmd, mode="interactive")
                self.assertEqual(out["decision"], "deny", msg=out)
                self.assertIn("[G3:DESTRUCTIVE_MUTATION_BLOCKED]", out["reason"])

    def test_roots_globs_prefix_confusion_traversal_and_multi_target_mix_denied(self) -> None:
        deny_cmds = [
            "rm -r /tmp",
            "rm -r /var/tmp",
            "rm -r /private/tmp",
            "rm -r /tmp/",
            "rm -r /tmp/*",
            "rm -r /tmp2/foo",
            f"rm -r {self._tmp}/a/../../etc",
            "rm -r /etc/hosts",
            "rm -r /usr",
            "rm -r ~",
            "rm -r $TMPDIR/foo",
            f"rm -r {self.scratch_child} /etc/hosts",
            f"rm -r {self.scratch_child} /tmp",
        ]
        for cmd in deny_cmds:
            with self.subTest(cmd=cmd):
                out = self._eval_generic(cmd, mode="interactive")
                self.assertEqual(out["decision"], "deny", msg=f"{cmd} -> {out}")

    def test_symlink_parent_target_and_trailing_slash_escape_denied(self) -> None:
        real_dir = self._tmp / "real_dir"
        real_dir.mkdir()
        (real_dir / "inside").mkdir()

        sym_dir = self._tmp / "sym_dir"
        os.symlink(str(real_dir), str(sym_dir))

        for target in (
            str(sym_dir),
            f"{sym_dir}/",
            str(sym_dir / "inside"),
        ):
            with self.subTest(target=target):
                out = self._eval_generic(f"rm -r {target}", mode="interactive")
                self.assertEqual(out["decision"], "deny", msg=out)
                self.assertIn("[G3:DESTRUCTIVE_MUTATION_BLOCKED]", out["reason"])

    def test_cross_stdev_and_linux_mountinfo_checks(self) -> None:
        # 1. Cross-st_dev mock -> deny
        real_lstat = os.lstat
        child_real = str(self.scratch_child.resolve())

        def fake_lstat(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if str(path) == child_real:
                fake = mock.MagicMock()
                fake.st_mode = st.st_mode
                fake.st_dev = st.st_dev + 99999
                return fake
            return st

        with mock.patch.object(g3.os, "lstat", side_effect=fake_lstat):
            verdict, reason = g3.classify_recursive_delete_target(
                str(self.scratch_child),
                mode="interactive",
            )
            self.assertEqual(verdict, "deny")
            self.assertIn("Cross-filesystem", reason)

        # 2. Linux mountinfo with mountpoint strictly below target -> deny
        mi_file = self._tmp / "fake_mountinfo"
        mi_file.write_text(
            f"101 1 0:42 / {child_real}/mounted_vol rw,relatime - tmpfs tmpfs rw\n",
            encoding="utf-8",
        )
        with mock.patch.object(g3, "_IS_LINUX_OVERRIDE", True), mock.patch.object(
            g3, "_MOUNTINFO_PATH", str(mi_file)
        ):
            verdict, reason = g3.classify_recursive_delete_target(
                str(self.scratch_child),
                mode="interactive",
            )
            self.assertEqual(verdict, "deny")
            self.assertIn("mountpoint", reason)

        # 3. Linux mountinfo unreadable -> fail-closed deny
        with mock.patch.object(g3, "_IS_LINUX_OVERRIDE", True), mock.patch.object(
            g3, "_MOUNTINFO_PATH", str(self._tmp / "missing_mountinfo")
        ):
            verdict, reason = g3.classify_recursive_delete_target(
                str(self.scratch_child),
                mode="interactive",
            )
            self.assertEqual(verdict, "deny")
            self.assertIn("mountinfo", reason)

        # 4. Linux mountinfo clean -> force_ask
        mi_clean = self._tmp / "clean_mountinfo"
        mi_clean.write_text("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n", encoding="utf-8")
        with mock.patch.object(g3, "_IS_LINUX_OVERRIDE", True), mock.patch.object(
            g3, "_MOUNTINFO_PATH", str(mi_clean)
        ):
            verdict, reason = g3.classify_recursive_delete_target(
                str(self.scratch_child),
                mode="interactive",
            )
            self.assertEqual(verdict, "force_ask")
            self.assertIn("[G3:SCRATCH_RECURSIVE_CONFIRM]", reason)

    def test_wrapped_invocations_and_python_shutil_rmtree(self) -> None:
        wrapped_cmds = [
            f"sudo rm -r {self.scratch_child}",
            f"env rm -r {self.scratch_child}",
            f"command rm -r {self.scratch_child}",
            f"builtin rm -r {self.scratch_child}",
            f"\\rm -r {self.scratch_child}",
            f"/bin/rm -r {self.scratch_child}",
            f"busybox rm -r {self.scratch_child}",
            f"echo {self.scratch_child} | xargs rm -r",
            f"xargs rm -r {self.scratch_child}",
            f"find {self.scratch_child} -delete",
            f"find {self.scratch_child} -exec rm -r {{}} +",
            f"find {self.scratch_child} -exec rm {{}} +",
        ]
        for cmd in wrapped_cmds:
            with self.subTest(cmd=cmd):
                out = self._eval_generic(cmd, mode="interactive")
                self.assertEqual(out["decision"], "deny", msg=f"{cmd} -> {out}")

        # Python shutil.rmtree constant literal in scratch -> ask (interactive) / deny (unattended)
        py_const = f"python3 -c \"import shutil; shutil.rmtree('{self.scratch_child}')\""
        out_py_ask = self._eval_generic(py_const, mode="interactive")
        self.assertEqual(out_py_ask["decision"], "ask", msg=out_py_ask)
        self.assertIn("[G3:SCRATCH_RECURSIVE_CONFIRM]", out_py_ask["reason"])

        out_py_un = self._eval_generic(py_const, mode="unattended")
        self.assertEqual(out_py_un["decision"], "deny", msg=out_py_un)

        # Python shutil.rmtree dynamic -> hard deny even in interactive
        py_dyn = "python3 -c \"import os, shutil; shutil.rmtree(os.environ['TARGET'])\""
        out_py_dyn = self._eval_generic(py_dyn, mode="interactive")
        self.assertEqual(out_py_dyn["decision"], "deny", msg=out_py_dyn)

    def test_policy_scratch_roots_and_g6_protected_override(self) -> None:
        protected_sub = self.custom_root / "locked_sub"
        protected_sub.mkdir()
        pol_file = self._tmp / "policy.json"
        pol_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "protected_paths": [str(protected_sub)],
                    "scratch_roots": [str(self.custom_root)],
                }
            ),
            encoding="utf-8",
        )

        # Custom scratch child -> ask in interactive
        out_ok = self._eval_generic(f"rm -r {self.custom_child}", mode="interactive", policy_file=pol_file)
        self.assertEqual(out_ok["decision"], "ask", msg=out_ok)
        self.assertIn("[G3:SCRATCH_RECURSIVE_CONFIRM]", out_ok["reason"])

        # Custom scratch root itself -> deny
        out_root = self._eval_generic(f"rm -r {self.custom_root}", mode="interactive", policy_file=pol_file)
        self.assertEqual(out_root["decision"], "deny", msg=out_root)

        # Protected path inside custom scratch root -> deny
        out_prot = self._eval_generic(f"rm -r {protected_sub}", mode="interactive", policy_file=pol_file)
        self.assertEqual(out_prot["decision"], "deny", msg=out_prot)

    def test_omitted_or_auto_mode_fails_closed_for_recursive_delete(self) -> None:
        # Calling evaluate_hook_raw without explicit mode (default mode='auto') must deny rm -r
        doc = {
            "protocol": "generic",
            "schema_version": "1.0",
            "event": "PreToolUse",
            "tool": "shell",
            "tool_input": {"command": f"rm -r {self.scratch_child}"},
        }
        clean_env = {k: v for k, v in os.environ.items() if k != "VESPER_RUN_MODE"}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            out_default = rg.evaluate_hook_raw(json.dumps(doc), protocol="generic")
            self.assertEqual(out_default["decision"], "deny", msg=out_default)
            self.assertIn("[G3:DESTRUCTIVE_MUTATION_BLOCKED]", out_default["reason"])

            # Explicit run_mode='interactive' under mode='auto' is allowed to downgrade to ask
            doc_int = dict(doc, run_mode="interactive")
            out_int = rg.evaluate_hook_raw(json.dumps(doc_int), protocol="generic")
            self.assertEqual(out_int["decision"], "ask", msg=out_int)

    def test_protected_descendants_cross_dev_descendant_and_bounded_cap(self) -> None:
        pol_mod = load_vesper_module("vesper_redline_policy", "03_guards/_redline_policy.py")
        parent = self.custom_root / "group"
        nested = parent / "deep"
        nested.mkdir(parents=True)
        protected_leaf = nested / "placeholder.txt"
        protected_leaf.write_bytes(b"fixture")
        future_protected = parent / "future_locked.txt"

        pol_file = self._tmp / "desc_policy.json"
        pol_file.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "scratch_roots": [str(self.custom_root)],
                    "protected_paths": [str(protected_leaf), str(future_protected)],
                }
            ),
            encoding="utf-8",
        )
        policy, err = pol_mod.load_custom_protected_policy(
            {"protected_paths_file": str(pol_file)},
            str(self._tmp),
        )
        self.assertIsNone(err)
        matcher = pol_mod.make_protected_path_matcher(policy, lambda _p: False)

        # 1. Existing protected descendant rejected even without passing custom_policy
        verdict, reason = g3.classify_recursive_delete_target(
            str(parent),
            mode="interactive",
            is_protected_fn=matcher,
            scratch_roots=[str(self.custom_root)],
        )
        self.assertEqual(verdict, "deny")
        self.assertIn("protected descendant", reason)

        # 2. Removing the disk file still denies via configured custom_policy protected_paths
        protected_leaf.unlink()
        verdict2, reason2 = g3.classify_recursive_delete_target(
            str(parent),
            mode="interactive",
            is_protected_fn=matcher,
            scratch_roots=[str(self.custom_root)],
            custom_policy=policy,
        )
        self.assertEqual(verdict2, "deny")
        self.assertIn("configured protected path", reason2)

        # 3. Cross-device descendant rejected
        clean_dir = self.custom_root / "clean_group"
        clean_dir.mkdir()
        (clean_dir / "item.txt").write_text("ok", encoding="utf-8")
        real_scandir = os.scandir

        class _FakeEntry:
            def __init__(self, wrapped):
                self._wrapped = wrapped
                self.path = wrapped.path

            def stat(self, *, follow_symlinks=True):
                st = self._wrapped.stat(follow_symlinks=follow_symlinks)
                return mock.Mock(st_mode=st.st_mode, st_dev=st.st_dev + 777)

        class _FakeScandir:
            def __init__(self, p):
                self._cm = real_scandir(p)

            def __enter__(self):
                self._it = self._cm.__enter__()
                return (_FakeEntry(e) for e in self._it)

            def __exit__(self, *exc):
                return self._cm.__exit__(*exc)

        with mock.patch.object(g3.os, "scandir", side_effect=lambda p: _FakeScandir(p)):
            v_xdev, r_xdev = g3.classify_recursive_delete_target(
                str(clean_dir),
                mode="interactive",
                scratch_roots=[str(self.custom_root)],
            )
            self.assertEqual(v_xdev, "deny")
            self.assertIn("cross-filesystem", r_xdev)

        # 4. Bounded entry cap triggers fail-closed deny
        with mock.patch.object(g3, "MAX_DESCENDANT_ENTRIES", 0):
            v_cap, r_cap = g3.classify_recursive_delete_target(
                str(clean_dir),
                mode="interactive",
                scratch_roots=[str(self.custom_root)],
            )
            self.assertEqual(v_cap, "deny")
            self.assertIn("bounded inspection cap", r_cap)


if __name__ == "__main__":
    unittest.main()
