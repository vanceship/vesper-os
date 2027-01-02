"""Unit tests for `03_guards/fast_verify.py` (Multi-Core Tiered Verification Runner)."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from tests._loader import REPO_ROOT, load_vesper_module

fast_verify = load_vesper_module("vesper_fast_verify", "03_guards/fast_verify.py")
doc_parity_gate_test = load_vesper_module("vesper_doc_parity_gate_test_helper", "tests/test_doc_parity_gate.py")

BANNED_NETWORK_IMPORTS = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser"})


def _seed_fast_verify_fixture(root: Path) -> None:
    doc_parity_gate_test._seed_minimal_valid_repo(root, ver="0.0.12")
    shutil.copy2(REPO_ROOT / "python" / "03_guards" / "doc_parity_lint.py", root / "python" / "03_guards" / "doc_parity_lint.py")
    shutil.copy2(REPO_ROOT / "python" / "03_guards" / "privacy_lint.py", root / "python" / "03_guards" / "privacy_lint.py")
    shutil.copy2(REPO_ROOT / "python" / "03_guards" / "fast_verify.py", root / "python" / "03_guards" / "fast_verify.py")
    (root / "python" / "03_guards" / "README.md").write_text(
        "# Guards\n- `activation_manager.py`\n- `doc_parity_lint.py`\n- `privacy_lint.py`\n- `fast_verify.py`\n",
        encoding="ascii",
    )
    # Recompute wheel count in fixture after adding privacy_lint.py (fast_verify.py is excluded too):
    # Update python/_vesper_build.py EXCLUDED_REL_PATHS and README wheel count (`15` files).
    b_txt = (root / "python" / "_vesper_build.py").read_text(encoding="ascii")
    b_txt = b_txt.replace(
        'EXCLUDED_REL_PATHS = frozenset({"03_guards/doc_parity_lint.py", "docs/diagram_manifest.json"})',
        'EXCLUDED_REL_PATHS = frozenset({"03_guards/doc_parity_lint.py", "03_guards/fast_verify.py", "docs/diagram_manifest.json"})',
    )
    (root / "python" / "_vesper_build.py").write_text(b_txt, encoding="ascii")
    for rname in ("README.md", "README.zh-CN.md"):
        rtxt = (root / rname).read_text(encoding="utf-8")
        (root / rname).write_text(rtxt.replace("`14`", "`15`", 1), encoding="utf-8")

    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "__init__.py").write_text("", encoding="ascii")


class TestFastVerifyRunner(unittest.TestCase):
    def test_01_pure_ascii_zero_network_and_tier0_sub_5s(self) -> None:
        for rel in ("python/03_guards/fast_verify.py", "tests/test_fast_verify_runner.py"):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")

        tree = ast.parse((REPO_ROOT / "python" / "03_guards" / "fast_verify.py").read_text(encoding="ascii"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".", 1)[0], BANNED_NETWORK_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".", 1)[0], BANNED_NETWORK_IMPORTS)

        with tempfile.TemporaryDirectory(prefix="vesper_fv_tier0_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            t0 = time.perf_counter()
            rep = fast_verify.run_verification(root=root, tier=0, no_rust=True)
            elapsed = time.perf_counter() - t0
            self.assertTrue(rep["ok"], msg=rep)
            self.assertLess(elapsed, 5.0, msg=f"Tier 0 exceeded 5s budget: {elapsed:.3f}s")

    def test_02_isolated_per_worker_tmpdir_and_serial_tail_partition(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_tmpiso_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            log_file = root / "tmpdir_records.jsonl"

            # Two parallel modules and one serial-tail module all write to the exact same
            # relative filename inside tempfile.gettempdir() without colliding.
            probe_body = (
                "import json, os, pathlib, tempfile, time, unittest\n"
                f"LOG_PATH = pathlib.Path({str(log_file)!r})\n"
                "class ProbeTest(unittest.TestCase):\n"
                "    def test_isolated_tmp(self):\n"
                "        tdir = pathlib.Path(tempfile.gettempdir()).resolve()\n"
                "        marker = tdir / 'shared_collision_name.sqlite'\n"
                "        self.assertFalse(marker.exists(), f'TMPDIR collision on {marker}')\n"
                "        marker.write_text(__name__, encoding='ascii')\n"
                "        time.sleep(0.05)\n"
                "        self.assertEqual(marker.read_text(encoding='ascii'), __name__)\n"
                "        with LOG_PATH.open('a', encoding='ascii') as fh:\n"
                "            fh.write(json.dumps({'mod': __name__, 'tmpdir': str(tdir), 'ts': time.time()}) + '\\n')\n"
            )
            (root / "tests" / "test_alpha.py").write_text(probe_body, encoding="ascii")
            (root / "tests" / "test_beta.py").write_text(probe_body, encoding="ascii")
            (root / "tests" / "test_redline_guard_perf.py").write_text(probe_body, encoding="ascii")

            rep = fast_verify.run_verification(root=root, tier=1, workers=4, no_rust=True)
            self.assertTrue(rep["ok"], msg=rep)

            records = [json.loads(line) for line in log_file.read_text(encoding="ascii").splitlines() if line.strip()]
            self.assertEqual(len(records), 3)
            tmpdirs = [r["tmpdir"] for r in records]
            self.assertEqual(len(set(tmpdirs)), 3, msg=f"Expected 3 distinct isolated TMPDIRs, got {tmpdirs}")
            for d in tmpdirs:
                self.assertFalse(os.path.exists(d), msg=f"Isolated worker TMPDIR not auto-cleaned: {d}")

            # Serial tail module must execute strictly after parallel modules.
            self.assertEqual(records[-1]["mod"], "tests.test_redline_guard_perf")

    def test_03_nonzero_exit_code_propagates_on_synthetic_test_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_fail_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            (root / "tests" / "test_synthetic_boom.py").write_text(
                "import unittest\n"
                "class BoomTest(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.fail('intentional synthetic failure')\n",
                encoding="ascii",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "03_guards" / "fast_verify.py"),
                    "--root",
                    str(root),
                    "--tier",
                    "1",
                    "--workers",
                    "2",
                    "--no-rust",
                    "--json",
                ],
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            py_step = next(s for s in payload["steps"] if s["name"] == "python_primary_tests")
            self.assertFalse(py_step["ok"])
            self.assertEqual(py_step["details"]["failed_modules"][0]["module"], "tests/test_synthetic_boom.py")

    def test_04_qa01_tier1_runs_doc_parity_gate_once_while_tier0_runs_standalone(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_qa01_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            trace_log = root / "doc_gate_trace.txt"
            (root / "tests" / "test_doc_parity_gate.py").write_text(
                "import pathlib, unittest\n"
                f"TRACE = pathlib.Path({str(trace_log)!r})\n"
                "class DocGateProbe(unittest.TestCase):\n"
                "    def test_once(self):\n"
                "        with TRACE.open('a', encoding='ascii') as fh:\n"
                "            fh.write('ran\\n')\n",
                encoding="ascii",
            )

            r0 = fast_verify.run_verification(root=root, tier=0, no_rust=True)
            self.assertTrue(r0["ok"], msg=r0)
            self.assertEqual(len(trace_log.read_text(encoding="ascii").splitlines()), 1)

            trace_log.unlink()
            r1 = fast_verify.run_verification(root=root, tier=1, workers=2, no_rust=True)
            self.assertTrue(r1["ok"], msg=r1)
            step_names = [s["name"] for s in r1["steps"]]
            self.assertNotIn("test_doc_parity_gate", step_names)
            self.assertEqual(len(trace_log.read_text(encoding="ascii").splitlines()), 1)

    def test_05_qa02_invalid_utf8_stderr_preserves_json_serial_tail_and_tmpdir_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_qa02_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            tail_trace = root / "tail_ran.txt"
            (root / "tests" / "test_bad_utf8.py").write_text(
                "import os, unittest\n"
                "class CrashUtf8Test(unittest.TestCase):\n"
                "    def test_raw_bytes(self):\n"
                "        os.write(2, b'\\xff\\xfe\\n')\n"
                "        os._exit(12)\n",
                encoding="ascii",
            )
            (root / "tests" / "test_e2e_vesper.py").write_text(
                "import pathlib, unittest\n"
                f"TAIL = pathlib.Path({str(tail_trace)!r})\n"
                "class TailProbeTest(unittest.TestCase):\n"
                "    def test_tail(self):\n"
                "        TAIL.write_text('ok', encoding='ascii')\n",
                encoding="ascii",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "03_guards" / "fast_verify.py"),
                    "--root",
                    str(root),
                    "--tier",
                    "1",
                    "--workers",
                    "2",
                    "--no-rust",
                    "--json",
                ],
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertTrue(tail_trace.is_file())
            py_step = next(s for s in payload["steps"] if s["name"] == "python_primary_tests")
            self.assertTrue(py_step["details"]["all_isolated_tmp_cleaned"])
            self.assertEqual(
                (py_step["details"]["failed_modules"][0]["module"], py_step["details"]["failed_modules"][0]["returncode"]),
                ("tests/test_bad_utf8.py", 12),
            )

    def _init_git_repo_and_commit(self, root: Path, message: str = "base") -> str:
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "VesperOS",
            "GIT_AUTHOR_EMAIL": "vesper@local",
            "GIT_COMMITTER_NAME": "VesperOS",
            "GIT_COMMITTER_EMAIL": "vesper@local",
        }
        subprocess.run(["git", "-C", str(root), "init", "-q"], env=git_env, check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], env=git_env, check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", message], env=git_env, check=True)
        sha = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        return sha

    def test_06_changed_since_docs_only_runs_tier0_plus_doc_parity_gate_sub_3s(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_inc_docs_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            doc_trace = root / "doc_trace.log"
            unrel_trace = root / "unrelated_trace.log"
            (root / ".gitignore").write_text("*.log\n", encoding="ascii")
            (root / "tests" / "test_doc_parity_gate.py").write_text(
                "import pathlib, unittest\n"
                f"TRACE = pathlib.Path({str(doc_trace)!r})\n"
                "class DocParityProbe(unittest.TestCase):\n"
                "    def test_doc(self):\n"
                "        with TRACE.open('a', encoding='ascii') as fh:\n"
                "            fh.write('doc\\n')\n",
                encoding="ascii",
            )
            (root / "tests" / "test_unrelated_heavy.py").write_text(
                "import pathlib, unittest\n"
                f"TRACE = pathlib.Path({str(unrel_trace)!r})\n"
                "class UnrelatedProbe(unittest.TestCase):\n"
                "    def test_heavy(self):\n"
                "        TRACE.write_text('ran', encoding='ascii')\n",
                encoding="ascii",
            )
            base_sha = self._init_git_repo_and_commit(root, "initial")

            # Modify README.md only (docs-only edit)
            r_txt = (root / "README.md").read_text(encoding="utf-8")
            (root / "README.md").write_text(r_txt + "\n<!-- fast verify docs probe -->\n", encoding="utf-8")

            t0 = time.perf_counter()
            rep = fast_verify.run_verification(
                root=root,
                tier=1,
                workers=2,
                no_rust=True,
                changed_since=base_sha,
            )
            elapsed = time.perf_counter() - t0
            self.assertTrue(rep["ok"], msg=rep)
            self.assertLess(elapsed, 3.0, msg=f"Docs-only incremental exceeded 3s: {elapsed:.3f}s")
            inc = rep["incremental"]
            self.assertTrue(inc["enabled"])
            self.assertEqual(inc["base_ref"], base_sha)
            self.assertEqual(inc["changed_files"], ["README.md"])
            self.assertEqual(inc["selected_modules"], ["tests/test_doc_parity_gate.py"])
            self.assertEqual(inc["skipped_modules_count"], 1)
            self.assertFalse(inc["scope_escalated"])
            self.assertFalse(unrel_trace.exists())
            self.assertEqual(len(doc_trace.read_text(encoding="ascii").splitlines()), 1)
            step_names = [s["name"] for s in rep["steps"]]
            self.assertNotIn("conformance_oracle", step_names)
            self.assertNotIn("test_doc_parity_gate", step_names)

    def test_07_changed_since_fast_verify_targets_runner_and_skips_40_plus_modules(self) -> None:
        # 1. Verify against live REPO_ROOT test inventory (60 modules)
        live_plan = fast_verify.resolve_incremental_plan(
            REPO_ROOT,
            ["python/03_guards/fast_verify.py"],
            base_ref="HEAD",
        )
        self.assertEqual(live_plan["selected_modules"], ["tests/test_fast_verify_runner.py"])
        self.assertGreaterEqual(live_plan["skipped_modules_count"], 40)
        self.assertFalse(live_plan["scope_escalated"])
        self.assertFalse(live_plan["run_cargo"])

        # 2. End-to-end --changed-since subprocess check on a git repo with 45 unrelated test modules
        with tempfile.TemporaryDirectory(prefix="vesper_fv_inc_mod_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            ran_log = root / "ran_modules.txt"
            (root / ".gitignore").write_text("ran_modules.txt\n", encoding="ascii")
            (root / "tests" / "test_fast_verify_runner.py").write_text(
                "import pathlib, unittest\n"
                "# references 03_guards/fast_verify.py\n"
                f"LOG = pathlib.Path({str(ran_log)!r})\n"
                "class RunnerTargetedProbe(unittest.TestCase):\n"
                "    def test_runner(self):\n"
                "        with LOG.open('a', encoding='ascii') as fh:\n"
                "            fh.write('test_fast_verify_runner\\n')\n",
                encoding="ascii",
            )
            for idx in range(45):
                (root / "tests" / f"test_unrelated_{idx:02d}.py").write_text(
                    "import pathlib, unittest\n"
                    f"LOG = pathlib.Path({str(ran_log)!r})\n"
                    f"class Unrelated{idx:02d}(unittest.TestCase):\n"
                    "    def test_noop(self):\n"
                    "        with LOG.open('a', encoding='ascii') as fh:\n"
                    f"            fh.write('unrelated_{idx:02d}\\n')\n",
                    encoding="ascii",
                )
            base_sha = self._init_git_repo_and_commit(root, "seed-46-modules")

            fv_path = root / "python" / "03_guards" / "fast_verify.py"
            fv_path.write_text(
                fv_path.read_text(encoding="ascii") + "\n# incremental probe comment\n",
                encoding="ascii",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "03_guards" / "fast_verify.py"),
                    "--root",
                    str(root),
                    "--changed-since",
                    base_sha,
                    "--no-rust",
                    "--json",
                ],
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"], msg=payload)
            inc = payload["incremental"]
            self.assertTrue(inc["enabled"])
            self.assertEqual(inc["selected_modules"], ["tests/test_fast_verify_runner.py"])
            self.assertGreaterEqual(inc["skipped_modules_count"], 40)
            self.assertFalse(inc["scope_escalated"])
            self.assertEqual(ran_log.read_text(encoding="ascii").splitlines(), ["test_fast_verify_runner"])

    def test_08_changed_since_vesper_py_auto_escalates_full_scope(self) -> None:
        for spine_path in (
            "python/vesper.py",
            "pyproject.toml",
            "python/_vesper_build.py",
            "python/01_contracts/envelope.schema.json",
            "crates/vesper-core/src/lib.rs",
            ".github/workflows/ci.yml",
        ):
            plan = fast_verify.resolve_incremental_plan(REPO_ROOT, [spine_path], base_ref="HEAD")
            self.assertTrue(plan["scope_escalated"], msg=spine_path)
            self.assertEqual(plan["skipped_modules_count"], 0, msg=spine_path)
            self.assertGreaterEqual(len(plan["selected_modules"]), 50, msg=spine_path)

        with tempfile.TemporaryDirectory(prefix="vesper_fv_inc_esc_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            (root / "tests" / "test_one.py").write_text(
                "import unittest\nclass T1(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="ascii",
            )
            (root / "tests" / "test_two.py").write_text(
                "import unittest\nclass T2(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="ascii",
            )
            base_sha = self._init_git_repo_and_commit(root, "base")
            v_py = root / "python" / "vesper.py"
            v_py.write_text(v_py.read_text(encoding="ascii") + "\n# spine change\n", encoding="ascii")

            rep = fast_verify.run_verification(
                root=root,
                tier=1,
                workers=2,
                no_rust=True,
                changed_since=base_sha,
            )
            self.assertTrue(rep["ok"], msg=rep)
            self.assertTrue(rep["incremental"]["scope_escalated"])
            self.assertEqual(rep["incremental"]["skipped_modules_count"], 0)
            self.assertEqual(
                sorted(rep["incremental"]["selected_modules"]),
                ["tests/test_one.py", "tests/test_two.py"],
            )

    def test_09_prebuilt_rust_bin_propagates_to_children_and_skips_cargo_rebuild(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_rust_bin_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            env_capture = root / "child_env.json"
            oracle_capture = root / "oracle_args.json"
            (root / ".gitignore").write_text("*.json\nstub_vesper\n", encoding="ascii")

            stub_bin = root / "stub_vesper"
            stub_bin.write_text("#!/bin/sh\necho 'vesper 0.0.12'\n", encoding="ascii")
            os.chmod(str(stub_bin), 0o755)

            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n[workspace.package]\nversion = "0.0.12"\n',
                encoding="ascii",
            )
            (root / "conformance").mkdir(exist_ok=True)
            (root / "conformance" / "run_oracle.py").write_text(
                "import json, os, pathlib, sys\n"
                f"OUT = pathlib.Path({str(oracle_capture)!r})\n"
                "OUT.write_text(json.dumps({'argv': sys.argv[1:], 'env': os.environ.get('VESPER_PREBUILT_RUST_BIN')}), encoding='ascii')\n"
                "print(json.dumps({'ok': True, 'total_passed': 153, 'total_vectors': 153}))\n",
                encoding="ascii",
            )
            (root / "tests" / "test_rust_env_probe.py").write_text(
                "import json, os, pathlib, unittest\n"
                f"OUT = pathlib.Path({str(env_capture)!r})\n"
                "class RustEnvProbe(unittest.TestCase):\n"
                "    def test_env(self):\n"
                "        OUT.write_text(json.dumps({'prebuilt': os.environ.get('VESPER_PREBUILT_RUST_BIN')}), encoding='ascii')\n",
                encoding="ascii",
            )
            # Update doc_parity fixture for Cargo.toml if needed, or remove Cargo.toml parity clash by keeping version 0.0.12
            base_sha = self._init_git_repo_and_commit(root, "seed-with-cargo")

            # Edit only test_rust_env_probe.py + conformance/run_oracle.py (no Rust files changed)
            probe_py = root / "tests" / "test_rust_env_probe.py"
            probe_py.write_text(probe_py.read_text(encoding="ascii") + "\n# touch\n", encoding="ascii")
            oracle_py = root / "conformance" / "run_oracle.py"
            oracle_py.write_text(oracle_py.read_text(encoding="ascii") + "\n# touch\n", encoding="ascii")

            # 1. Explicit --rust-bin CLI argument
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "03_guards" / "fast_verify.py"),
                    "--root",
                    str(root),
                    "--changed-since",
                    base_sha,
                    "--rust-bin",
                    str(stub_bin),
                    "--json",
                ],
                env={
                    **os.environ,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "VESPER_FAST_VERIFY_CACHE_DIR": "disabled",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"], msg=payload)
            step_names = [s["name"] for s in payload["steps"]]
            self.assertNotIn("rust_offline_test_and_build", step_names)
            self.assertIn("conformance_oracle", step_names)

            expected_abs = str(stub_bin.resolve())
            child_doc = json.loads(env_capture.read_text(encoding="ascii"))
            self.assertEqual(child_doc["prebuilt"], expected_abs)
            oracle_doc = json.loads(oracle_capture.read_text(encoding="ascii"))
            self.assertEqual(oracle_doc["env"], expected_abs)
            self.assertIn("--rust-bin", oracle_doc["argv"])
            self.assertIn(expected_abs, oracle_doc["argv"])

            # 2. VESPER_PREBUILT_RUST_BIN environment fallback (without --rust-bin flag)
            env_capture.unlink()
            oracle_capture.unlink()
            proc_env = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "03_guards" / "fast_verify.py"),
                    "--root",
                    str(root),
                    "--changed-since",
                    base_sha,
                    "--json",
                ],
                env={
                    **os.environ,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "VESPER_PREBUILT_RUST_BIN": str(stub_bin),
                    "VESPER_FAST_VERIFY_CACHE_DIR": "disabled",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_env.returncode, 0, msg=proc_env.stdout + proc_env.stderr)
            payload_env = json.loads(proc_env.stdout)
            self.assertTrue(payload_env["ok"], msg=payload_env)
            self.assertNotIn("rust_offline_test_and_build", [s["name"] for s in payload_env["steps"]])
            self.assertEqual(json.loads(env_capture.read_text(encoding="ascii"))["prebuilt"], expected_abs)
            self.assertEqual(json.loads(oracle_capture.read_text(encoding="ascii"))["env"], expected_abs)

            # 3. Verify Rust crate modification enables Cargo rebuild in resolve_incremental_plan
            rust_plan = fast_verify.resolve_incremental_plan(
                REPO_ROOT,
                ["crates/vesper-cli/src/main.rs"],
                base_ref="HEAD",
            )
            self.assertTrue(rust_plan["rust_changed"])
            self.assertTrue(rust_plan["run_cargo"])
            self.assertTrue(rust_plan["run_oracle"])

    def test_matching_rust_cache_reuses_root_manifest_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates").mkdir()
            manifest = root / "Cargo.toml"
            manifest.write_text('[workspace.package]\nversion = "0.0.16"\n', encoding="ascii")
            with patch.dict(os.environ, {"VESPER_FAST_VERIFY_CACHE_DIR": str(root / "cache")}):
                cached = fast_verify._rust_cache_binary_path(root)
                self.assertIsNotNone(cached)
                cached.parent.mkdir(parents=True)
                cached.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                cached.chmod(0o755)

                cases = (
                    (["Cargo.toml", "Cargo.lock"], False),
                    (["crates/vesper-cli/src/main.rs"], True),
                )
                for paths, should_build in cases:
                    with self.subTest(paths=paths), patch.object(
                        fast_verify, "collect_git_changed_files", return_value=("HEAD", paths),
                    ), patch.object(
                        fast_verify, "run_tier0", return_value=([], "0.0.16", 62),
                    ), patch.object(
                        fast_verify, "_find_offline_cargo", return_value=None,
                    ) as find_cargo:
                        report = fast_verify.run_verification(root, changed_since="HEAD")
                        self.assertTrue(report["ok"])
                        self.assertEqual(report["incremental"]["changed_files"], sorted(paths))
                        self.assertEqual(find_cargo.called, should_build)
                        if should_build:
                            find_cargo.reset_mock()
                            report = fast_verify.run_verification(
                                root, changed_since="HEAD", rust_bin=cached
                            )
                            self.assertTrue(report["ok"])
                            find_cargo.assert_not_called()

    def test_10_qa_planner_core_spine_doc_precedence_unmatched_code_and_no_rust_env_scrub(self) -> None:
        # 1. Core-spine paths matching *.md (e.g. python/01_contracts/*.md) must escalate instead of docs-only lane
        for spine_md in ("python/01_contracts/contract.md", "crates/vesper-core/README.md"):
            plan_md = fast_verify.resolve_incremental_plan(REPO_ROOT, [spine_md], base_ref="HEAD")
            self.assertTrue(plan_md["scope_escalated"], msg=spine_md)
            self.assertFalse(plan_md["docs_only"], msg=spine_md)
            self.assertEqual(plan_md["skipped_modules_count"], 0, msg=spine_md)

        # 2. Unmatched code file paired with a doc or test edit must still trigger test_e2e_vesper.py fallback
        unmatched_py = "unmapped_" + "orphan_helper.py"
        for paired_paths in (
            [unmatched_py, "README.md"],
            [unmatched_py, "tests/test_fast_verify_runner.py"],
        ):
            plan_unmatched = fast_verify.resolve_incremental_plan(REPO_ROOT, paired_paths, base_ref="HEAD")
            self.assertIn(
                "tests/test_e2e_vesper.py",
                plan_unmatched["selected_modules"],
                msg=f"Missing e2e fallback for {paired_paths}",
            )

        # 3. --no-rust (use_rust_bin=False) must scrub inherited VESPER_PREBUILT_RUST_BIN in _run_conformance_oracle
        with tempfile.TemporaryDirectory(prefix="vesper_fv_norust_env_") as tmp:
            root = Path(tmp)
            env_log = root / "oracle_env.json"
            (root / "conformance").mkdir()
            (root / "conformance" / "run_oracle.py").write_text(
                "import json, os, pathlib, sys\n"
                f"OUT = pathlib.Path({str(env_log)!r})\n"
                "OUT.write_text(json.dumps({'argv': sys.argv[1:], 'prebuilt': os.environ.get('VESPER_PREBUILT_RUST_BIN')}), encoding='ascii')\n"
                "print(json.dumps({'ok': True, 'total_passed': 153, 'total_vectors': 153}))\n",
                encoding="ascii",
            )
            stub_bin = root / "stub_vesper"
            stub_bin.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            os.chmod(str(stub_bin), 0o755)

            old_val = os.environ.get("VESPER_PREBUILT_RUST_BIN")
            os.environ["VESPER_PREBUILT_RUST_BIN"] = str(stub_bin)
            try:
                step = fast_verify._run_conformance_oracle(
                    root=root,
                    python_bin=sys.executable,
                    use_rust_bin=False,
                )
            finally:
                if old_val is None:
                    os.environ.pop("VESPER_PREBUILT_RUST_BIN", None)
                else:
                    os.environ["VESPER_PREBUILT_RUST_BIN"] = old_val

            self.assertTrue(step.ok, msg=step.details)
            self.assertFalse(step.details["strict_rust_differential"])
            logged = json.loads(env_log.read_text(encoding="ascii"))
            self.assertIsNone(logged["prebuilt"])
            self.assertNotIn("--rust-bin", logged["argv"])


if __name__ == "__main__":
    unittest.main()
