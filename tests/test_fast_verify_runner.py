"""Unit tests for `scripts/fast_verify.py` (Multi-Core Pure-Rust Tiered Verification Runner)."""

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

fast_verify = load_vesper_module("vesper_fast_verify", "scripts/fast_verify.py")
doc_parity_gate_test = load_vesper_module("vesper_doc_parity_gate_test_helper", "tests/test_doc_parity_gate.py")

BANNED_NETWORK_IMPORTS = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser"})


def _seed_fast_verify_fixture(root: Path) -> None:
    doc_parity_gate_test._seed_minimal_valid_repo(root, ver="0.0.18")
    shutil.copy2(REPO_ROOT / "scripts" / "doc_parity_lint.py", root / "scripts" / "doc_parity_lint.py")
    shutil.copy2(REPO_ROOT / "scripts" / "privacy_lint.py", root / "scripts" / "privacy_lint.py")
    shutil.copy2(REPO_ROOT / "scripts" / "fast_verify.py", root / "scripts" / "fast_verify.py")
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "__init__.py").write_text("", encoding="ascii")


class TestFastVerifyRunner(unittest.TestCase):
    def test_01_pure_ascii_zero_network_and_tier0_sub_5s(self) -> None:
        for rel in ("scripts/fast_verify.py", "tests/test_fast_verify_runner.py"):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")

        tree = ast.parse((REPO_ROOT / "scripts" / "fast_verify.py").read_text(encoding="ascii"))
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
            tier0_budget_s = 15.0 if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else 5.0
            self.assertLess(elapsed, tier0_budget_s, msg=f"Tier 0 exceeded {tier0_budget_s}s budget: {elapsed:.3f}s")

    def test_02_isolated_per_worker_tmpdir_and_serial_tail_partition(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fv_tmpiso_") as tmp:
            root = Path(tmp)
            _seed_fast_verify_fixture(root)
            log_file = root / "tmpdir_records.jsonl"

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
            (root / "tests" / "test_single_binary_lifecycle.py").write_text(probe_body, encoding="ascii")

            rep = fast_verify.run_verification(root=root, tier=1, workers=4, no_rust=True)
            self.assertTrue(rep["ok"], msg=rep)

            records = [json.loads(line) for line in log_file.read_text(encoding="ascii").splitlines() if line.strip()]
            self.assertEqual(len(records), 3)
            tmpdirs = [r["tmpdir"] for r in records]
            self.assertEqual(len(set(tmpdirs)), 3, msg=f"Expected 3 distinct isolated TMPDIRs, got {tmpdirs}")
            for d in tmpdirs:
                self.assertFalse(os.path.exists(d), msg=f"Isolated worker TMPDIR not auto-cleaned: {d}")
            self.assertEqual(records[-1]["mod"], "tests.test_single_binary_lifecycle")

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
                    str(REPO_ROOT / "scripts" / "fast_verify.py"),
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

    def test_04_tier1_runs_doc_parity_gate_once_while_tier0_runs_standalone(self) -> None:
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
        return subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def test_05_changed_since_docs_only_runs_tier0_plus_doc_parity_gate_sub_3s(self) -> None:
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
            inc_budget_s = 10.0 if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else 3.0
            self.assertLess(elapsed, inc_budget_s, msg=f"Docs-only incremental exceeded {inc_budget_s}s: {elapsed:.3f}s")
            inc = rep["incremental"]
            self.assertTrue(inc["enabled"])
            self.assertEqual(inc["changed_files"], ["README.md"])
            self.assertEqual(inc["selected_modules"], ["tests/test_doc_parity_gate.py"])
            self.assertEqual(inc["skipped_modules_count"], 1)
            self.assertFalse(inc["scope_escalated"])
            self.assertFalse(unrel_trace.exists())

    def test_06_changed_since_targeted_script_and_core_spine_escalation(self) -> None:
        live_plan = fast_verify.resolve_incremental_plan(
            REPO_ROOT,
            ["scripts/fast_verify.py"],
            base_ref="HEAD",
        )
        self.assertIn("tests/test_fast_verify_runner.py", live_plan["selected_modules"])
        self.assertGreaterEqual(live_plan["skipped_modules_count"], 7)
        self.assertFalse(live_plan["scope_escalated"])
        self.assertFalse(live_plan["run_cargo"])

        for spine_path in (
            "Cargo.toml",
            "scripts/install.sh",
            "crates/vesper-core/src/lib.rs",
            ".github/workflows/ci.yml",
        ):
            plan = fast_verify.resolve_incremental_plan(REPO_ROOT, [spine_path], base_ref="HEAD")
            self.assertTrue(plan["scope_escalated"], msg=spine_path)
            self.assertEqual(plan["skipped_modules_count"], 0, msg=spine_path)
            self.assertEqual(len(plan["selected_modules"]), 11, msg=spine_path)

    def test_07_prebuilt_rust_bin_propagation_cache_reuse_and_no_rust_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates").mkdir()
            manifest = root / "Cargo.toml"
            manifest.write_text('[workspace.package]\nversion = "0.0.18"\n', encoding="ascii")
            with patch.dict(os.environ, {"VESPER_FAST_VERIFY_CACHE_DIR": str(root / "cache")}):
                cached = fast_verify._rust_cache_binary_path(root)
                self.assertIsNotNone(cached)
                assert cached is not None
                cached.parent.mkdir(parents=True)
                cached.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                cached.chmod(0o755)

                cases = (
                    (["Cargo.toml", "Cargo.lock"], False),
                    (["crates/vesper/src/main.rs"], True),
                )
                for paths, should_build in cases:
                    with self.subTest(paths=paths), patch.object(
                        fast_verify, "collect_git_changed_files", return_value=("HEAD", paths),
                    ), patch.object(
                        fast_verify, "run_tier0", return_value=([], "0.0.18", 6),
                    ), patch.object(
                        fast_verify, "_find_offline_cargo", return_value=None,
                    ) as find_cargo:
                        report = fast_verify.run_verification(root, changed_since="HEAD")
                        self.assertTrue(report["ok"])
                        self.assertEqual(find_cargo.called, should_build)

        with tempfile.TemporaryDirectory(prefix="vesper_fv_norust_env_") as tmp:
            root = Path(tmp)
            env_log = root / "oracle_env.json"
            (root / "conformance").mkdir()
            (root / "conformance" / "run_oracle.py").write_text(
                "import json, os, pathlib, sys\n"
                f"OUT = pathlib.Path({str(env_log)!r})\n"
                "OUT.write_text(json.dumps({'argv': sys.argv[1:], 'prebuilt': os.environ.get('VESPER_PREBUILT_RUST_BIN')}), encoding='ascii')\n"
                "print(json.dumps({'ok': True, 'total_passed': 189, 'total_vectors': 189}))\n",
                encoding="ascii",
            )
            stub_bin = root / "stub_vesper"
            stub_bin.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            os.chmod(str(stub_bin), 0o755)

            with patch.dict(os.environ, {"VESPER_PREBUILT_RUST_BIN": str(stub_bin)}):
                step = fast_verify._run_conformance_oracle(
                    root=root,
                    python_bin=sys.executable,
                    use_rust_bin=False,
                )
            self.assertTrue(step.ok, msg=step.details)
            self.assertFalse(step.details["strict_rust_differential"])
            logged = json.loads(env_log.read_text(encoding="ascii"))
            self.assertIsNone(logged["prebuilt"])
            self.assertNotIn("--rust-bin", logged["argv"])


if __name__ == "__main__":
    unittest.main()
