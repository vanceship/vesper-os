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

from tests._loader import REPO_ROOT, load_vesper_module

fast_verify = load_vesper_module("vesper_fast_verify", "03_guards/fast_verify.py")
doc_parity_gate_test = load_vesper_module("vesper_doc_parity_gate_test_helper", "tests/test_doc_parity_gate.py")

BANNED_NETWORK_IMPORTS = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser"})


def _seed_fast_verify_fixture(root: Path) -> None:
    doc_parity_gate_test._seed_minimal_valid_repo(root, ver="0.0.12")
    shutil.copy2(REPO_ROOT / "03_guards" / "doc_parity_lint.py", root / "03_guards" / "doc_parity_lint.py")
    shutil.copy2(REPO_ROOT / "03_guards" / "privacy_lint.py", root / "03_guards" / "privacy_lint.py")
    shutil.copy2(REPO_ROOT / "03_guards" / "fast_verify.py", root / "03_guards" / "fast_verify.py")
    (root / "03_guards" / "README.md").write_text(
        "# Guards\n- `activation_manager.py`\n- `doc_parity_lint.py`\n- `privacy_lint.py`\n- `fast_verify.py`\n",
        encoding="ascii",
    )
    # Recompute wheel count in fixture after adding privacy_lint.py (fast_verify.py is excluded too):
    # Update _vesper_build.py EXCLUDED_REL_PATHS and README wheel count (`15` files).
    b_txt = (root / "_vesper_build.py").read_text(encoding="ascii")
    b_txt = b_txt.replace(
        'EXCLUDED_REL_PATHS = frozenset({"03_guards/doc_parity_lint.py", "docs/diagram_manifest.json"})',
        'EXCLUDED_REL_PATHS = frozenset({"03_guards/doc_parity_lint.py", "03_guards/fast_verify.py", "docs/diagram_manifest.json"})',
    )
    (root / "_vesper_build.py").write_text(b_txt, encoding="ascii")
    for rname in ("README.md", "README.zh-CN.md"):
        rtxt = (root / rname).read_text(encoding="utf-8")
        (root / rname).write_text(rtxt.replace("`14`", "`15`", 1), encoding="utf-8")

    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "__init__.py").write_text("", encoding="ascii")


class TestFastVerifyRunner(unittest.TestCase):
    def test_01_pure_ascii_zero_network_and_tier0_sub_5s(self) -> None:
        for rel in ("03_guards/fast_verify.py", "tests/test_fast_verify_runner.py"):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")

        tree = ast.parse((REPO_ROOT / "03_guards" / "fast_verify.py").read_text(encoding="ascii"))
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
                    str(REPO_ROOT / "03_guards" / "fast_verify.py"),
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
                    str(REPO_ROOT / "03_guards" / "fast_verify.py"),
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


if __name__ == "__main__":
    unittest.main()
