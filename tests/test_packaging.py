"""Tests for pure-stdlib PEP 517 + PEP 660 packaging (`pyproject.toml` & `_vesper_build.py`)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile

from tests._loader import REPO_ROOT


def _load_build_backend():
    spec = importlib.util.spec_from_file_location("vesper_build_backend", str(REPO_ROOT / "python" / "_vesper_build.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStdlibPackaging(unittest.TestCase):
    def test_pyproject_toml_zero_dependency_declarations(self) -> None:
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("requires = []", pyproject)
        self.assertIn('build-backend = "_vesper_build"', pyproject)
        self.assertIn('backend-path = ["python"]', pyproject)
        self.assertIn('name = "vesper-os"', pyproject)
        self.assertIn('version = "0.0.15"', pyproject)
        self.assertIn("dependencies = []", pyproject)
        self.assertIn('vesper = "vesper_os.vesper:main"', pyproject)

    def test_build_wheel_contents_isolation_and_record_hashes(self) -> None:
        backend = _load_build_backend()
        self.assertEqual(backend.get_requires_for_build_wheel(), [])
        self.assertEqual(backend.get_requires_for_build_editable(), [])

        with tempfile.TemporaryDirectory(prefix="vesper_whl_test_") as tmp:
            whl_name = backend.build_wheel(tmp)
            whl_path = Path(tmp) / whl_name
            self.assertTrue(whl_path.is_file())

            with zipfile.ZipFile(whl_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("vesper_os/__init__.py", names)
                self.assertIn("vesper_os/vesper.py", names)
                self.assertIn("vesper_os/00_constitution/redlines.json", names)
                self.assertIn("vesper_os/03_guards/redline_guard.py", names)
                self.assertIn("vesper_os/03_guards/_redline_ast.py", names)
                self.assertIn("vesper_os/03_guards/_redline_crypto.py", names)
                self.assertIn("vesper_os/03_guards/_redline_g3.py", names)
                self.assertIn("vesper_os/03_guards/_redline_policy.py", names)
                self.assertIn("vesper_os/03_guards/_redline_prompt_budget.py", names)
                self.assertIn("vesper_os/03_guards/activation_manager.py", names)
                self.assertIn("vesper_os/03_guards/shim_generator.py", names)
                self.assertIn("vesper_os/03_guards/privacy_lint.py", names)
                self.assertIn("vesper_os/03_guards/evolution_guard.py", names)
                self.assertNotIn("vesper_os/02_kernel/event_kernel.py", names)
                self.assertNotIn("vesper_os/05_engines/jit_crystallizer.py", names)
                self.assertNotIn("vesper_os/05_engines/tournament_arena.py", names)
                self.assertFalse(any(n.startswith("vesper_os/contrib/") for n in names))
                self.assertFalse(any(n.startswith("vesper_os/crates/") for n in names))
                self.assertFalse(any(n.startswith("vesper_os/conformance/") for n in names))
                self.assertIn("vesper_os/05_engines/rule_crystallizer.py", names)
                self.assertIn("vesper_os/05_engines/_rule_lexicon.py", names)
                self.assertIn("vesper_os/05_engines/mutation_tester.py", names)
                self.assertIn("vesper_os/01_contracts/jit_receipt.schema.json", names)
                self.assertIn("vesper_os/01_contracts/council.schema.json", names)
                self.assertIn("vesper_os/01_contracts/protected_paths.schema.json", names)
                self.assertIn("vesper_os/01_contracts/rule_ledger.schema.json", names)
                self.assertIn("vesper_os/06_playbooks/prompt_to_code_extraction.md", names)
                self.assertIn("vesper_os/07_context/__init__.py", names)
                self.assertIn("vesper_os/07_context/context_xray.py", names)
                self.assertIn("vesper_os/07_context/memory_slimmer.py", names)

                # All packaged files outside dist-info must stay isolated under vesper_os/ and bounded
                pkg_files = [n for n in names if not n.startswith(f"{backend.DIST_INFO_DIR}/")]
                self.assertTrue(all(n.startswith("vesper_os/") for n in pkg_files))
                self.assertLess(len(pkg_files), 80)

                # Include the release docs and v1.8.0 artifacts byte-exact, keeping unrelated docs assets out.
                for rel in (
                    "README.zh-CN.md",
                    "CHANGELOG.md",
                    "docs/HOOK_PROTOCOL.md",
                ):
                    self.assertEqual(zf.read(f"vesper_os/{rel}"), (REPO_ROOT / rel).read_bytes())
                for py_rel in (
                    "03_guards/_redline_g3.py",
                    "03_guards/_redline_prompt_budget.py",
                    "03_guards/activation_manager.py",
                    "03_guards/shim_generator.py",
                    "05_engines/rule_crystallizer.py",
                    "05_engines/_rule_lexicon.py",
                    "05_engines/mutation_tester.py",
                    "01_contracts/rule_ledger.schema.json",
                    "06_playbooks/prompt_to_code_extraction.md",
                ):
                    self.assertEqual(zf.read(f"vesper_os/{py_rel}"), (REPO_ROOT / "python" / py_rel).read_bytes())
                self.assertEqual(
                    {n for n in names if n.startswith("vesper_os/docs/")},
                    {"vesper_os/docs/HOOK_PROTOCOL.md"},
                )
                for n in names:
                    self.assertFalse(n.startswith("vesper_os/tests/"), msg=n)
                    self.assertNotIn("__pycache__", n)
                    self.assertFalse(n.endswith(".pyc"))

                # Validate entry_points.txt and RECORD SHA-256 hashes
                ep = zf.read(f"{backend.DIST_INFO_DIR}/entry_points.txt").decode("utf-8")
                self.assertIn("vesper = vesper_os.vesper:main", ep)

                record_lines = zf.read(f"{backend.DIST_INFO_DIR}/RECORD").decode("utf-8").strip().splitlines()
                self.assertGreater(len(record_lines), 10)
                for line in record_lines:
                    arcname, hash_spec, size_str = line.split(",")
                    if arcname.endswith("/RECORD"):
                        self.assertEqual(hash_spec, "")
                        self.assertEqual(size_str, "")
                        continue
                    data = zf.read(arcname)
                    expected_b64 = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
                    self.assertEqual(hash_spec, f"sha256={expected_b64}")
                    self.assertEqual(int(size_str), len(data))

    def test_build_editable_produces_shim_without_source_egg_info(self) -> None:
        backend = _load_build_backend()
        with tempfile.TemporaryDirectory(prefix="vesper_edit_whl_test_") as tmp:
            whl_name = backend.build_editable(tmp)
            whl_path = Path(tmp) / whl_name
            self.assertTrue(whl_path.is_file())
            with zipfile.ZipFile(whl_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("vesper_os/__init__.py", names)
                self.assertIn("vesper_os/vesper.py", names)
                self.assertIn(f"{backend.DIST_INFO_DIR}/RECORD", names)
                # Editable shim must NOT duplicate 03_guards inside site-packages
                self.assertNotIn("vesper_os/03_guards/redline_guard.py", names)

        # Zero .egg-info in repository root
        egg_infos = list(REPO_ROOT.glob("*.egg-info"))
        self.assertEqual(egg_infos, [])

    def test_isolated_venv_wheel_install_and_doctor(self) -> None:
        backend = _load_build_backend()
        with tempfile.TemporaryDirectory(prefix="vesper_venv_gate5_") as tmp:
            tmp_path = Path(tmp).resolve()
            whl_dir = tmp_path / "wheelhouse"
            whl_dir.mkdir()
            whl_name = backend.build_wheel(str(whl_dir))
            whl_path = whl_dir / whl_name
            self.assertTrue(whl_path.is_file())

            venv_dir = tmp_path / "venv"
            venv.create(str(venv_dir), with_pip=True)
            bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
            py_bin = bin_dir / ("python.exe" if os.name == "nt" else "python")
            vesper_bin = bin_dir / ("vesper.exe" if os.name == "nt" else "vesper")

            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            install_proc = subprocess.run(
                [
                    str(py_bin),
                    "-B",
                    "-m",
                    "pip",
                    "install",
                    "--no-build-isolation",
                    "--no-deps",
                    "--no-compile",
                    str(whl_path),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(
                install_proc.returncode,
                0,
                msg=f"pip install failed: {install_proc.stdout}\n{install_proc.stderr}",
            )
            self.assertTrue(vesper_bin.is_file())

            ver_proc = subprocess.run(
                [str(vesper_bin), "--version"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(ver_proc.returncode, 0, msg=ver_proc.stderr)
            self.assertEqual(ver_proc.stdout.strip(), "vesper 0.0.15")

            doc_proc = subprocess.run(
                [str(vesper_bin), "doctor", "--json"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(
                doc_proc.returncode,
                0,
                msg=f"installed vesper doctor failed: {doc_proc.stdout}\n{doc_proc.stderr}",
            )
            doc = json.loads(doc_proc.stdout)
            self.assertTrue(doc["ok"], msg=doc)
            self.assertEqual(doc["version"], "0.0.15")
            scanned = doc["checks"]["privacy_lint"]["scanned_files"]
            self.assertEqual(scanned, 61)
            self.assertGreaterEqual(scanned, 10)
            self.assertLess(scanned, 80)
            for check_key in ("redline_guard", "constitution_compiler", "evolution_guard", "undo_tombstone"):
                self.assertTrue(doc["checks"][check_key]["ok"], msg=doc["checks"][check_key])

            shim_proc = subprocess.run(
                [str(vesper_bin), "install-shims", "rm", "--dry-run", "--json"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(shim_proc.returncode, 0, msg=shim_proc.stderr)
            shim_data = json.loads(shim_proc.stdout)
            self.assertTrue(shim_data["ok"] and shim_data["dry_run"])

            rules_proc = subprocess.run(
                [str(vesper_bin), "rules", "--help"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(rules_proc.returncode, 0, msg=rules_proc.stderr)

            scan_proc = subprocess.run(
                [str(vesper_bin), "rules", "scan", str(REPO_ROOT / "README.md"), "--json"],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(scan_proc.returncode, 0, msg=scan_proc.stderr)
            scan_data = json.loads(scan_proc.stdout)
            self.assertTrue(scan_data["ok"])
            self.assertGreater(scan_data["total_prompt_bytes"], 0)

        # Verify zero build/dist/*.egg-info residue in repository root
        for artifact_dir in ("build", "dist"):
            self.assertFalse((REPO_ROOT / artifact_dir).exists())
        self.assertEqual(list(REPO_ROOT.glob("*.egg-info")), [])


if __name__ == "__main__":
    unittest.main()
