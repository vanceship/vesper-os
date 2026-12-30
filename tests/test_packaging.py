"""Tests for pure-stdlib PEP 517 + PEP 660 packaging (`pyproject.toml` & `_vesper_build.py`)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

from tests._loader import REPO_ROOT


def _load_build_backend():
    spec = importlib.util.spec_from_file_location("vesper_build_backend", str(REPO_ROOT / "_vesper_build.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStdlibPackaging(unittest.TestCase):
    def test_pyproject_toml_zero_dependency_declarations(self) -> None:
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("requires = []", pyproject)
        self.assertIn('build-backend = "_vesper_build"', pyproject)
        self.assertIn('backend-path = ["."]', pyproject)
        self.assertIn('name = "vesper-os"', pyproject)
        self.assertIn('version = "1.3.1"', pyproject)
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
                self.assertIn("vesper_os/03_guards/privacy_lint.py", names)
                self.assertIn("vesper_os/02_kernel/event_kernel.py", names)

                # All packaged files outside dist-info must stay isolated under vesper_os/ and bounded
                pkg_files = [n for n in names if not n.startswith(f"{backend.DIST_INFO_DIR}/")]
                self.assertTrue(all(n.startswith("vesper_os/") for n in pkg_files))
                self.assertLess(len(pkg_files), 60)

                # Must exclude tests/, docs/, .git/, __pycache__/, *.pyc
                for n in names:
                    self.assertFalse(n.startswith("vesper_os/tests/"), msg=n)
                    self.assertFalse(n.startswith("vesper_os/docs/"), msg=n)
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


if __name__ == "__main__":
    unittest.main()
