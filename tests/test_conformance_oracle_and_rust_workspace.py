"""Regression gate for VesperOS Pure-Rust Single-Engine workspace & 189+ strict conformance oracle:
- Zero retired `python/`, `contrib/`, or `pyproject.toml` directories/manifests in the repository;
- 7 pure-ASCII black-box conformance vector suites (`189` strict vectors) + `conformance/run_oracle.py`;
- Zero-network Rust Cargo workspace (`Cargo.toml`, `deny.toml`, 5 crates, 0 banned network crates);
- Pure-stdlib `scripts/` dev/CI/diagram tools (`0` banned network stdlib imports, `100%` pure ASCII);
- Full SemVer parity across `Cargo.toml`, `Cargo.lock`, `scripts/install.sh`, `README.md`, `README.zh-CN.md`, and `CHANGELOG.md`.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

EXPECTED_SUITE_MINIMA = {
    "hook_guard_vectors.json": 68,
    "pager_exec_vectors.json": 30,
    "policy_ir_vectors.json": 32,
    "cockpit_http_vectors.json": 17,
    "ablate_scoring_vectors.json": 14,
    "vtx_vectors.json": 12,
    "lifecycle_vectors.json": 16,
}

BANNED_NETWORK_CRATES = frozenset(
    {
        "reqwest",
        "ureq",
        "hyper",
        "tokio",
        "axum",
        "curl",
        "attohttpc",
        "isahc",
        "rustls",
        "openssl",
        "openssl-sys",
    }
)

BANNED_NETWORK_STDLIB_IMPORTS = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser"})


def _active_repo_version() -> str:
    cargo_txt = (REPO_ROOT / "Cargo.toml").read_text(encoding="ascii")
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_txt, re.M)
    if not m:
        raise AssertionError("Unable to parse workspace version from Cargo.toml")
    return m.group(1)


class TestPureRustWorkspaceAndConformanceOracle(unittest.TestCase):
    _SHARED_RUST_BIN: Path | None = None
    _SHARED_TARGET_TMP: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        if env_bin:
            cand = Path(env_bin).expanduser()
            if cand.is_file() and os.access(str(cand), os.X_OK):
                cls._SHARED_RUST_BIN = cand.resolve()
                return
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        if prebuilt.is_file() and os.access(str(prebuilt), os.X_OK):
            cls._SHARED_RUST_BIN = prebuilt.resolve()
            return
        cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
        if not cargo_bin.is_file():
            found = shutil.which("cargo")
            if not found:
                return
            cargo_bin = Path(found)
        cls._SHARED_TARGET_TMP = tempfile.TemporaryDirectory(prefix="vesper_conf_ws_target_")
        tpath = Path(cls._SHARED_TARGET_TMP.name)
        bproc = subprocess.run(
            [str(cargo_bin), "build", "--release", "--offline", "--bin", "vesper"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
            capture_output=True,
            text=True,
            check=False,
        )
        if bproc.returncode == 0:
            cls._SHARED_RUST_BIN = (tpath / "release" / "vesper").resolve()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._SHARED_TARGET_TMP is not None:
            cls._SHARED_TARGET_TMP.cleanup()
            cls._SHARED_TARGET_TMP = None

    def test_01_retired_python_runtime_absent_and_scripts_pure_ascii_zero_network(self) -> None:
        for retired in ("python", "contrib", "pyproject.toml", "setup.py", "setup.cfg", "vesper.py", "_vesper_build.py"):
            self.assertFalse((REPO_ROOT / retired).exists(), msg=f"Retired Python path still present: {retired}")

        expected_scripts = (
            "scripts/install.sh",
            "scripts/package_release.py",
            "scripts/privacy_lint.py",
            "scripts/doc_parity_lint.py",
            "scripts/fast_verify.py",
            "scripts/render_visual_png.py",
        )
        for rel in expected_scripts:
            fpath = REPO_ROOT / rel
            self.assertTrue(fpath.is_file(), msg=f"Missing required script: {rel}")
            raw = fpath.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")
            if fpath.suffix == ".py":
                tree = ast.parse(raw.decode("ascii"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".", 1)[0], BANNED_NETWORK_STDLIB_IMPORTS, msg=rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".", 1)[0], BANNED_NETWORK_STDLIB_IMPORTS, msg=rel)

    def test_02_conformance_suites_pure_ascii_and_oracle_100_percent(self) -> None:
        conf_dir = REPO_ROOT / "conformance"
        total_vectors = 0
        for fname, min_count in EXPECTED_SUITE_MINIMA.items():
            fpath = conf_dir / fname
            self.assertTrue(fpath.is_file(), msg=f"Missing conformance suite: {fname}")
            raw = fpath.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {fname}")
            doc = json.loads(raw.decode("ascii"))
            count = len(doc["vectors"])
            self.assertGreaterEqual(count, min_count, msg=f"{fname} has {count} < {min_count} vectors")
            total_vectors += count

        self.assertGreaterEqual(total_vectors, 189)

        oracle_raw = (conf_dir / "run_oracle.py").read_bytes()
        self.assertEqual([b for b in oracle_raw if b >= 128], [], msg="Non-ASCII byte in conformance/run_oracle.py")

        if self._SHARED_RUST_BIN is None:
            raise unittest.SkipTest("Compiled Rust binary unavailable for live oracle execution")
        oracle_mod = load_vesper_module("vesper_conformance_run_oracle", "conformance/run_oracle.py")
        report = oracle_mod.run_all_suites(rust_bin=self._SHARED_RUST_BIN)
        self.assertTrue(report["ok"], msg=f"Conformance oracle failures: {report['failures']}")
        self.assertEqual(report["total_passed"], total_vectors)

    def test_03_rust_workspace_zero_network_and_pure_ascii(self) -> None:
        ver = _active_repo_version()
        cargo_toml = (REPO_ROOT / "Cargo.toml").read_bytes()
        deny_toml = (REPO_ROOT / "deny.toml").read_bytes()
        self.assertEqual([b for b in cargo_toml if b >= 128], [], msg="Non-ASCII in Cargo.toml")
        self.assertEqual([b for b in deny_toml if b >= 128], [], msg="Non-ASCII in deny.toml")

        cargo_txt = cargo_toml.decode("ascii")
        self.assertIn(f'version = "{ver}"', cargo_txt)
        self.assertIn('license = "Apache-2.0"', cargo_txt)
        self.assertIn("lto = true", cargo_txt)
        self.assertIn("codegen-units = 1", cargo_txt)
        self.assertIn("strip = true", cargo_txt)
        active_lines = [ln.strip() for ln in cargo_txt.splitlines() if not ln.strip().startswith("#")]
        self.assertFalse(any('panic = "abort"' in ln for ln in active_lines))

        deny_txt = deny_toml.decode("ascii")
        for banned in ("reqwest", "ureq", "hyper", "tokio", "axum", "curl", "attohttpc", "isahc", "rustls", "openssl"):
            self.assertIn(f'name = "{banned}"', deny_txt)

        crates_dir = REPO_ROOT / "crates"
        for crate_name in ("vesper-core", "vesper-guard", "vesper-ctx", "vesper-hud", "vesper"):
            self.assertTrue((crates_dir / crate_name / "Cargo.toml").is_file(), msg=crate_name)
        rs_files = sorted(crates_dir.rglob("*.rs"))
        self.assertGreaterEqual(len(rs_files), 8)
        for rs in rs_files:
            raw = rs.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rs}")

        lock = (REPO_ROOT / "Cargo.lock").read_text(encoding="ascii")
        names = set(re.findall(r'^name = "([^"]+)"$', lock, re.M))
        self.assertFalse(names.intersection(BANNED_NETWORK_CRATES))
        self.assertTrue(
            {"vesper-core", "vesper-guard", "vesper-ctx", "vesper-hud", "vesper"}.issubset(names)
        )

    def test_04_full_repo_active_version_parity(self) -> None:
        ver = _active_repo_version()
        self.assertIn(f'DEFAULT_VERSION="v{ver}"', (REPO_ROOT / "scripts" / "install.sh").read_text(encoding="ascii"))
        self.assertIn(f"v{ver}", (REPO_ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn(f"v{ver}", (REPO_ROOT / "README.zh-CN.md").read_text(encoding="utf-8"))
        self.assertIn(f"## [{ver}]", (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
