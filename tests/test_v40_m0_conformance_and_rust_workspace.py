"""M0 regression gate for VesperOS 0.0.x re-baseline:
- Archived 10 v1.x experimental modules in `contrib/labs/` (with `07_context/` intact at 1,476 LOC);
- 5 pure-ASCII cross-language black-box conformance vector suites (`>= 132` vectors) + `run_oracle.py`;
- Zero-network Rust `0.0.10` Cargo workspace (`Cargo.toml`, `deny.toml`, 5 crates, 0 banned network crates).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

ARCHIVED_LAB_MODULES = (
    "brain_db.py",
    "compiler_6op.py",
    "event_kernel.py",
    "cockpit_ui.py",
    "decision_card.py",
    "intent_compiler.py",
    "jit_crystallizer.py",
    "knowledge_graph.py",
    "nightwatch_racer.py",
    "tournament_arena.py",
)

OLD_ACTIVE_LOCATIONS = (
    "02_kernel/brain_db.py",
    "02_kernel/compiler_6op.py",
    "02_kernel/event_kernel.py",
    "04_cockpit/cockpit_ui.py",
    "04_cockpit/decision_card.py",
    "04_cockpit/intent_compiler.py",
    "05_engines/jit_crystallizer.py",
    "05_engines/knowledge_graph.py",
    "05_engines/nightwatch_racer.py",
    "05_engines/tournament_arena.py",
)

EXPECTED_SUITE_MINIMA = {
    "hook_guard_vectors.json": 60,
    "pager_exec_vectors.json": 20,
    "policy_ir_vectors.json": 25,
    "cockpit_http_vectors.json": 15,
    "ablate_scoring_vectors.json": 12,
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


def _resolve_cargo_bin() -> str | None:
    home_cargo = Path.home() / ".cargo" / "bin" / "cargo"
    if home_cargo.is_file():
        return str(home_cargo)
    return shutil.which("cargo")


class TestV40M0ConformanceAndRustWorkspace(unittest.TestCase):
    def test_01_archived_labs_and_intact_context_core(self) -> None:
        for old_rel in OLD_ACTIVE_LOCATIONS:
            self.assertFalse((REPO_ROOT / old_rel).exists(), msg=f"Archived module still in active tree: {old_rel}")

        labs_dir = REPO_ROOT / "contrib" / "labs"
        for mod_name in ARCHIVED_LAB_MODULES:
            self.assertTrue((labs_dir / mod_name).is_file(), msg=f"Missing archived lab module: {mod_name}")

        readme_raw = (labs_dir / "README.md").read_bytes()
        self.assertEqual([b for b in readme_raw if b >= 128], [], msg="Non-ASCII bytes in contrib/labs/README.md")

        ctx_loc = sum(len(p.read_bytes().splitlines()) for p in sorted((REPO_ROOT / "07_context").glob("*.py")))
        self.assertEqual(ctx_loc, 1476)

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

        self.assertGreaterEqual(total_vectors, 132)

        oracle_raw = (conf_dir / "run_oracle.py").read_bytes()
        self.assertEqual([b for b in oracle_raw if b >= 128], [], msg="Non-ASCII byte in conformance/run_oracle.py")

        oracle_mod = load_vesper_module("vesper_conformance_run_oracle", "conformance/run_oracle.py")
        report = oracle_mod.run_all_suites()
        self.assertTrue(report["ok"], msg=f"Conformance oracle failures: {report['failures']}")
        self.assertEqual(report["total_passed"], total_vectors)

    def test_03_rust_workspace_zero_network_and_pure_ascii(self) -> None:
        cargo_toml = (REPO_ROOT / "Cargo.toml").read_bytes()
        deny_toml = (REPO_ROOT / "deny.toml").read_bytes()
        self.assertEqual([b for b in cargo_toml if b >= 128], [], msg="Non-ASCII in Cargo.toml")
        self.assertEqual([b for b in deny_toml if b >= 128], [], msg="Non-ASCII in deny.toml")

        cargo_txt = cargo_toml.decode("ascii")
        self.assertIn('version = "0.0.10"', cargo_txt)
        self.assertIn('license = "Apache-2.0"', cargo_txt)
        self.assertIn("lto = true", cargo_txt)
        self.assertIn("codegen-units = 1", cargo_txt)
        self.assertIn("strip = true", cargo_txt)
        # Ensure no active `panic = "abort"` setting disables catch_unwind in hooks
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

        cargo_bin = _resolve_cargo_bin()
        if cargo_bin is not None and (Path.home() / ".cargo" / "registry" / "cache").is_dir():
            tmp_target = Path(tempfile.mkdtemp(prefix="vesper_cargo_meta_"))
            try:
                env = {**os.environ, "CARGO_TARGET_DIR": str(tmp_target)}
                rustc_bin = str(Path(cargo_bin).with_name("rustc"))
                host_triple = None
                if Path(rustc_bin).is_file():
                    vv = subprocess.run([rustc_bin, "-vV"], capture_output=True, text=True, check=False)
                    for ln in vv.stdout.splitlines():
                        if ln.startswith("host:"):
                            host_triple = ln.split(":", 1)[1].strip()
                            break
                meta_cmd = [cargo_bin, "metadata", "--offline", "--format-version", "1"]
                if host_triple:
                    meta_cmd.extend(["--filter-platform", host_triple])
                meta_proc = subprocess.run(
                    meta_cmd,
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(meta_proc.returncode, 0, msg=meta_proc.stderr)
                meta = json.loads(meta_proc.stdout)
                resolved_names = {pkg["name"] for pkg in meta["packages"]}
                self.assertEqual(resolved_names.intersection(BANNED_NETWORK_CRATES), set())
                self.assertTrue(
                    {"vesper-core", "vesper-guard", "vesper-ctx", "vesper-hud", "vesper"}.issubset(resolved_names)
                )
            finally:
                shutil.rmtree(tmp_target, ignore_errors=True)

    def test_04_full_repo_0_0_10_version_parity(self) -> None:
        vesper_mod = load_vesper_module("vesper_v40_root", "vesper.py")
        handlers_mod = load_vesper_module("vesper_v40_handlers", "02_kernel/_cli_handlers.py")
        build_mod = load_vesper_module("vesper_v40_build", "_vesper_build.py")
        act_mod = load_vesper_module("vesper_v40_act", "03_guards/activation_manager.py")
        cockpit_mod = load_vesper_module("vesper_v40_cockpit", "04_cockpit/cockpit_server.py")

        for mod_name, actual in (
            ("vesper.py", vesper_mod.__version__),
            ("02_kernel/_cli_handlers.py", handlers_mod.__version__),
            ("_vesper_build.py", build_mod.VERSION),
            ("03_guards/activation_manager.py", act_mod.VESPER_VERSION),
            ("04_cockpit/cockpit_server.py", cockpit_mod.VESPER_VERSION),
        ):
            self.assertEqual(actual, "0.0.10", msg=f"{mod_name} version {actual!r} != '0.0.10'")

        self.assertIn('version = "0.0.10"', (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn('version = "0.0.10"', (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertIn("v0.0.10", (REPO_ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("v0.0.10", (REPO_ROOT / "README.zh-CN.md").read_text(encoding="utf-8"))
        self.assertIn("## [0.0.10]", (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
