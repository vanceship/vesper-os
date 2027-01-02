"""Unit and adversarial regression tests for `scripts/doc_parity_lint.py`."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from tests._loader import REPO_ROOT, load_vesper_module

doc_parity_lint = load_vesper_module("vesper_doc_parity_lint", "scripts/doc_parity_lint.py")

BANNED_NETWORK_IMPORTS = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser"})


def _active_repo_version() -> str:
    cargo_txt = (REPO_ROOT / "Cargo.toml").read_text(encoding="ascii")
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_txt, re.M)
    if not m:
        raise AssertionError("Unable to parse version from Cargo.toml")
    return m.group(1)


def _make_tiny_png(width: int, height: int) -> bytes:
    def _chunk(tag: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload))
            + tag
            + payload
            + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _seed_minimal_valid_repo(root: Path, ver: str = "0.0.18") -> None:
    """Create a self-consistent minimal Pure-Rust repository tree passing all parity checks."""
    for d in (
        "crates/vesper/src",
        "conformance",
        "docs",
        "scripts",
        ".github/workflows",
    ):
        (root / d).mkdir(parents=True, exist_ok=True)

    (root / "Cargo.toml").write_text(
        f'[workspace.package]\nversion = "{ver}"\n'
        'description = "Local Layer 2.5 pure-Rust safety customs and VTX transactions"\n',
        encoding="ascii",
    )
    (root / "crates" / "vesper" / "Cargo.toml").write_text(
        '[package]\nname = "vesper"\nversion.workspace = true\n',
        encoding="ascii",
    )
    (root / "crates" / "vesper" / "src" / "main.rs").write_text("fn main() {}\n", encoding="ascii")

    suite_sizes = {
        "hook_guard_vectors.json": 68,
        "pager_exec_vectors.json": 30,
        "policy_ir_vectors.json": 32,
        "cockpit_http_vectors.json": 17,
        "ablate_scoring_vectors.json": 14,
        "vtx_vectors.json": 12,
        "lifecycle_vectors.json": 16,
    }
    for fname, count in suite_sizes.items():
        (root / "conformance" / fname).write_text(
            json.dumps({"vectors": [{"id": i} for i in range(count)]}),
            encoding="ascii",
        )

    (root / "docs" / "HOOK_PROTOCOL.md").write_text(
        f"# Hook Protocol (`v{ver}`)\n"
        "Evaluated natively by `crates/vesper/src/main.rs`.\n"
        "```sh\nvesper doctor --json\n```\n",
        encoding="ascii",
    )
    (root / "docs" / "INSTALL_AND_LIFECYCLE.md").write_text(
        f"# Install and Lifecycle (`v{ver}`)\n"
        "Installer script: [`scripts/install.sh`](../scripts/install.sh).\n"
        "```sh\nvesper doctor --json\n```\n",
        encoding="ascii",
    )
    (root / "scripts" / "install.sh").write_text(
        f'#!/bin/sh\nset -eu\nDEFAULT_VERSION="v{ver}"\n',
        encoding="ascii",
    )
    (root / ".github" / "workflows" / "release.yml").write_text(
        f'name: Release\non:\n  workflow_dispatch:\n    inputs:\n      version:\n        default: "v{ver}"\n',
        encoding="ascii",
    )
    png_16x9 = _make_tiny_png(16, 9)
    png_3x4 = _make_tiny_png(12, 16)
    png_16x9_zh = _make_tiny_png(16, 9)
    png_3x4_zh = _make_tiny_png(12, 16)
    (root / "docs" / "architecture-16x9.png").write_bytes(png_16x9)
    (root / "docs" / "architecture-3x4.png").write_bytes(png_3x4)
    (root / "docs" / "architecture-16x9.zh-CN.png").write_bytes(png_16x9_zh)
    (root / "docs" / "architecture-3x4.zh-CN.png").write_bytes(png_3x4_zh)
    (root / "docs" / "diagram_manifest.json").write_text(
        json.dumps(
            {
                "version": ver,
                "positioning": "Layer 2.5 Bidirectional Chokepoint Customs",
                "diagrams": {
                    "docs/architecture-16x9.png": {
                        "sha256": hashlib.sha256(png_16x9).hexdigest(),
                        "width": 16,
                        "height": 9,
                        "locale": "en",
                    },
                    "docs/architecture-3x4.png": {
                        "sha256": hashlib.sha256(png_3x4).hexdigest(),
                        "width": 12,
                        "height": 16,
                        "locale": "en",
                    },
                    "docs/architecture-16x9.zh-CN.png": {
                        "sha256": hashlib.sha256(png_16x9_zh).hexdigest(),
                        "width": 16,
                        "height": 9,
                        "locale": "zh-CN",
                    },
                    "docs/architecture-3x4.zh-CN.png": {
                        "sha256": hashlib.sha256(png_3x4_zh).hexdigest(),
                        "width": 12,
                        "height": 16,
                        "locale": "zh-CN",
                    },
                },
            },
            indent=2,
        )
        + "\n",
        encoding="ascii",
    )
    (root / "CHANGELOG.md").write_text(
        f"# Changelog\n\n## [{ver}] - 2027-01-02\n- Pure-Rust single-engine Layer 2.5 release (`crates/vesper/src/main.rs`).\n\n"
        "## [0.0.2] - 2026-12-30\n- Historical moved path `02_kernel/old_historical_only.py`.\n",
        encoding="ascii",
    )

    cli_block = "\n".join(
        [
            "vesper activate --dry-run",
            "vesper deactivate --dry-run",
            "vesper uninstall --dry-run",
            "vesper doctor --json",
            "vesper tx status --json",
            "vesper rules --json",
        ]
    )
    (root / "README.md").write_text(
        f"# VesperOS `v{ver}` -- Layer 2.5 Bidirectional Chokepoint Customs\n\n"
        "See [Changelog](CHANGELOG.md) and [Hook Protocol](docs/HOOK_PROTOCOL.md).\n"
        "![Architecture](docs/architecture-16x9.png)\n"
        '<img src="docs/architecture-3x4.png" alt="Vertical" width="600">\n'
        "Conformance: `189/189` (`68` `hook_guard`, `30` `pager_exec`, `32` `policy_ir`, "
        "`17` `cockpit_http`, `14` `ablate_scoring`, `12` `vtx`, `16` `lifecycle`).\n\n"
        f"```sh\nsh install.sh --version v{ver}\n"
        f"{cli_block}\n```\n",
        encoding="utf-8",
    )
    (root / "README.zh-CN.md").write_text(
        f"# VesperOS `v{ver}` -- \u7b2c 2.5 \u5c42\u672c\u5730\u53cc\u5411\u54bd\u5589\u6d77\u5173\n\n"
        "See [CHANGELOG.md](CHANGELOG.md) and [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md).\n"
        "![Architecture](docs/architecture-16x9.zh-CN.png)\n"
        '<img src="docs/architecture-3x4.zh-CN.png" alt="Vertical" width="600">\n'
        "Conformance: `189/189` (`68` \u6761 `hook_guard`, `30` \u6761 `pager_exec`, `32` \u6761 `policy_ir`, "
        "`17` \u6761 `cockpit_http`, `14` \u6761 `ablate_scoring`, `12` \u6761 `vtx`, `16` \u6761 `lifecycle`).\n\n"
        f"```sh\nsh install.sh --version v{ver}\n"
        f"{cli_block}\n```\n",
        encoding="utf-8",
    )


class TestDocParityMechanicalGate(unittest.TestCase):
    def test_01_source_is_pure_ascii_zero_network_and_live_repo_passes(self) -> None:
        for rel in ("scripts/doc_parity_lint.py", "tests/test_doc_parity_gate.py"):
            fpath = REPO_ROOT / rel
            raw = fpath.read_bytes()
            non_ascii = [b for b in raw if b >= 128]
            self.assertEqual(non_ascii, [], msg=f"Non-ASCII bytes found in {rel}")

        lint_tree = ast.parse((REPO_ROOT / "scripts" / "doc_parity_lint.py").read_text(encoding="ascii"))
        for node in ast.walk(lint_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, BANNED_NETWORK_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, BANNED_NETWORK_IMPORTS)

        active_ver = _active_repo_version()
        report = doc_parity_lint.scan_doc_parity(REPO_ROOT)
        self.assertTrue(report.ok, msg=[v.to_dict() for v in report.violations])
        self.assertEqual(report.version, active_ver)
        self.assertEqual(report.porcelain_commands_count, 6)
        self.assertEqual(report.conformance_counts["total"], 189)
        self.assertEqual(report.conformance_counts["hook_guard_vectors.json"], 68)
        self.assertEqual(report.conformance_counts["pager_exec_vectors.json"], 30)
        self.assertEqual(report.conformance_counts["policy_ir_vectors.json"], 32)
        self.assertEqual(report.conformance_counts["cockpit_http_vectors.json"], 17)
        self.assertEqual(report.conformance_counts["ablate_scoring_vectors.json"], 14)
        self.assertEqual(report.conformance_counts["vtx_vectors.json"], 12)
        self.assertEqual(report.conformance_counts["lifecycle_vectors.json"], 16)

        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "scripts" / "doc_parity_lint.py"),
                "--root",
                str(REPO_ROOT),
                "--json",
            ],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["violation_count"], 0)

    def test_02_detects_version_and_install_tag_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_ver_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root, ver="0.0.18")
            self.assertTrue(doc_parity_lint.scan_doc_parity(root).ok)

            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "0.0.10"\ndescription = "Guardrails"\n',
                encoding="ascii",
            )
            readme_en = (root / "README.md").read_text(encoding="utf-8")
            (root / "README.md").write_text(
                readme_en.replace("v0.0.18", "v0.0.12") + "\nLegacy baseline v3.0.0.\n",
                encoding="utf-8",
            )
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [0.0.12] - 2026-12-31\n- Stale top heading.\n",
                encoding="ascii",
            )
            (root / "scripts" / "install.sh").write_text(
                '#!/bin/sh\nDEFAULT_VERSION="v0.0.12"\n',
                encoding="ascii",
            )
            (root / ".github" / "workflows" / "release.yml").write_text(
                'name: Release\ndefault: "v0.0.12"\n',
                encoding="ascii",
            )
            (root / "docs" / "INSTALL_AND_LIFECYCLE.md").write_text(
                "# Stale Doc (`v0.0.12`)\n",
                encoding="ascii",
            )

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("VERSION_SOURCE_MISMATCH", rules)
            self.assertIn("WORKFLOW_VERSION_MISMATCH", rules)
            self.assertIn("DOC_MISSING_ACTIVE_VERSION", rules)
            self.assertIn("README_MISSING_INSTALL_TAG", rules)
            self.assertIn("STALE_ACTIVE_VERSION", rules)
            self.assertIn("CHANGELOG_TOP_VERSION_MISMATCH", rules)

    def test_03_detects_forbidden_python_runtime_reintroduction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_py_ban_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)
            self.assertTrue(doc_parity_lint.scan_doc_parity(root).ok)

            # 1. Reintroducing python/, contrib/, pyproject.toml, or setup.py fails closed
            for forbidden_entry, is_dir in (
                ("python", True),
                ("contrib", True),
                ("pyproject.toml", False),
                ("setup.py", False),
            ):
                p = root / forbidden_entry
                if is_dir:
                    p.mkdir()
                else:
                    p.write_text("# forbidden\n", encoding="ascii")
                rep = doc_parity_lint.scan_doc_parity(root)
                self.assertFalse(rep.ok, msg=forbidden_entry)
                self.assertIn("FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION", {v.rule_id for v in rep.violations})
                if is_dir:
                    p.rmdir()
                else:
                    p.unlink()

            # 2. Stale pip/uv install or python/02_kernel architecture claim in docs fails closed
            orig_hook_doc = (root / "docs" / "HOOK_PROTOCOL.md").read_text(encoding="ascii")
            (root / "docs" / "HOOK_PROTOCOL.md").write_text(
                orig_hook_doc + "\nInstall with `pip install vesper-os` or load `python/02_kernel/adapters.py`.\n",
                encoding="ascii",
            )
            rep_claim = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep_claim.ok)
            self.assertIn("FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION", {v.rule_id for v in rep_claim.violations})

    def test_04_detects_broken_links_missing_paths_and_archived_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_paths_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            (root / "docs" / "HOOK_PROTOCOL.md").write_text(
                "# Hook Protocol (`v0.0.18`)\n"
                "- Syntax example `[x](./sub.md)` inside backticks is fine.\n"
                "- Real broken link: [Missing Doc](DOES_NOT_EXIST.md)\n"
                "- Missing repo path: `crates/vesper/src/nonexistent_file.rs`\n"
                "- Retired lab module: `brain_db.py`\n",
                encoding="ascii",
            )

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            by_rule: dict[str, list[str]] = {}
            for v in rep.violations:
                by_rule.setdefault(v.rule_id, []).append(v.detail)

            self.assertIn("BROKEN_MARKDOWN_LINK", by_rule)
            self.assertFalse(any("sub.md" in d for d in by_rule["BROKEN_MARKDOWN_LINK"]))
            self.assertIn("MISSING_REPO_PATH", by_rule)
            self.assertIn("ARCHIVED_MODULE_UNQUALIFIED", by_rule)

    def test_05_detects_dynamic_conformance_drift_and_cli_grammar_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_counts_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            (root / "conformance" / "hook_guard_vectors.json").write_text(
                json.dumps({"vectors": [{"id": i} for i in range(69)]}),
                encoding="ascii",
            )
            zh_txt = (root / "README.zh-CN.md").read_text(encoding="utf-8")
            (root / "README.zh-CN.md").write_text(
                zh_txt.replace("vesper rules --json\n", ""),
                encoding="utf-8",
            )
            (root / "docs" / "HOOK_PROTOCOL.md").write_text(
                "# Hook Protocol (`v0.0.18`)\n"
                "Note: M0 protocol-only scaffold still has 47 hook vectors remaining.\n"
                "```sh\nvesper doctor --nonexistent-flag\n```\n",
                encoding="ascii",
            )

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("CONFORMANCE_TOTAL_DRIFT", rules)
            self.assertIn("CONFORMANCE_SUITE_COUNT_DRIFT", rules)
            self.assertIn("MISSING_CORE_CLI_ENTRYPOINT", rules)
            self.assertIn("STALE_M0_SCAFFOLD_CLAIM", rules)
            self.assertIn("INVALID_CLI_EXAMPLE", rules)

    def test_06_detects_diagram_manifest_version_sha_dimension_and_layer25_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_diag_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            (root / "README.md").write_text(
                (root / "README.md").read_text(encoding="utf-8").replace("Layer 2.5", "Middleware"),
                encoding="utf-8",
            )
            (root / "README.zh-CN.md").write_text(
                (root / "README.zh-CN.md")
                .read_text(encoding="utf-8")
                .replace("2.5 \u5c42", "\u4e2d\u95f4\u5c42")
                .replace("docs/architecture-16x9.zh-CN.png", "docs/architecture-16x9.png"),
                encoding="utf-8",
            )
            manifest = json.loads((root / "docs" / "diagram_manifest.json").read_text(encoding="ascii"))
            manifest["version"] = "0.0.11"
            (root / "docs" / "diagram_manifest.json").write_text(json.dumps(manifest), encoding="ascii")
            (root / "docs" / "architecture-16x9.png").write_bytes(_make_tiny_png(32, 18))

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("README_MISSING_LAYER_2_5", rules)
            self.assertIn("DIAGRAM_LOCALE_MISMATCH", rules)
            self.assertIn("DIAGRAM_MANIFEST_VERSION_DRIFT", rules)
            self.assertIn("DIAGRAM_DIMENSION_DRIFT", rules)
            self.assertIn("DIAGRAM_SHA256_DRIFT", rules)

    def test_07_forbids_root_numbered_layers_root_python_entries_and_legacy_test_v_filenames(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_hygiene_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)
            self.assertTrue(doc_parity_lint.scan_doc_parity(root).ok)

            (root / "03_guards").mkdir()
            (root / "vesper.py").write_text("# stale root entry\n", encoding="ascii")
            (root / "tests").mkdir()
            legacy_name = "test_" + "v11_legacy_probe.py"
            (root / "tests" / legacy_name).write_text("# legacy name\n", encoding="ascii")

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("FORBIDDEN_ROOT_LAYER_DIR", rules)
            self.assertIn("FORBIDDEN_ROOT_PYTHON_ENTRY", rules)
            self.assertIn("LEGACY_VERSION_PREFIXED_TEST", rules)


if __name__ == "__main__":
    unittest.main()
