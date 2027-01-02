"""Unit and adversarial regression tests for `03_guards/doc_parity_lint.py`."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from tests._loader import REPO_ROOT, load_vesper_module

doc_parity_lint = load_vesper_module("vesper_doc_parity_lint", "03_guards/doc_parity_lint.py")

BANNED_NETWORK_IMPORTS = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser"})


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


def _seed_minimal_valid_repo(root: Path, ver: str = "0.0.12") -> None:
    """Create a self-consistent minimal repository tree passing all parity checks."""
    for d in (
        "python/01_contracts",
        "python/02_kernel",
        "python/03_guards",
        "python/04_cockpit",
        "conformance",
        "contrib/labs",
        "docs",
        "scripts",
        ".github/workflows",
    ):
        (root / d).mkdir(parents=True, exist_ok=True)

    (root / "python" / "vesper.py").write_text(f'__version__ = "{ver}"\n', encoding="ascii")
    (root / "pyproject.toml").write_text(
        f'[build-system]\nrequires = []\nbuild-backend = "_vesper_build"\nbackend-path = ["python"]\n\n'
        f'[project]\nname = "vesper-os"\nversion = "{ver}"\ndependencies = []\n',
        encoding="ascii",
    )
    (root / "python" / "_vesper_build.py").write_text(
        "from pathlib import Path\n"
        f'VERSION = "{ver}"\n'
        'PACKAGE_DIRS = ("01_contracts", "02_kernel", "03_guards", "04_cockpit")\n'
        'PACKAGE_ROOT_FILES = ("vesper.py", "README.md", "README.zh-CN.md", "CHANGELOG.md", "docs/HOOK_PROTOCOL.md")\n'
        'EXCLUDED_REL_PATHS = frozenset({"03_guards/doc_parity_lint.py", "docs/diagram_manifest.json"})\n'
        "def _iter_package_files(root=None):\n"
        "    repo_root = Path(root) if root is not None else Path(__file__).resolve().parents[1]\n"
        "    py_root = repo_root / 'python'\n"
        "    for f in PACKAGE_ROOT_FILES:\n"
        "        p = (py_root / f) if f == 'vesper.py' else (repo_root / f)\n"
        "        if p.is_file():\n"
        "            yield f'vesper_os/{f}', p\n"
        "    for d in PACKAGE_DIRS:\n"
        "        base = py_root / d\n"
        "        if not base.is_dir():\n"
        "            continue\n"
        "        for p in sorted(base.rglob('*')):\n"
        "            if p.is_file():\n"
        "                rel = p.relative_to(py_root).as_posix()\n"
        "                if rel not in EXCLUDED_REL_PATHS:\n"
        "                    yield f'vesper_os/{rel}', p\n",
        encoding="ascii",
    )
    (root / "python" / "02_kernel" / "_cli_handlers.py").write_text(
        "import argparse\n"
        f'__version__ = "{ver}"\n'
        "def build_parser():\n"
        "    p = argparse.ArgumentParser(prog='vesper')\n"
        "    p.add_argument('--json', action='store_true')\n"
        "    sub = p.add_subparsers(dest='cmd', required=True)\n"
        "    for name in ('up','xray','slim','exec','page','search','card','gain','ui','evolve','council','doctor'):\n"
        "        sp = sub.add_parser(name)\n"
        "        sp.add_argument('--json', action='store_true')\n"
        "    return p\n",
        encoding="ascii",
    )
    (root / "python" / "03_guards" / "activation_manager.py").write_text(
        f'VESPER_VERSION = "{ver}"\n',
        encoding="ascii",
    )
    (root / "python" / "03_guards" / "doc_parity_lint.py").write_text("# parity gate\n", encoding="ascii")
    (root / "python" / "04_cockpit" / "cockpit_server.py").write_text(
        f'SCHEMA_VERSION, VESPER_VERSION = "1.0", "{ver}"\n',
        encoding="ascii",
    )
    (root / "python" / "01_contracts" / "hook_protocol.schema.json").write_text("{}\n", encoding="ascii")
    (root / "contrib" / "labs" / "brain_db.py").write_text("# archived lab\n", encoding="ascii")
    (root / "Cargo.toml").write_text(
        f'[workspace.package]\nversion = "{ver}"\n'
        'description = "Local-first G1-G8 safety guardrails, output pager, and context HUD"\n',
        encoding="ascii",
    )

    suite_sizes = {
        "hook_guard_vectors.json": 68,
        "pager_exec_vectors.json": 30,
        "policy_ir_vectors.json": 32,
        "cockpit_http_vectors.json": 17,
        "ablate_scoring_vectors.json": 14,
        "vtx_vectors.json": 12,
        "lifecycle_vectors.json": 8,
    }
    for fname, count in suite_sizes.items():
        (root / "conformance" / fname).write_text(
            json.dumps({"vectors": [{"id": i} for i in range(count)]}),
            encoding="ascii",
        )

    # Layer READMEs
    (root / "python" / "01_contracts" / "README.md").write_text(
        "# Contracts\n- `hook_protocol.schema.json`\n",
        encoding="ascii",
    )
    (root / "python" / "02_kernel" / "README.md").write_text(
        "# Kernel\n- `_cli_handlers.py`\n*(Archived `brain_db.py` lives in `contrib/labs/brain_db.py`.)*\n",
        encoding="ascii",
    )
    (root / "python" / "03_guards" / "README.md").write_text(
        "# Guards\n- `activation_manager.py`\n- `doc_parity_lint.py`\n",
        encoding="ascii",
    )
    (root / "python" / "04_cockpit" / "README.md").write_text(
        "# Cockpit\n- `cockpit_server.py`\n",
        encoding="ascii",
    )
    (root / "contrib" / "labs" / "README.md").write_text(
        "# Archived Labs\n- `brain_db.py`\n",
        encoding="ascii",
    )
    (root / "docs" / "HOOK_PROTOCOL.md").write_text(
        f"# Hook Protocol (`v{ver}`)\n"
        "Backed by [`python/01_contracts/hook_protocol.schema.json`](../python/01_contracts/hook_protocol.schema.json).\n"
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
        f"# Changelog\n\n## [{ver}] - 2026-12-31\n- Current release (`python/02_kernel/_cli_handlers.py`).\n\n"
        "## [0.0.2] - 2026-12-30\n- Historical moved path `02_kernel/old_historical_only.py`.\n",
        encoding="ascii",
    )

    # Compute exact wheel count dynamically for README fixtures:
    # 1 (__init__.py) + 5 root files + 4 layer files + 4 layer READMEs = 14
    wheel_count = 14
    cli_block = "\n".join(
        f"vesper {c} --json"
        for c in ("up", "xray", "slim", "exec", "page", "search", "card", "gain", "ui", "evolve", "council", "doctor")
    )
    (root / "README.md").write_text(
        f"# VesperOS `v{ver}` -- Layer 2.5 Bidirectional Chokepoint Customs\n\n"
        "See [Changelog](CHANGELOG.md) and [Hook Protocol](docs/HOOK_PROTOCOL.md).\n"
        "![Architecture](docs/architecture-16x9.png)\n"
        '<img src="docs/architecture-3x4.png" alt="Vertical" width="600">\n'
        f"The wheel installs into `vesper_os/` (`{wheel_count}` files scanned by `vesper doctor`).\n"
        "Conformance: `181/181` (`68` `hook_guard`, `30` `pager_exec`, `32` `policy_ir`, "
        "`17` `cockpit_http`, `14` `ablate_scoring`, `12` `vtx`, `8` `lifecycle`).\n\n"
        f"```sh\nuv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v{ver}\n"
        f"{cli_block}\n```\n",
        encoding="utf-8",
    )
    (root / "README.zh-CN.md").write_text(
        f"# VesperOS `v{ver}` -- \u7b2c 2.5 \u5c42\u672c\u5730\u53cc\u5411\u54bd\u5589\u6d77\u5173\n\n"
        "See [CHANGELOG.md](CHANGELOG.md) and [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md).\n"
        "![Architecture](docs/architecture-16x9.zh-CN.png)\n"
        '<img src="docs/architecture-3x4.zh-CN.png" alt="Vertical" width="600">\n'
        f"wheel `vesper_os/` (`vesper doctor` \u626b\u63cf\u5305\u5185 `{wheel_count}` \u4e2a\u6838\u5fc3\u6587\u4ef6).\n"
        "Conformance: `181/181` (`68` \u6761 `hook_guard`, `30` \u6761 `pager_exec`, `32` \u6761 `policy_ir`, "
        "`17` \u6761 `cockpit_http`, `14` \u6761 `ablate_scoring`, `12` \u6761 `vtx`, `8` \u6761 `lifecycle`).\n\n"
        f"```sh\nuv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v{ver}\n"
        f"{cli_block}\n```\n",
        encoding="utf-8",
    )


class TestDocParityMechanicalGate(unittest.TestCase):
    def test_01_source_is_pure_ascii_zero_network_and_live_repo_passes(self) -> None:
        for rel in ("python/03_guards/doc_parity_lint.py", "tests/test_doc_parity_gate.py"):
            fpath = REPO_ROOT / rel
            raw = fpath.read_bytes()
            non_ascii = [b for b in raw if b >= 128]
            self.assertEqual(non_ascii, [], msg=f"Non-ASCII bytes found in {rel}")

        lint_tree = ast.parse((REPO_ROOT / "python" / "03_guards" / "doc_parity_lint.py").read_text(encoding="ascii"))
        for node in ast.walk(lint_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, BANNED_NETWORK_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, BANNED_NETWORK_IMPORTS)

        report = doc_parity_lint.scan_doc_parity(REPO_ROOT)
        self.assertTrue(report.ok, msg=[v.to_dict() for v in report.violations])
        self.assertEqual(report.version, "0.0.17")
        self.assertEqual(report.wheel_scanned_files, 62)
        self.assertEqual(report.conformance_counts["total"], 181)
        self.assertEqual(report.conformance_counts["hook_guard_vectors.json"], 68)
        self.assertEqual(report.conformance_counts["pager_exec_vectors.json"], 30)
        self.assertEqual(report.conformance_counts["policy_ir_vectors.json"], 32)
        self.assertEqual(report.conformance_counts["cockpit_http_vectors.json"], 17)
        self.assertEqual(report.conformance_counts["ablate_scoring_vectors.json"], 14)
        self.assertEqual(report.conformance_counts["vtx_vectors.json"], 12)
        self.assertEqual(report.conformance_counts["lifecycle_vectors.json"], 8)

        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "python" / "03_guards" / "doc_parity_lint.py"),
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
            _seed_minimal_valid_repo(root)
            self.assertTrue(doc_parity_lint.scan_doc_parity(root).ok)

            # 1. Mismatch Cargo.toml + cockpit tuple version + stale @v0.0.10 install tag + stale CHANGELOG
            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "0.0.10"\ndescription = "Guardrails"\n',
                encoding="ascii",
            )
            (root / "python" / "04_cockpit" / "cockpit_server.py").write_text(
                'SCHEMA_VERSION, VESPER_VERSION = "1.0", "0.0.10"\n',
                encoding="ascii",
            )
            readme_en = (root / "README.md").read_text(encoding="utf-8")
            (root / "README.md").write_text(
                readme_en.replace("@v0.0.12", "@v0.0.10") + "\nLegacy baseline v3.0.0.\n",
                encoding="utf-8",
            )
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [0.0.10] - 2026-12-31\n- Stale top heading.\n",
                encoding="ascii",
            )
            (root / "scripts" / "install.sh").write_text(
                '#!/bin/sh\nDEFAULT_VERSION="v0.0.10"\n',
                encoding="ascii",
            )
            (root / ".github" / "workflows" / "release.yml").write_text(
                'name: Release\ndefault: "v0.0.10"\n',
                encoding="ascii",
            )
            (root / "docs" / "INSTALL_AND_LIFECYCLE.md").write_text(
                "# Stale Doc (`v0.0.10`)\n",
                encoding="ascii",
            )

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("VERSION_SOURCE_MISMATCH", rules)
            self.assertIn("WORKFLOW_VERSION_MISMATCH", rules)
            self.assertIn("DOC_MISSING_ACTIVE_VERSION", rules)
            self.assertIn("README_MISSING_INSTALL_TAG", rules)
            self.assertIn("STALE_INSTALL_TAG", rules)
            self.assertIn("STALE_ACTIVE_VERSION", rules)
            self.assertIn("CHANGELOG_TOP_VERSION_MISMATCH", rules)

    def test_03_detects_broken_links_moved_files_and_unqualified_archived_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_paths_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            # Illustrative link inside backticks must NOT be flagged, whereas real broken link MUST fail.
            (root / "python" / "02_kernel" / "README.md").write_text(
                "# Kernel\n"
                "- `_cli_handlers.py`\n"
                "- Syntax example `[x](./sub.md)` inside backticks is fine.\n"
                "- Real broken link: [Missing Doc](docs/DOES_NOT_EXIST.md)\n"
                "- Moved file path: `python/02_kernel/event_kernel.py`\n"
                "- Unqualified archived module: `brain_db.py`\n",
                encoding="ascii",
            )
            (root / "python" / "01_contracts" / "extra_unlisted.schema.json").write_text("{}\n", encoding="ascii")

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            by_rule = {}
            for v in rep.violations:
                by_rule.setdefault(v.rule_id, []).append(v.detail)

            self.assertIn("BROKEN_MARKDOWN_LINK", by_rule)
            self.assertFalse(any("sub.md" in d for d in by_rule["BROKEN_MARKDOWN_LINK"]))
            self.assertIn("MISSING_REPO_PATH", by_rule)
            self.assertIn("ARCHIVED_MODULE_UNQUALIFIED", by_rule)
            self.assertIn("UNDOCUMENTED_LAYER_FILE", by_rule)

    def test_04_detects_dynamic_conformance_and_wheel_scanned_files_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_counts_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            # Mutate live hook_guard_vectors.json from 68 -> 69 (total 153 -> 154) and add packaged file (14 -> 15)
            (root / "conformance" / "hook_guard_vectors.json").write_text(
                json.dumps({"vectors": [{"id": i} for i in range(69)]}),
                encoding="ascii",
            )
            (root / "python" / "02_kernel" / "new_runtime_helper.py").write_text("# helper\n", encoding="ascii")
            (root / "python" / "02_kernel" / "README.md").write_text(
                "# Kernel\n- `_cli_handlers.py`\n- `new_runtime_helper.py`\n",
                encoding="ascii",
            )

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("WHEEL_SCANNED_FILES_DRIFT", rules)
            self.assertIn("CONFORMANCE_TOTAL_DRIFT", rules)
            self.assertIn("CONFORMANCE_SUITE_COUNT_DRIFT", rules)

    def test_05_detects_missing_cli_entrypoints_invalid_flags_and_stale_m0_claims(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_cli_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            zh_txt = (root / "README.zh-CN.md").read_text(encoding="utf-8")
            (root / "README.zh-CN.md").write_text(
                zh_txt.replace("vesper gain --json\n", ""),
                encoding="utf-8",
            )
            (root / "docs" / "HOOK_PROTOCOL.md").write_text(
                "# Hook Protocol (`v0.0.12`)\n"
                "Note: M0 protocol-only scaffold still has 47 hook vectors remaining.\n"
                "```sh\nvesper doctor --nonexistent-flag\n```\n",
                encoding="ascii",
            )

            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            rules = {v.rule_id for v in rep.violations}
            self.assertIn("MISSING_CORE_CLI_ENTRYPOINT", rules)
            self.assertIn("STALE_M0_SCAFFOLD_CLAIM", rules)
            self.assertIn("INVALID_CLI_EXAMPLE", rules)

    def test_06_detects_diagram_manifest_version_sha_dimension_and_layer25_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_diag_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)

            # 1. Remove Layer 2.5 mention & put English PNG inside README.zh-CN.md (locale mismatch!)
            (root / "README.md").write_text(
                (root / "README.md").read_text(encoding="utf-8").replace("Layer 2.5", "Control Plane"),
                encoding="utf-8",
            )
            (root / "README.zh-CN.md").write_text(
                (root / "README.zh-CN.md")
                .read_text(encoding="utf-8")
                .replace("2.5 \u5c42", "\u63a7\u5236\u9762")
                .replace("docs/architecture-16x9.zh-CN.png", "docs/architecture-16x9.png"),
                encoding="utf-8",
            )
            # 2. Drift diagram_manifest.json version & tamper architecture-16x9.png dimensions/bytes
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

    def test_07_qa03_value_error_cli_parser_reports_invalid_cli_example_without_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_qa03_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)
            # Match production `_VesperArgumentParser.error()` raising ValueError subclass instead of SystemExit.
            (root / "python" / "02_kernel" / "_cli_handlers.py").write_text(
                "import argparse\n"
                '__version__ = "0.0.12"\n'
                "class _ArgumentError(ValueError):\n"
                "    pass\n"
                "class _StrictParser(argparse.ArgumentParser):\n"
                "    def error(self, message):\n"
                "        raise _ArgumentError(message)\n"
                "def build_parser():\n"
                "    p = _StrictParser(prog='vesper')\n"
                "    p.add_argument('--json', action='store_true')\n"
                "    sub = p.add_subparsers(dest='cmd', required=True, parser_class=_StrictParser)\n"
                "    for name in ('up','xray','slim','exec','page','search','card','gain','ui','evolve','council','doctor'):\n"
                "        sp = sub.add_parser(name)\n"
                "        sp.add_argument('--json', action='store_true')\n"
                "    return p\n",
                encoding="ascii",
            )
            (root / "README.md").write_text(
                (root / "README.md").read_text(encoding="utf-8")
                + "\n```sh\nvesper doctor --bogus-flag\n```\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "03_guards" / "doc_parity_lint.py"),
                    "--root",
                    str(root),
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
            self.assertIn("INVALID_CLI_EXAMPLE", {v["rule_id"] for v in payload["violations"]})

    def test_08_qa04_detects_localized_zh_wheel_file_count_without_core_word(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_parity_qa04_") as tmp:
            root = Path(tmp)
            _seed_minimal_valid_repo(root)
            zh_base = (root / "README.zh-CN.md").read_text(encoding="utf-8")
            # Add secondary CI phrasing ("14 files" without the "core" modifier) and verify valid baseline passes.
            zh_valid = zh_base + "\nwheel install (`14` \u4e2a\u6587\u4ef6).\n"
            (root / "README.zh-CN.md").write_text(zh_valid, encoding="utf-8")
            self.assertTrue(doc_parity_lint.scan_doc_parity(root).ok)

            # Mutate "14 files" -> "15 files" while leaving the primary wheel count phrase untouched.
            (root / "README.zh-CN.md").write_text(
                zh_valid.replace("(`14` \u4e2a\u6587\u4ef6)", "(`15` \u4e2a\u6587\u4ef6)"),
                encoding="utf-8",
            )
            rep = doc_parity_lint.scan_doc_parity(root)
            self.assertFalse(rep.ok)
            self.assertIn("WHEEL_SCANNED_FILES_DRIFT", {v.rule_id for v in rep.violations})

    def test_09_forbids_root_numbered_layers_root_python_entries_and_legacy_test_v_filenames(self) -> None:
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
