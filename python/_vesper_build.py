"""Minimal 100% Python-stdlib PEP 517 + PEP 660 build backend for VesperOS (`vesper-os`).

Packages VesperOS into an isolated `vesper_os/` package inside the wheel without duplicating
source files in the repository, without third-party build dependencies, and without emitting
`.egg-info` residue into the source tree during editable installs.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
import zipfile

PROJECT_NAME = "vesper-os"
DIST_NAME = "vesper_os"
VERSION = "0.0.14"
TAG = "py3-none-any"
DIST_INFO_DIR = f"{DIST_NAME}-{VERSION}.dist-info"
WHEEL_FILENAME = f"{DIST_NAME}-{VERSION}-{TAG}.whl"

PACKAGE_DIRS: Tuple[str, ...] = (
    "00_constitution",
    "01_contracts",
    "02_kernel",
    "03_guards",
    "04_cockpit",
    "05_engines",
    "06_playbooks",
    "07_context",
    "08_evolve",
)
PACKAGE_ROOT_FILES: Tuple[str, ...] = (
    "vesper.py",
    "README.md",
    "README.zh-CN.md",
    "CHANGELOG.md",
    "docs/HOOK_PROTOCOL.md",
    "LICENSE",
)
EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".vesper_journal",
        ".vesper_worktrees",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "build",
        "conformance",
        "contrib",
        "crates",
        "dist",
        "target",
        "tests",
        "docs",
    }
)
EXCLUDED_SUFFIXES: Tuple[str, ...] = (".pyc", ".pyo", ".db-wal", ".db-shm")
# Repository-level CI parity linters, test runners, and diagram manifests excluded from the installed wheel.
EXCLUDED_REL_PATHS: frozenset[str] = frozenset(
    {
        "03_guards/doc_parity_lint.py",
        "03_guards/fast_verify.py",
        "docs/diagram_manifest.json",
    }
)


def _source_root() -> Path:
    return Path(__file__).resolve().parent


def _resolve_roots(root: Optional[Path] = None) -> Tuple[Path, Path]:
    """Return `(repo_root, python_root)` supporting `<repo>/python/` and standalone layouts."""
    if root is None:
        py_root = _source_root()
        if py_root.name == "python" and (py_root.parent / "pyproject.toml").is_file():
            return py_root.parent, py_root
        return py_root, py_root
    r = Path(root).resolve()
    if (r / "python" / "vesper.py").is_file():
        return r, r / "python"
    if r.name == "python" and (r / "vesper.py").is_file() and (r.parent / "pyproject.toml").is_file():
        return r.parent, r
    return r, r


def _metadata_text() -> str:
    return (
        "Metadata-Version: 2.1\n"
        f"Name: {PROJECT_NAME}\n"
        f"Version: {VERSION}\n"
        "Summary: Zero-dependency deterministic guardrails and local event kernel for autonomous AI agents\n"
        "Requires-Python: >=3.9\n"
        "License: MIT\n"
    )


def _wheel_text() -> str:
    return (
        "Wheel-Version: 1.0\n"
        f"Generator: vesper-stdlib-build {VERSION}\n"
        "Root-Is-Purelib: true\n"
        f"Tag: {TAG}\n"
    )


def _entry_points_text() -> str:
    return "[console_scripts]\nvesper = vesper_os.vesper:main\n"


def _record_line(arcname: str, data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{arcname},sha256={b64},{len(data)}"


def _iter_package_files(root: Optional[Path] = None) -> Iterable[Tuple[str, Path]]:
    repo_root, py_root = _resolve_roots(root)
    for fname in PACKAGE_ROOT_FILES:
        fpath = (py_root / fname) if fname == "vesper.py" else (repo_root / fname)
        if fpath.is_file() and not fpath.is_symlink():
            yield f"{DIST_NAME}/{fname}", fpath

    for top_dir in PACKAGE_DIRS:
        base = py_root / top_dir
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in EXCLUDED_DIR_NAMES
                and not d.startswith(".git")
                and not d.startswith(".vesper_")
                and not d.endswith(".egg-info")
            )
            for fname in sorted(filenames):
                if fname == ".DS_Store" or fname.startswith("._") or fname.endswith(EXCLUDED_SUFFIXES):
                    continue
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                rel = fpath.relative_to(py_root).as_posix()
                if rel in EXCLUDED_REL_PATHS:
                    continue
                yield f"{DIST_NAME}/{rel}", fpath


def _write_wheel(wheel_path: Path, entries: List[Tuple[str, bytes]]) -> None:
    record_rows: List[str] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in entries:
            zf.writestr(arcname, data)
            record_rows.append(_record_line(arcname, data))
        record_arcname = f"{DIST_INFO_DIR}/RECORD"
        record_rows.append(f"{record_arcname},,")
        zf.writestr(record_arcname, ("\n".join(record_rows) + "\n").encode("utf-8"))


def get_requires_for_build_wheel(config_settings: Optional[Dict[str, object]] = None) -> List[str]:
    return []


def get_requires_for_build_editable(config_settings: Optional[Dict[str, object]] = None) -> List[str]:
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: Optional[Dict[str, object]] = None,
) -> str:
    dist_info = Path(metadata_directory) / DIST_INFO_DIR
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(_metadata_text(), encoding="utf-8")
    (dist_info / "WHEEL").write_text(_wheel_text(), encoding="utf-8")
    (dist_info / "entry_points.txt").write_text(_entry_points_text(), encoding="utf-8")
    return DIST_INFO_DIR


def prepare_metadata_for_build_editable(
    metadata_directory: str,
    config_settings: Optional[Dict[str, object]] = None,
) -> str:
    return prepare_metadata_for_build_wheel(metadata_directory, config_settings=config_settings)


def build_wheel(
    wheel_directory: str,
    config_settings: Optional[Dict[str, object]] = None,
    metadata_directory: Optional[str] = None,
) -> str:
    init_py = (
        '"""VesperOS zero-dependency deterministic guardrails and local event kernel."""\n\n'
        f'__version__ = "{VERSION}"\n'
    ).encode("utf-8")

    entries: List[Tuple[str, bytes]] = [(f"{DIST_NAME}/__init__.py", init_py)]
    for arcname, fpath in _iter_package_files():
        entries.append((arcname, fpath.read_bytes()))

    entries.extend(
        [
            (f"{DIST_INFO_DIR}/METADATA", _metadata_text().encode("utf-8")),
            (f"{DIST_INFO_DIR}/WHEEL", _wheel_text().encode("utf-8")),
            (f"{DIST_INFO_DIR}/entry_points.txt", _entry_points_text().encode("utf-8")),
        ]
    )

    wheel_out = Path(wheel_directory) / WHEEL_FILENAME
    _write_wheel(wheel_out, entries)
    return WHEEL_FILENAME


def build_editable(
    wheel_directory: str,
    config_settings: Optional[Dict[str, object]] = None,
    metadata_directory: Optional[str] = None,
) -> str:
    """Build a zero-residue PEP 660 editable wheel forwarding `vesper_os.vesper` to source root."""
    _, py_root = _resolve_roots()
    init_py = (
        '"""VesperOS editable shim package (zero source-tree .egg-info residue)."""\n\n'
        f'__version__ = "{VERSION}"\n'
    ).encode("utf-8")

    shim_vesper = (
        '"""Editable entry shim forwarding `vesper_os.vesper` to the live source checkout."""\n\n'
        "from __future__ import annotations\n\n"
        "import importlib.util\n"
        "from pathlib import Path\n"
        "import sys\n\n"
        f"_SOURCE_VESPER = Path({str(py_root / 'vesper.py')!r})\n"
        "_ALIAS = 'vesper_os._editable_vesper'\n"
        "if _ALIAS in sys.modules:\n"
        "    _MOD = sys.modules[_ALIAS]\n"
        "else:\n"
        "    _SPEC = importlib.util.spec_from_file_location(_ALIAS, str(_SOURCE_VESPER))\n"
        "    if _SPEC is None or _SPEC.loader is None:\n"
        "        raise ImportError(f'Unable to load VesperOS CLI from {_SOURCE_VESPER}')\n"
        "    _MOD = importlib.util.module_from_spec(_SPEC)\n"
        "    sys.modules[_ALIAS] = _MOD\n"
        "    _SPEC.loader.exec_module(_MOD)\n\n"
        "REPO_ROOT = _MOD.REPO_ROOT\n"
        "main = _MOD.main\n"
    ).encode("utf-8")

    entries: List[Tuple[str, bytes]] = [
        (f"{DIST_NAME}/__init__.py", init_py),
        (f"{DIST_NAME}/vesper.py", shim_vesper),
        (f"{DIST_INFO_DIR}/METADATA", _metadata_text().encode("utf-8")),
        (f"{DIST_INFO_DIR}/WHEEL", _wheel_text().encode("utf-8")),
        (f"{DIST_INFO_DIR}/entry_points.txt", _entry_points_text().encode("utf-8")),
    ]

    wheel_out = Path(wheel_directory) / WHEEL_FILENAME
    _write_wheel(wheel_out, entries)
    return WHEEL_FILENAME
