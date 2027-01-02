#!/usr/bin/env python3
"""VesperOS Documentation & Version Parity Mechanical Gate (`python/03_guards/doc_parity_lint.py`).

100% Python 3.9+ stdlib, pure ASCII (`byte < 128`), zero external dependencies,
and zero network stdlib imports.

Mechanically verifies on every test and CI run:
  (a) Active version parity across `python/vesper.py`, `pyproject.toml`,
      `python/_vesper_build.py`, `python/02_kernel/_cli_handlers.py`,
      `python/03_guards/activation_manager.py`, `python/04_cockpit/cockpit_server.py`,
      and `Cargo.toml`, plus `README.md`, `README.zh-CN.md`, `docs/HOOK_PROTOCOL.md`,
      and `CHANGELOG.md` top release section (including `@v{VER}` install tags and
      zero stale `@v0.0.10` / `v3.0.0`).
  (b) Every relative Markdown link `[...](rel_path)` and backtick-referenced repo
      path across all `.md` files (excluding historical `CHANGELOG.md` entries)
      resolves to a real file/directory on disk, with zero unqualified active
      listings of the 10 archived `contrib/labs/` modules.
  (c) Quoted conformance vector counts (`181` total + `68`, `30`, `32`, `17`, `14`, `12`, `8`)
      and packaged wheel `scanned_files` (`62`) in `README.md` & `README.zh-CN.md`
      match live `conformance/*.json` vector counts and `_vesper_build.py` scan
      counts dynamically.
  (d) Both `README.md` and `README.zh-CN.md` cover the same 12 core CLI entrypoints
      (`up`, `xray`, `slim`, `exec`, `page`, `search`, `card`, `gain`, `ui`,
      `evolve`, `council`, `doctor`), CLI code examples parse cleanly, and docs /
      Cargo manifests contain zero stale M0 `"47 hook vectors"` or `"scaffolding"`
      disclaimers.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import struct
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".vesper_journal",
        ".vesper_worktrees",
        ".venv",
        "venv",
        "node_modules",
        "build",
        "dist",
        "target",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

PYTHON_VERSION_SOURCES: Tuple[Tuple[str, str], ...] = (
    ("python/vesper.py", "__version__"),
    ("python/_vesper_build.py", "VERSION"),
    ("python/02_kernel/_cli_handlers.py", "__version__"),
    ("python/03_guards/activation_manager.py", "VESPER_VERSION"),
    ("python/04_cockpit/cockpit_server.py", "VESPER_VERSION"),
)

CONFORMANCE_SUITES: Tuple[Tuple[str, str], ...] = (
    ("hook_guard_vectors.json", "hook_guard"),
    ("pager_exec_vectors.json", "pager_exec"),
    ("policy_ir_vectors.json", "policy_ir"),
    ("cockpit_http_vectors.json", "cockpit_http"),
    ("ablate_scoring_vectors.json", "ablate_scoring"),
    ("vtx_vectors.json", "vtx"),
    ("lifecycle_vectors.json", "lifecycle"),
)

CORE_CLI_COMMANDS: Tuple[str, ...] = (
    "up",
    "xray",
    "slim",
    "exec",
    "page",
    "search",
    "card",
    "gain",
    "ui",
    "evolve",
    "council",
    "doctor",
)

ARCHIVED_LAB_MODULES: Tuple[str, ...] = (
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

REPO_PATH_PREFIXES: Tuple[str, ...] = (
    "python/",
    "00_constitution/",
    "01_contracts/",
    "02_kernel/",
    "03_guards/",
    "04_cockpit/",
    "05_engines/",
    "06_playbooks/",
    "07_context/",
    "08_evolve/",
    "crates/",
    "conformance/",
    "contrib/labs/",
    "docs/",
    "scripts/",
    ".github/",
)

LAYER_README_DIRS: Tuple[str, ...] = (
    "python/00_constitution",
    "python/01_contracts",
    "python/02_kernel",
    "python/03_guards",
    "python/04_cockpit",
    "python/05_engines",
    "contrib/labs",
)

REQUIRED_DIAGRAMS: Tuple[str, ...] = (
    "docs/architecture-16x9.png",
    "docs/architecture-3x4.png",
    "docs/architecture-16x9.zh-CN.png",
    "docs/architecture-3x4.zh-CN.png",
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_CHANGELOG_SECTION_RE = re.compile(r"^## \[([^\]]+)\]")
_INSTALL_TAG_RE = re.compile(r"@v([0-9]+\.[0-9]+\.[0-9A-Za-z._-]*)")
_INSTALL_CMD_RE = re.compile(r"\b(?:uv\s+tool\s+install|pipx?\s+install|cargo\s+install)\b")
_STALE_EXPLICIT_VER_RE = re.compile(r"(?<![0-9.])v3\.0\.0\b|@v0\.0\.10\b|\b165/165\+?\b")
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_ROOT_NUMBERED_LAYER_RE = re.compile(r"^0[0-9]_")
_LEGACY_TEST_FILENAME_RE = re.compile(r"^test_v[1-9].*\.py$", re.IGNORECASE)

_STALE_M0_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("47_hook_vectors", re.compile(r"\b47\s+(?:hook\s+)?vectors?\b|\b47\s+vector\s+differences?\b", re.IGNORECASE)),
    ("m0_protocol_scaffold", re.compile(r"\b(?:M0\s+)?protocol-only\s+scaffold\b", re.IGNORECASE)),
    ("hud_scaffolding", re.compile(r"\bcontext\s+HUD\s+scaffolding\b|\bM0\s+scaffold\b", re.IGNORECASE)),
)


@dataclasses.dataclass(frozen=True)
class ParityViolation:
    """Single mechanical documentation/version parity violation."""

    file: str
    line: int
    rule_id: str
    detail: str

    def format_line(self) -> str:
        return f"{self.file}:{self.line}:{self.rule_id}:{self.detail}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "rule_id": self.rule_id,
            "detail": self.detail,
        }


@dataclasses.dataclass(frozen=True)
class ParityReport:
    """Structured result emitted by `scan_doc_parity`."""

    version: str
    wheel_scanned_files: int
    conformance_counts: Dict[str, int]
    scanned_markdown_files: int
    violations: Tuple[ParityViolation, ...]

    @property
    def ok(self) -> bool:
        return len(self.violations) == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "version": self.version,
            "wheel_scanned_files": self.wheel_scanned_files,
            "conformance_counts": dict(self.conformance_counts),
            "scanned_markdown_files": self.scanned_markdown_files,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
        }


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _extract_python_str_const(path: Path, symbol: str) -> Tuple[Optional[str], int]:
    """Extract a top-level string constant (single, annotated, or tuple unpack) via AST."""
    if not path.is_file() or path.is_symlink():
        return None, 1
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return None, 1

    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == symbol:
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value, int(node.lineno)
                elif isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                    for t_elt, v_elt in zip(target.elts, node.value.elts):
                        if (
                            isinstance(t_elt, ast.Name)
                            and t_elt.id == symbol
                            and isinstance(v_elt, ast.Constant)
                            and isinstance(v_elt.value, str)
                        ):
                            return v_elt.value, int(node.lineno)
        elif isinstance(node, ast.AnnAssign):
            if (
                isinstance(node.target, ast.Name)
                and node.target.id == symbol
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                return node.value.value, int(node.lineno)
    return None, 1


def _extract_toml_section_key(path: Path, allowed_sections: Sequence[str], key: str) -> Tuple[Optional[str], int]:
    """Extract `key = "value"` under any section in `allowed_sections` using Python 3.9+ stdlib."""
    if not path.is_file() or path.is_symlink():
        return None, 1
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None, 1

    sec_set = set(allowed_sections)
    current_section = ""
    key_re = re.compile(rf'^\s*{re.escape(key)}\s*=\s*"([^"]+)"')
    sec_re = re.compile(r"^\s*\[([^\]]+)\]\s*$")
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        sm = sec_re.match(stripped)
        if sm:
            current_section = sm.group(1).strip()
            continue
        if current_section in sec_set:
            km = key_re.match(stripped)
            if km:
                return km.group(1).strip(), idx
    return None, 1


def _collect_markdown_files(root: Path) -> List[Path]:
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIR_NAMES and not d.startswith(".git") and not d.endswith(".egg-info")
        )
        for fname in sorted(filenames):
            if not fname.endswith(".md") or fname.startswith("._"):
                continue
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            out.append(fpath)
    return out


def _active_lines_for_markdown(rel_posix: str, text: str) -> List[Tuple[int, str]]:
    """Return `(line_no, line)` pairs, truncating historical `CHANGELOG.md` sections."""
    lines = text.splitlines()
    if rel_posix != "CHANGELOG.md":
        return list(enumerate(lines, start=1))

    out: List[Tuple[int, str]] = []
    release_headings_seen = 0
    for idx, line in enumerate(lines, start=1):
        if _CHANGELOG_SECTION_RE.match(line):
            release_headings_seen += 1
            if release_headings_seen >= 2:
                break
        out.append((idx, line))
    return out


def _compute_wheel_scanned_files(root: Path, violations: List[ParityViolation]) -> int:
    build_py = root / "python" / "_vesper_build.py"
    if not build_py.is_file() or build_py.is_symlink():
        violations.append(
            ParityViolation(
                file="python/_vesper_build.py",
                line=1,
                rule_id="BUILD_BACKEND_MISSING",
                detail="Missing python/_vesper_build.py required to compute wheel scanned_files",
            )
        )
        return 0

    spec = importlib.util.spec_from_file_location("vesper_doc_parity_build_probe", str(build_py))
    if spec is None or spec.loader is None:
        violations.append(
            ParityViolation(
                file="python/_vesper_build.py",
                line=1,
                rule_id="BUILD_BACKEND_LOAD_ERROR",
                detail="Unable to load python/_vesper_build.py module spec",
            )
        )
        return 0

    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
        packaged = list(mod._iter_package_files(root))
    except Exception as exc:
        violations.append(
            ParityViolation(
                file="python/_vesper_build.py",
                line=1,
                rule_id="BUILD_BACKEND_LOAD_ERROR",
                detail=f"Failed evaluating _iter_package_files: {exc}",
            )
        )
        return 0

    # `build_wheel` emits synthetic `vesper_os/__init__.py` (+1 text file) alongside `_iter_package_files`.
    non_binary = sum(1 for _, fpath in packaged if not _is_binary_file(fpath))
    return 1 + non_binary


def _compute_conformance_counts(root: Path, violations: List[ParityViolation]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    total = 0
    for fname, _ in CONFORMANCE_SUITES:
        rel = f"conformance/{fname}"
        fpath = root / "conformance" / fname
        if not fpath.is_file() or fpath.is_symlink():
            violations.append(
                ParityViolation(
                    file=rel,
                    line=1,
                    rule_id="CONFORMANCE_SUITE_MISSING",
                    detail=f"Missing conformance suite {rel}",
                )
            )
            counts[fname] = 0
            continue
        try:
            doc = json.loads(fpath.read_text(encoding="utf-8"))
            vecs = doc.get("vectors") if isinstance(doc, dict) else None
            if not isinstance(vecs, list):
                raise ValueError("missing 'vectors' list")
            counts[fname] = len(vecs)
            total += len(vecs)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            violations.append(
                ParityViolation(
                    file=rel,
                    line=1,
                    rule_id="CONFORMANCE_SUITE_INVALID",
                    detail=f"Invalid JSON vector suite: {exc}",
                )
            )
            counts[fname] = 0
    counts["total"] = total
    return counts


def _check_version_parity(
    root: Path,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> str:
    extracted: List[Tuple[str, Optional[str], int]] = []
    for rel_py, sym in PYTHON_VERSION_SOURCES:
        val, lineno = _extract_python_str_const(root / rel_py, sym)
        extracted.append((rel_py, val, lineno))

    pyproj_ver, pyproj_line = _extract_toml_section_key(root / "pyproject.toml", ("project",), "version")
    extracted.append(("pyproject.toml", pyproj_ver, pyproj_line))

    cargo_ver, cargo_line = _extract_toml_section_key(
        root / "Cargo.toml",
        ("workspace.package", "package"),
        "version",
    )
    extracted.append(("Cargo.toml", cargo_ver, cargo_line))

    canonical_ver = ""
    for _, val, _ in extracted:
        if val:
            canonical_ver = val
            break

    for rel_file, val, lineno in extracted:
        if not val:
            violations.append(
                ParityViolation(
                    file=rel_file,
                    line=lineno,
                    rule_id="VERSION_SOURCE_MISSING",
                    detail=f"Missing active version declaration in {rel_file}",
                )
            )
        elif val != canonical_ver:
            violations.append(
                ParityViolation(
                    file=rel_file,
                    line=lineno,
                    rule_id="VERSION_SOURCE_MISMATCH",
                    detail=f"Version {val!r} != canonical {canonical_ver!r}",
                )
            )

    if not canonical_ver:
        return ""

    # Top release section in CHANGELOG.md must match canonical_ver.
    changelog_txt = md_texts.get("CHANGELOG.md")
    if changelog_txt is None:
        violations.append(
            ParityViolation(
                file="CHANGELOG.md",
                line=1,
                rule_id="REQUIRED_DOC_MISSING",
                detail="Missing CHANGELOG.md",
            )
        )
    else:
        top_ver: Optional[str] = None
        top_line = 1
        for idx, line in enumerate(changelog_txt.splitlines(), start=1):
            m = _CHANGELOG_SECTION_RE.match(line)
            if m:
                top_ver = m.group(1).strip()
                top_line = idx
                break
        if top_ver != canonical_ver:
            violations.append(
                ParityViolation(
                    file="CHANGELOG.md",
                    line=top_line,
                    rule_id="CHANGELOG_TOP_VERSION_MISMATCH",
                    detail=f"Top release section [{top_ver}] != [{canonical_ver}]",
                )
            )

    # Required active version mentions in README.md, README.zh-CN.md, docs/HOOK_PROTOCOL.md, docs/INSTALL_AND_LIFECYCLE.md.
    for req_doc in (
        "README.md",
        "README.zh-CN.md",
        "docs/HOOK_PROTOCOL.md",
        "docs/INSTALL_AND_LIFECYCLE.md",
    ):
        txt = md_texts.get(req_doc)
        if txt is None:
            violations.append(
                ParityViolation(
                    file=req_doc,
                    line=1,
                    rule_id="REQUIRED_DOC_MISSING",
                    detail=f"Missing required documentation file {req_doc}",
                )
            )
            continue
        if f"v{canonical_ver}" not in txt and canonical_ver not in txt:
            violations.append(
                ParityViolation(
                    file=req_doc,
                    line=1,
                    rule_id="DOC_MISSING_ACTIVE_VERSION",
                    detail=f"Expected active version v{canonical_ver} in {req_doc}",
                )
            )
        if req_doc in ("README.md", "README.zh-CN.md") and f"@v{canonical_ver}" not in txt:
            violations.append(
                ParityViolation(
                    file=req_doc,
                    line=1,
                    rule_id="README_MISSING_INSTALL_TAG",
                    detail=f"Expected pinned install tag @v{canonical_ver} in {req_doc}",
                )
            )

    # Verify scripts/install.sh and .github/workflows/release.yml active version alignment.
    install_sh = root / "scripts" / "install.sh"
    if not install_sh.is_file() or install_sh.is_symlink():
        violations.append(
            ParityViolation(
                file="scripts/install.sh",
                line=1,
                rule_id="INSTALLER_SCRIPT_MISSING",
                detail="Missing scripts/install.sh checksum-verifying POSIX installer",
            )
        )
    else:
        inst_lines = install_sh.read_text(encoding="utf-8", errors="replace").splitlines()
        found_inst_default = False
        for idx, line in enumerate(inst_lines, start=1):
            m_def = re.match(r'^\s*DEFAULT_VERSION="v?([^"]+)"', line)
            if m_def:
                found_inst_default = True
                if m_def.group(1) != canonical_ver:
                    violations.append(
                        ParityViolation(
                            file="scripts/install.sh",
                            line=idx,
                            rule_id="VERSION_SOURCE_MISMATCH",
                            detail=f"scripts/install.sh DEFAULT_VERSION v{m_def.group(1)} != v{canonical_ver}",
                        )
                    )
            for vm in re.finditer(r"\bv?([0-9]+\.[0-9]+\.[0-9]+)\b", line):
                if vm.group(1) != canonical_ver:
                    violations.append(
                        ParityViolation(
                            file="scripts/install.sh",
                            line=idx,
                            rule_id="VERSION_SOURCE_MISMATCH",
                            detail=f"scripts/install.sh quotes {vm.group(0)} instead of v{canonical_ver}",
                        )
                    )
        if not found_inst_default:
            violations.append(
                ParityViolation(
                    file="scripts/install.sh",
                    line=1,
                    rule_id="VERSION_SOURCE_MISSING",
                    detail="Missing DEFAULT_VERSION declaration in scripts/install.sh",
                )
            )

    release_yml = root / ".github" / "workflows" / "release.yml"
    if not release_yml.is_file() or release_yml.is_symlink():
        violations.append(
            ParityViolation(
                file=".github/workflows/release.yml",
                line=1,
                rule_id="RELEASE_WORKFLOW_MISSING",
                detail="Missing .github/workflows/release.yml release pipeline",
            )
        )
    else:
        rel_lines = release_yml.read_text(encoding="utf-8", errors="replace").splitlines()
        found_rel_ver = False
        for idx, line in enumerate(rel_lines, start=1):
            for vm in re.finditer(r"\bv?(0\.0\.[0-9]+)\b", line):
                found_rel_ver = True
                if vm.group(1) != canonical_ver:
                    violations.append(
                        ParityViolation(
                            file=".github/workflows/release.yml",
                            line=idx,
                            rule_id="WORKFLOW_VERSION_MISMATCH",
                            detail=f"release.yml quotes {vm.group(0)} instead of v{canonical_ver}",
                        )
                    )
        if not found_rel_ver:
            violations.append(
                ParityViolation(
                    file=".github/workflows/release.yml",
                    line=1,
                    rule_id="WORKFLOW_VERSION_MISSING",
                    detail=f"Expected default release version v{canonical_ver} in .github/workflows/release.yml",
                )
            )

    # Scan all active .md lines for stale @v tags or stale install-command versions.
    for rel_md, txt in sorted(md_texts.items()):
        for lineno, line in _active_lines_for_markdown(rel_md, txt):
            for tm in _INSTALL_TAG_RE.finditer(line):
                tag_ver = tm.group(1)
                if tag_ver != canonical_ver:
                    violations.append(
                        ParityViolation(
                            file=rel_md,
                            line=lineno,
                            rule_id="STALE_INSTALL_TAG",
                            detail=f"Stale install tag @v{tag_ver} (expected @v{canonical_ver})",
                        )
                    )
            if _STALE_EXPLICIT_VER_RE.search(line):
                violations.append(
                    ParityViolation(
                        file=rel_md,
                        line=lineno,
                        rule_id="STALE_ACTIVE_VERSION",
                        detail=f"Stale version reference on active line (expected v{canonical_ver})",
                    )
                )
            if _INSTALL_CMD_RE.search(line):
                for vm in re.finditer(r"\bv?([0-9]+\.[0-9]+\.[0-9]+)\b", line):
                    if vm.group(1) != canonical_ver:
                        violations.append(
                            ParityViolation(
                                file=rel_md,
                                line=lineno,
                                rule_id="STALE_INSTALL_COMMAND_VERSION",
                                detail=f"Install command quotes {vm.group(0)} instead of v{canonical_ver}",
                            )
                        )

    return canonical_ver


def _is_within_root(candidate: Path, root_resolved: Path) -> bool:
    try:
        candidate.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def _validate_repo_path_token(
    root_resolved: Path,
    md_dir: Path,
    rel_md: str,
    lineno: int,
    raw_token: str,
    violations: List[ParityViolation],
) -> None:
    tok = raw_token.strip().strip("(),;:'\"[]")
    if not tok:
        return
    tok = tok.split("#", 1)[0]
    if not tok or "://" in tok or "=" in tok:
        return

    is_rel_prefixed = False
    if tok.startswith("./"):
        stripped_dot = tok[2:]
        if any(stripped_dot.startswith(p) for p in REPO_PATH_PREFIXES):
            tok = stripped_dot
    matched_prefix = any(tok.startswith(p) for p in REPO_PATH_PREFIXES)
    if not matched_prefix and tok.startswith("../"):
        prefix_names = tuple(p.rstrip("/") for p in REPO_PATH_PREFIXES)
        raw_parts = [pt for pt in tok.split("/") if pt not in ("", ".", "..")]
        if raw_parts and raw_parts[0] in prefix_names:
            norm = os.path.normpath(str(md_dir / tok))
            try:
                rel_norm = Path(norm).resolve().relative_to(root_resolved).as_posix()
                if any(rel_norm == p.rstrip("/") or rel_norm.startswith(p) for p in REPO_PATH_PREFIXES):
                    is_rel_prefixed = True
            except ValueError:
                is_rel_prefixed = False

    if not matched_prefix and not is_rel_prefixed:
        return

    has_wildcard = any(ch in tok for ch in ("*", "?", "<", ">", "{", "}"))
    if has_wildcard:
        parts = tok.split("/")
        static_parts: List[str] = []
        for part in parts:
            if any(ch in part for ch in ("*", "?", "<", ">", "{", "}")):
                break
            static_parts.append(part)
        base_dir = (md_dir if is_rel_prefixed else root_resolved).joinpath(*static_parts).resolve()
        if not _is_within_root(base_dir, root_resolved) or not base_dir.exists():
            violations.append(
                ParityViolation(
                    file=rel_md,
                    line=lineno,
                    rule_id="MISSING_REPO_PATH",
                    detail=f"Backtick path pattern base does not exist: {tok}",
                )
            )
            return
        if not is_rel_prefixed and not any(ch in tok for ch in ("<", ">", "{", "}")):
            if not list(root_resolved.glob(tok)):
                violations.append(
                    ParityViolation(
                        file=rel_md,
                        line=lineno,
                        rule_id="EMPTY_REPO_GLOB",
                        detail=f"Backtick glob matches 0 files on disk: {tok}",
                    )
                )
        return

    target = ((md_dir / tok) if is_rel_prefixed else (root_resolved / tok)).resolve()
    if not _is_within_root(target, root_resolved) or not target.exists():
        violations.append(
            ParityViolation(
                file=rel_md,
                line=lineno,
                rule_id="MISSING_REPO_PATH",
                detail=f"Referenced repository path does not exist: {tok}",
            )
        )


def _check_links_and_paths(
    root: Path,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> None:
    root_resolved = root.resolve()
    archived_patterns = tuple(
        (mod, re.compile(rf"(?<![A-Za-z0-9_/-]){re.escape(mod)}\b"))
        for mod in ARCHIVED_LAB_MODULES
    )

    for rel_md, txt in sorted(md_texts.items()):
        md_path = (root_resolved / rel_md).resolve()
        md_dir = md_path.parent
        in_fence = False
        fence_marker = ""

        for lineno, line in _active_lines_for_markdown(rel_md, txt):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                marker = stripped[:3]
                if not in_fence:
                    in_fence = True
                    fence_marker = marker
                elif stripped.startswith(fence_marker):
                    in_fence = False
                    fence_marker = ""
                continue

            if not in_fence:
                # 1. Check relative Markdown links outside inline code spans.
                masked = _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)
                for lm in _MD_LINK_RE.finditer(masked):
                    raw_target = lm.group(1).strip()
                    if not raw_target:
                        continue
                    # Strip optional Markdown link title: [text](path "title")
                    link_path = raw_target.split()[0].strip("<>")
                    if link_path.startswith(("#", "http://", "https://", "mailto:", "tel:", "data:")):
                        continue
                    clean_rel = link_path.split("#", 1)[0].split("?", 1)[0]
                    if not clean_rel:
                        continue
                    resolved = (md_dir / clean_rel).resolve()
                    if not _is_within_root(resolved, root_resolved) or not resolved.exists():
                        violations.append(
                            ParityViolation(
                                file=rel_md,
                                line=lineno,
                                rule_id="BROKEN_MARKDOWN_LINK",
                                detail=f"Broken relative Markdown link: {link_path}",
                            )
                        )

                # 2. Check backtick-referenced repository paths.
                for cm in _INLINE_CODE_RE.finditer(line):
                    span = cm.group(1)
                    for piece in re.split(r"[\s|]+", span):
                        _validate_repo_path_token(root_resolved, md_dir, rel_md, lineno, piece, violations)
            else:
                # Inside fenced code blocks, still verify explicit repo script paths (e.g. python/03_guards/*.py).
                for piece in re.split(r"[\s|\"']+", line):
                    if any(piece.startswith(p) for p in ("python/", "00_constitution/", "01_contracts/", "02_kernel/", "03_guards/", "04_cockpit/", "05_engines/", "06_playbooks/", "07_context/", "08_evolve/", "conformance/", "contrib/labs/", "scripts/")):
                        _validate_repo_path_token(root_resolved, md_dir, rel_md, lineno, piece, violations)

            # 3. Catch archived v1.x lab modules listed outside contrib/labs/ without qualification.
            if rel_md != "contrib/labs/README.md":
                for mod_name, mod_re in archived_patterns:
                    if mod_re.search(line) and "contrib/labs" not in line:
                        violations.append(
                            ParityViolation(
                                file=rel_md,
                                line=lineno,
                                rule_id="ARCHIVED_MODULE_UNQUALIFIED",
                                detail=f"Archived lab module {mod_name} referenced without contrib/labs/ path",
                            )
                        )

    # 4. Verify every layer directory with a README.md documents all its own .py / .json files.
    for layer_rel in LAYER_README_DIRS:
        readme_key = f"{layer_rel}/README.md"
        readme_txt = md_texts.get(readme_key)
        layer_dir = root_resolved / layer_rel
        if readme_txt is None or not layer_dir.is_dir():
            continue
        for entry in sorted(layer_dir.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.name in ("README.md", "__init__.py") or entry.name.startswith("."):
                continue
            if not entry.name.endswith((".py", ".json")):
                continue
            stem = entry.name[:-3] if entry.name.endswith(".py") else entry.name
            if entry.name not in readme_txt and stem not in readme_txt:
                violations.append(
                    ParityViolation(
                        file=readme_key,
                        line=1,
                        rule_id="UNDOCUMENTED_LAYER_FILE",
                        detail=f"Layer file {layer_rel}/{entry.name} is not documented in {readme_key}",
                    )
                )


def _check_counts_parity(
    md_texts: Mapping[str, str],
    wheel_scanned_files: int,
    conformance_counts: Mapping[str, int],
    violations: List[ParityViolation],
) -> None:
    expected_total = int(conformance_counts.get("total", 0))
    wheel_patterns: Dict[str, re.Pattern[str]] = {
        "README.md": re.compile(r"\(`?(\d+)`?\s+files\b|`(\d+)`\s+(?:packaged\s+|core\s+)?files\b"),
        "README.zh-CN.md": re.compile(r"\u626b\u63cf\u5305\u5185\s*`?(\d+)`?\s*\u4e2a|`(\d+)`\s*\u4e2a(?:\u6838\u5fc3)?\u6587\u4ef6"),
    }

    for doc_name in ("README.md", "README.zh-CN.md"):
        txt = md_texts.get(doc_name)
        if txt is None:
            continue

        # 1. Packaged wheel scanned_files parity.
        w_pat = wheel_patterns[doc_name]
        wheel_hits: List[Tuple[int, int]] = []
        for idx, line in enumerate(txt.splitlines(), start=1):
            if "vesper_os/" in line or "vesper doctor" in line or "wheel" in line.lower():
                for wm in w_pat.finditer(line):
                    num_str = wm.group(1) or wm.group(2)
                    if num_str is not None:
                        wheel_hits.append((idx, int(num_str)))

        if not wheel_hits:
            violations.append(
                ParityViolation(
                    file=doc_name,
                    line=1,
                    rule_id="WHEEL_SCANNED_FILES_MISSING",
                    detail=f"Expected quoted wheel scanned_files count ({wheel_scanned_files}) in {doc_name}",
                )
            )
        else:
            for lineno, quoted in wheel_hits:
                if quoted != wheel_scanned_files:
                    violations.append(
                        ParityViolation(
                            file=doc_name,
                            line=lineno,
                            rule_id="WHEEL_SCANNED_FILES_DRIFT",
                            detail=f"Quoted wheel file count {quoted} != live _vesper_build count {wheel_scanned_files}",
                        )
                    )

        # 2. Total & per-suite conformance vector count parity.
        total_ratio = f"{expected_total}/{expected_total}"
        if total_ratio not in txt:
            violations.append(
                ParityViolation(
                    file=doc_name,
                    line=1,
                    rule_id="CONFORMANCE_TOTAL_DRIFT",
                    detail=f"Expected conformance total {total_ratio} in {doc_name}",
                )
            )

        for fname, stem in CONFORMANCE_SUITES:
            exp_suite = int(conformance_counts.get(fname, 0))
            pair_re = re.compile(
                rf"`?(\d+)(?:/\d+)?`?\s*(?:[\u6761\u4e2a]\s*)?`?{re.escape(stem)}(?:_vectors(?:\.json)?)?`?"
            )
            matches = list(pair_re.finditer(txt))
            if not matches:
                violations.append(
                    ParityViolation(
                        file=doc_name,
                        line=1,
                        rule_id="CONFORMANCE_SUITE_COUNT_MISSING",
                        detail=f"Expected quoted count ({exp_suite}) for {stem} in {doc_name}",
                    )
                )
            else:
                for mm in matches:
                    got = int(mm.group(1))
                    if got != exp_suite:
                        line_no = txt.count("\n", 0, mm.start()) + 1
                        violations.append(
                            ParityViolation(
                                file=doc_name,
                                line=line_no,
                                rule_id="CONFORMANCE_SUITE_COUNT_DRIFT",
                                detail=f"Quoted {stem} vector count {got} != live count {exp_suite}",
                            )
                        )


def _load_cli_parser(root: Path) -> Optional[argparse.ArgumentParser]:
    vesper_py = root / "python" / "vesper.py"
    handlers_py = root / "python" / "02_kernel" / "_cli_handlers.py"
    if not vesper_py.is_file() or not handlers_py.is_file():
        return None
    spec = importlib.util.spec_from_file_location("vesper_doc_parity_cli_probe", str(handlers_py))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
        return mod.build_parser()
    except Exception:
        return None


def _check_cli_and_stale_m0(
    root: Path,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> None:
    # 1. Core 12 CLI entrypoints present in both README.md and README.zh-CN.md.
    for doc_name in ("README.md", "README.zh-CN.md"):
        txt = md_texts.get(doc_name)
        if txt is None:
            continue
        for cmd in CORE_CLI_COMMANDS:
            if not re.search(rf"\bvesper\s+{re.escape(cmd)}\b", txt):
                violations.append(
                    ParityViolation(
                        file=doc_name,
                        line=1,
                        rule_id="MISSING_CORE_CLI_ENTRYPOINT",
                        detail=f"Missing core CLI command 'vesper {cmd}' in {doc_name}",
                    )
                )

    # 2. Validate CLI invocations inside fenced sh/bash blocks against `build_parser()`.
    parser = _load_cli_parser(root)
    if parser is not None:
        for rel_md, txt in sorted(md_texts.items()):
            if rel_md == "CHANGELOG.md":
                continue
            in_sh = False
            buf = ""
            buf_line = 1
            for lineno, raw_line in enumerate(txt.splitlines(), start=1):
                s = raw_line.strip()
                if s.startswith("```"):
                    if not in_sh:
                        lang = s[3:].strip().lower()
                        in_sh = lang in ("sh", "bash", "shell", "zsh")
                    else:
                        in_sh = False
                    buf = ""
                    continue
                if not in_sh or not s or s.startswith("#"):
                    continue
                if not buf:
                    buf_line = lineno
                if s.endswith("\\"):
                    buf += s[:-1] + " "
                    continue
                full_cmd = (buf + s).strip()
                buf = ""
                for seg in re.split(r"&&|\|\|", full_cmd):
                    seg = seg.strip()
                    for stale_prefix in ("PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py", "python3 -B vesper.py"):
                        if seg == stale_prefix or seg.startswith(stale_prefix + " "):
                            violations.append(
                                ParityViolation(
                                    file=rel_md,
                                    line=buf_line,
                                    rule_id="MISSING_REPO_PATH",
                                    detail="Root vesper.py moved to python/vesper.py",
                                )
                            )
                            break
                    for prefix in (
                        "PYTHONDONTWRITEBYTECODE=1 python3 -B python/vesper.py",
                        "python3 -B python/vesper.py",
                        "vesper",
                    ):
                        if seg == prefix or seg.startswith(prefix + " "):
                            rest = seg[len(prefix) :].strip()
                            rest = re.sub(r">[>&]?\s*\S+$", "", rest).strip()
                            try:
                                argv = shlex.split(rest)
                            except ValueError as exc:
                                violations.append(
                                    ParityViolation(
                                        file=rel_md,
                                        line=buf_line,
                                        rule_id="INVALID_CLI_EXAMPLE",
                                        detail=f"Malformed shell quoting in CLI example: {exc}",
                                    )
                                )
                                break
                            if not argv or argv in (["-h"], ["--help"], ["--version"], ["--help-all"]):
                                break
                            sanitized = ["placeholder_val" if (a.startswith("<") and a.endswith(">")) else a for a in argv]
                            err_buf = io.StringIO()
                            old_stderr = sys.stderr
                            sys.stderr = err_buf
                            parse_error = None
                            try:
                                parser.parse_args(sanitized)
                            except ValueError as exc:
                                # The production parser raises ValueError for invalid input.
                                parse_error = str(exc)
                            except SystemExit as exc:
                                if exc.code != 0:
                                    stderr_lines = err_buf.getvalue().strip().splitlines()
                                    parse_error = stderr_lines[-1] if stderr_lines else f"exit {exc.code}"
                            finally:
                                sys.stderr = old_stderr
                            if parse_error is not None:
                                violations.append(
                                    ParityViolation(
                                        file=rel_md,
                                        line=buf_line,
                                        rule_id="INVALID_CLI_EXAMPLE",
                                        detail=f"'vesper {rest}' rejected by CLI parser: {parse_error}",
                                    )
                                )
                            break

    # 3. Zero stale M0 scaffold / "47 hook vectors" claims across active docs and Cargo manifests.
    stale_targets: List[Tuple[str, Iterable[Tuple[int, str]]]] = [
        (rel_md, _active_lines_for_markdown(rel_md, txt))
        for rel_md, txt in sorted(md_texts.items())
    ]
    cargo_files = [root / "Cargo.toml"]
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        cargo_files.extend(sorted(crates_dir.glob("*/Cargo.toml")))
    for cfile in cargo_files:
        if cfile.is_file() and not cfile.is_symlink():
            rel_c = cfile.resolve().relative_to(root.resolve()).as_posix()
            c_txt = cfile.read_text(encoding="utf-8", errors="replace")
            stale_targets.append((rel_c, list(enumerate(c_txt.splitlines(), start=1))))

    for rel_file, line_iter in stale_targets:
        for lineno, line in line_iter:
            for label, pat in _STALE_M0_PATTERNS:
                if pat.search(line):
                    violations.append(
                        ParityViolation(
                            file=rel_file,
                            line=lineno,
                            rule_id="STALE_M0_SCAFFOLD_CLAIM",
                            detail=f"Stale M0 disclaimer ({label}) found in {rel_file}",
                        )
                    )


def _check_diagrams_and_layer25(
    root: Path,
    canonical_ver: str,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> None:
    """Verify Layer 2.5 README positioning and docs/diagram_manifest.json version/SHA-256/dimensions."""
    readme_en = md_texts.get("README.md")
    if readme_en is not None:
        if "Layer 2.5" not in readme_en:
            violations.append(
                ParityViolation(
                    file="README.md",
                    line=1,
                    rule_id="README_MISSING_LAYER_2_5",
                    detail="Expected explicit 'Layer 2.5' positioning in README.md",
                )
            )
        for req_en_img in ("docs/architecture-16x9.png", "docs/architecture-3x4.png"):
            if req_en_img not in readme_en:
                violations.append(
                    ParityViolation(
                        file="README.md",
                        line=1,
                        rule_id="DIAGRAM_LOCALE_MISMATCH",
                        detail=f"README.md must embed English diagram {req_en_img}",
                    )
                )
        for bad_zh_img in ("docs/architecture-16x9.zh-CN.png", "docs/architecture-3x4.zh-CN.png"):
            if bad_zh_img in readme_en:
                violations.append(
                    ParityViolation(
                        file="README.md",
                        line=1,
                        rule_id="DIAGRAM_LOCALE_MISMATCH",
                        detail=f"README.md must not embed Chinese diagram {bad_zh_img}",
                    )
                )

    readme_zh = md_texts.get("README.zh-CN.md")
    if readme_zh is not None:
        if "2.5 \u5c42" not in readme_zh and "2.5\u5c42" not in readme_zh:
            violations.append(
                ParityViolation(
                    file="README.zh-CN.md",
                    line=1,
                    rule_id="README_MISSING_LAYER_2_5",
                    detail="Expected explicit '2.5 \\u5c42' positioning in README.zh-CN.md",
                )
            )
        for req_zh_img in ("docs/architecture-16x9.zh-CN.png", "docs/architecture-3x4.zh-CN.png"):
            if req_zh_img not in readme_zh:
                violations.append(
                    ParityViolation(
                        file="README.zh-CN.md",
                        line=1,
                        rule_id="DIAGRAM_LOCALE_MISMATCH",
                        detail=f"README.zh-CN.md must embed localized Chinese diagram {req_zh_img}",
                    )
                )
        for bad_en_img in ("docs/architecture-16x9.png", "docs/architecture-3x4.png"):
            if bad_en_img in readme_zh:
                violations.append(
                    ParityViolation(
                        file="README.zh-CN.md",
                        line=1,
                        rule_id="DIAGRAM_LOCALE_MISMATCH",
                        detail=f"README.zh-CN.md must use localized .zh-CN.png instead of English {bad_en_img}",
                    )
                )

    manifest_rel = "docs/diagram_manifest.json"
    manifest_path = root / "docs" / "diagram_manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=1,
                rule_id="DIAGRAM_MANIFEST_MISSING",
                detail="Missing docs/diagram_manifest.json locking architecture PNG version and SHA-256",
            )
        )
        return

    raw_manifest = manifest_path.read_bytes()
    if any(b >= 128 for b in raw_manifest):
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=1,
                rule_id="DIAGRAM_MANIFEST_NON_ASCII",
                detail="docs/diagram_manifest.json must be pure ASCII",
            )
        )
    try:
        doc = json.loads(raw_manifest.decode("utf-8", errors="replace"))
    except ValueError as exc:
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=1,
                rule_id="DIAGRAM_MANIFEST_INVALID",
                detail=f"Invalid JSON in docs/diagram_manifest.json: {exc}",
            )
        )
        return

    if not isinstance(doc, dict):
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=1,
                rule_id="DIAGRAM_MANIFEST_INVALID",
                detail="docs/diagram_manifest.json root must be a JSON object",
            )
        )
        return

    m_ver = str(doc.get("version", "")).strip()
    if canonical_ver and m_ver != canonical_ver:
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=2,
                rule_id="DIAGRAM_MANIFEST_VERSION_DRIFT",
                detail=f"Diagram manifest version {m_ver!r} != active version {canonical_ver!r}",
            )
        )

    pos = str(doc.get("positioning", ""))
    if "Layer 2.5" not in pos:
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=3,
                rule_id="DIAGRAM_MANIFEST_POSITIONING_DRIFT",
                detail="Diagram manifest 'positioning' must specify 'Layer 2.5'",
            )
        )

    diagrams = doc.get("diagrams")
    if not isinstance(diagrams, dict):
        violations.append(
            ParityViolation(
                file=manifest_rel,
                line=4,
                rule_id="DIAGRAM_MANIFEST_INVALID",
                detail="Diagram manifest 'diagrams' must be an object",
            )
        )
        return

    for req_png in REQUIRED_DIAGRAMS:
        entry = diagrams.get(req_png)
        if not isinstance(entry, dict):
            violations.append(
                ParityViolation(
                    file=manifest_rel,
                    line=4,
                    rule_id="DIAGRAM_ENTRY_MISSING",
                    detail=f"Missing diagram entry for {req_png} in docs/diagram_manifest.json",
                )
            )
            continue
        png_path = root / req_png
        if not png_path.is_file() or png_path.is_symlink():
            violations.append(
                ParityViolation(
                    file=req_png,
                    line=1,
                    rule_id="DIAGRAM_FILE_MISSING",
                    detail=f"Missing architecture diagram file {req_png}",
                )
            )
            continue
        png_bytes = png_path.read_bytes()
        if len(png_bytes) < 24 or png_bytes[:8] != _PNG_SIGNATURE or png_bytes[12:16] != b"IHDR":
            violations.append(
                ParityViolation(
                    file=req_png,
                    line=1,
                    rule_id="DIAGRAM_INVALID_PNG",
                    detail=f"{req_png} does not have a valid PNG IHDR header",
                )
            )
            continue
        width, height = struct.unpack(">II", png_bytes[16:24])
        exp_w = entry.get("width")
        exp_h = entry.get("height")
        if (width, height) != (exp_w, exp_h):
            violations.append(
                ParityViolation(
                    file=req_png,
                    line=1,
                    rule_id="DIAGRAM_DIMENSION_DRIFT",
                    detail=f"{req_png} PNG dimensions {width}x{height} != manifest {exp_w}x{exp_h}",
                )
            )
        actual_sha = hashlib.sha256(png_bytes).hexdigest()
        exp_sha = str(entry.get("sha256", "")).strip().lower()
        if actual_sha != exp_sha:
            violations.append(
                ParityViolation(
                    file=req_png,
                    line=1,
                    rule_id="DIAGRAM_SHA256_DRIFT",
                    detail=f"{req_png} SHA-256 {actual_sha[:16]}... != manifest {exp_sha[:16]}...",
                )
            )


def _check_repo_layout_hygiene(root: Path, violations: List[ParityViolation]) -> None:
    """Forbid root-level `0[0-9]_*` directories, root `vesper.py`/`_vesper_build.py`, and `test_v[1-9]*` test files."""
    try:
        top_entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        top_entries = []

    for entry in top_entries:
        if _ROOT_NUMBERED_LAYER_RE.match(entry.name):
            violations.append(
                ParityViolation(
                    file=entry.name,
                    line=1,
                    rule_id="FORBIDDEN_ROOT_LAYER_DIR",
                    detail=f"Numbered Python layer directory {entry.name!r} must live under python/, not repository root",
                )
            )
        elif entry.name in ("vesper.py", "_vesper_build.py"):
            violations.append(
                ParityViolation(
                    file=entry.name,
                    line=1,
                    rule_id="FORBIDDEN_ROOT_PYTHON_ENTRY",
                    detail=f"Root Python entry {entry.name!r} must live under python/",
                )
            )

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIR_NAMES and not d.startswith(".git") and not d.endswith(".egg-info")
        )
        for fname in sorted(filenames):
            if _LEGACY_TEST_FILENAME_RE.match(fname):
                fpath = Path(dirpath) / fname
                rel = fpath.resolve().relative_to(root.resolve()).as_posix()
                violations.append(
                    ParityViolation(
                        file=rel,
                        line=1,
                        rule_id="LEGACY_VERSION_PREFIXED_TEST",
                        detail=f"Legacy version-prefixed test filename {fname!r} is forbidden; use capability-descriptive names",
                    )
                )


def scan_doc_parity(root: Path) -> ParityReport:
    """Run all mechanical documentation and version parity gates on `root`."""
    root_resolved = Path(root).resolve()
    violations: List[ParityViolation] = []

    _check_repo_layout_hygiene(root_resolved, violations)

    md_files = _collect_markdown_files(root_resolved)
    md_texts: Dict[str, str] = {}
    for fpath in md_files:
        rel = fpath.resolve().relative_to(root_resolved).as_posix()
        md_texts[rel] = fpath.read_text(encoding="utf-8", errors="replace")

    version = _check_version_parity(root_resolved, md_texts, violations)
    _check_links_and_paths(root_resolved, md_texts, violations)
    wheel_scanned = _compute_wheel_scanned_files(root_resolved, violations)
    conf_counts = _compute_conformance_counts(root_resolved, violations)
    _check_counts_parity(md_texts, wheel_scanned, conf_counts, violations)
    _check_cli_and_stale_m0(root_resolved, md_texts, violations)
    _check_diagrams_and_layer25(root_resolved, version, md_texts, violations)

    return ParityReport(
        version=version,
        wheel_scanned_files=wheel_scanned,
        conformance_counts=conf_counts,
        scanned_markdown_files=len(md_texts),
        violations=tuple(violations),
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="VesperOS Documentation & Version Parity Mechanical Gate."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Target repository root to audit (defaults to repository root).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON parity report.",
    )
    args = parser.parse_args(argv)
    if not args.root.is_dir():
        print(f"error: repository root does not exist: {args.root}", file=sys.stderr)
        return 2

    report = scan_doc_parity(args.root)
    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=True, indent=2))
    else:
        if report.ok:
            print(
                f"Doc parity PASS (version={report.version}, "
                f"wheel_scanned_files={report.wheel_scanned_files}, "
                f"conformance_total={report.conformance_counts.get('total', 0)}, "
                f"markdown_files={report.scanned_markdown_files})"
            )
        else:
            for violation in report.violations:
                print(violation.format_line())

    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
