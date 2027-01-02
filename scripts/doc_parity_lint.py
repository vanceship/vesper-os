#!/usr/bin/env python3
"""VesperOS Pure-Rust Documentation & Version Parity Mechanical Gate (`scripts/doc_parity_lint.py`).

100% Python 3.9+ stdlib, pure ASCII (`byte < 128`), zero external dependencies,
and zero network stdlib imports.

Mechanically verifies on every test and CI run:
  (a) `FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION`: fails closed if `python/`,
      `pyproject.toml`, `contrib/`, `setup.py`, root `0[0-9]_*`, or stale
      `pip install` / `uv tool install` / `python/02_kernel` runtime claims appear.
  (b) Active version parity across `Cargo.toml`, `scripts/install.sh`,
      `.github/workflows/release.yml`, `README.md`, `README.zh-CN.md`,
      `docs/HOOK_PROTOCOL.md`, `docs/INSTALL_AND_LIFECYCLE.md`,
      `docs/diagram_manifest.json`, and `CHANGELOG.md` top release section.
  (c) Every relative Markdown link `[...](rel_path)` and backtick-referenced repo
      path across active `.md` files resolves to a real file/directory on disk.
  (d) Quoted conformance vector counts (`189/189` total + `68`, `30`, `32`, `17`,
      `14`, `12`, `16`) in `README.md` & `README.zh-CN.md` match live
      `conformance/*.json` vector counts dynamically.
  (e) Both `README.md` and `README.zh-CN.md` cover all 6 primary porcelain CLI
      commands (`activate`, `deactivate`, `uninstall`, `doctor`, `tx`, `rules`),
      all `vesper ...` code examples parse against the pure-Rust CLI reference
      grammar, and all 4 localized Retina Layer 2.5 PNGs match `diagram_manifest.json`.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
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

CONFORMANCE_SUITES: Tuple[Tuple[str, str], ...] = (
    ("hook_guard_vectors.json", "hook_guard"),
    ("pager_exec_vectors.json", "pager_exec"),
    ("policy_ir_vectors.json", "policy_ir"),
    ("cockpit_http_vectors.json", "cockpit_http"),
    ("ablate_scoring_vectors.json", "ablate_scoring"),
    ("vtx_vectors.json", "vtx"),
    ("lifecycle_vectors.json", "lifecycle"),
)

PORCELAIN_CLI_COMMANDS: Tuple[str, ...] = (
    "activate",
    "deactivate",
    "uninstall",
    "doctor",
    "tx",
    "rules",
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
    "crates/",
    "conformance/",
    "docs/",
    "scripts/",
    "tests/",
    ".github/",
)

FORBIDDEN_PYTHON_ROOT_ENTRIES: frozenset[str] = frozenset(
    {
        "python",
        "contrib",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "vesper.py",
        "_vesper_build.py",
    }
)

_FORBIDDEN_PYTHON_CLAIM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pip_or_uv_install", re.compile(r"\b(?:pipx?\s+install|uv\s+tool\s+install)\b", re.IGNORECASE)),
    (
        "retired_python_layer_path",
        re.compile(r"\bpython/(?:0[0-9]_[A-Za-z0-9_]+|vesper\.py|_vesper_build\.py)\b"),
    ),
    ("retired_contrib_or_packaging", re.compile(r"\b(?:contrib/labs|pyproject\.toml|setup\.py|vesper_os-[0-9][^\s`]*\.whl)\b")),
    ("retired_python_control_plane_claim", re.compile(r"\bPython\s+(?:3\.9\+\s+)?stdlib\s+control\s+plane\b", re.IGNORECASE)),
)

REQUIRED_DIAGRAMS: Tuple[str, ...] = (
    "docs/architecture-16x9.png",
    "docs/architecture-3x4.png",
    "docs/architecture-16x9.zh-CN.png",
    "docs/architecture-3x4.zh-CN.png",
)

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_CHANGELOG_SECTION_RE = re.compile(r"^## \[([^\]]+)\]")
_INSTALL_TAG_RE = re.compile(
    r"(?:@v|releases/download/v|--branch\s+v)([0-9]+\.[0-9]+\.[0-9A-Za-z._-]*)"
)
_INSTALL_CMD_RE = re.compile(r"\b(?:sh\s+install\.sh|install\.sh\s+--version|cargo\s+install)\b")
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
    porcelain_commands_count: int
    conformance_counts: Dict[str, int]
    scanned_markdown_files: int
    violations: Tuple[ParityViolation, ...]

    @property
    def ok(self) -> bool:
        return len(self.violations) == 0

    @property
    def wheel_scanned_files(self) -> int:
        return 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "version": self.version,
            "porcelain_commands_count": self.porcelain_commands_count,
            "wheel_scanned_files": 0,
            "conformance_counts": dict(self.conformance_counts),
            "scanned_markdown_files": self.scanned_markdown_files,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
        }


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


def _check_python_runtime_retirement(
    root: Path,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> None:
    """Enforce FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION across filesystem, active docs, and CI workflows."""
    try:
        top_entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        top_entries = []

    for entry in top_entries:
        if entry.name in FORBIDDEN_PYTHON_ROOT_ENTRIES:
            violations.append(
                ParityViolation(
                    file=entry.name,
                    line=1,
                    rule_id="FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION",
                    detail=f"Retired Python runtime/packaging artifact {entry.name!r} is forbidden in pure-Rust single-engine repo",
                )
            )
        if entry.name in ("vesper.py", "_vesper_build.py"):
            violations.append(
                ParityViolation(
                    file=entry.name,
                    line=1,
                    rule_id="FORBIDDEN_ROOT_PYTHON_ENTRY",
                    detail=f"Root Python entry {entry.name!r} is forbidden",
                )
            )
        if _ROOT_NUMBERED_LAYER_RE.match(entry.name):
            violations.append(
                ParityViolation(
                    file=entry.name,
                    line=1,
                    rule_id="FORBIDDEN_ROOT_LAYER_DIR",
                    detail=f"Numbered Python layer directory {entry.name!r} is forbidden",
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

    scan_targets: List[Tuple[str, List[Tuple[int, str]]]] = [
        (rel_md, _active_lines_for_markdown(rel_md, txt))
        for rel_md, txt in sorted(md_texts.items())
        if rel_md != "CHANGELOG.md"
    ]
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        for wf in sorted(wf_dir.glob("*.yml")):
            if wf.is_file() and not wf.is_symlink():
                rel_wf = wf.resolve().relative_to(root.resolve()).as_posix()
                wf_lines = wf.read_text(encoding="utf-8", errors="replace").splitlines()
                scan_targets.append((rel_wf, list(enumerate(wf_lines, start=1))))

    for rel_file, line_pairs in scan_targets:
        for lineno, line in line_pairs:
            for label, pat in _FORBIDDEN_PYTHON_CLAIM_PATTERNS:
                if pat.search(line):
                    violations.append(
                        ParityViolation(
                            file=rel_file,
                            line=lineno,
                            rule_id="FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION",
                            detail=f"Stale Python runtime/packaging reference ({label}) found in {rel_file}",
                        )
                    )


def _check_version_parity(
    root: Path,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> str:
    cargo_ver, cargo_line = _extract_toml_section_key(
        root / "Cargo.toml",
        ("workspace.package", "package"),
        "version",
    )
    if not cargo_ver:
        violations.append(
            ParityViolation(
                file="Cargo.toml",
                line=cargo_line,
                rule_id="VERSION_SOURCE_MISSING",
                detail="Missing active version declaration in Cargo.toml",
            )
        )
        return ""

    canonical_ver = cargo_ver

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
        if req_doc in ("README.md", "README.zh-CN.md"):
            if (
                f"releases/download/v{canonical_ver}/" not in txt
                and f"@v{canonical_ver}" not in txt
                and f"--version v{canonical_ver}" not in txt
            ):
                violations.append(
                    ParityViolation(
                        file=req_doc,
                        line=1,
                        rule_id="README_MISSING_INSTALL_TAG",
                        detail=f"Expected pinned release tag v{canonical_ver} in {req_doc}",
                    )
                )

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
                            detail=f"Stale install tag v{tag_ver} (expected v{canonical_ver})",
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

    all_prefixes = REPO_PATH_PREFIXES + (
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
        "contrib/",
    )

    is_rel_prefixed = False
    if tok.startswith("./"):
        stripped_dot = tok[2:]
        if any(stripped_dot.startswith(p) for p in all_prefixes):
            tok = stripped_dot
    matched_prefix = any(tok.startswith(p) for p in all_prefixes)
    if not matched_prefix and tok.startswith("../"):
        prefix_names = tuple(p.rstrip("/") for p in all_prefixes)
        raw_parts = [pt for pt in tok.split("/") if pt not in ("", ".", "..")]
        if raw_parts and raw_parts[0] in prefix_names:
            norm = os.path.normpath(str(md_dir / tok))
            try:
                rel_norm = Path(norm).resolve().relative_to(root_resolved).as_posix()
                if any(rel_norm == p.rstrip("/") or rel_norm.startswith(p) for p in all_prefixes):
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
        if rel_md == "CHANGELOG.md":
            continue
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
                masked = _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)
                for lm in _MD_LINK_RE.finditer(masked):
                    raw_target = lm.group(1).strip()
                    if not raw_target:
                        continue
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

                for cm in _INLINE_CODE_RE.finditer(line):
                    span = cm.group(1)
                    for piece in re.split(r"[\s|]+", span):
                        _validate_repo_path_token(root_resolved, md_dir, rel_md, lineno, piece, violations)
            else:
                for piece in re.split(r"[\s|\"']+", line):
                    if any(
                        piece.startswith(p)
                        for p in (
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
                            "conformance/",
                            "contrib/",
                            "scripts/",
                            "crates/",
                        )
                    ):
                        _validate_repo_path_token(root_resolved, md_dir, rel_md, lineno, piece, violations)

            for mod_name, mod_re in archived_patterns:
                if mod_re.search(line):
                    violations.append(
                        ParityViolation(
                            file=rel_md,
                            line=lineno,
                            rule_id="ARCHIVED_MODULE_UNQUALIFIED",
                            detail=f"Retired lab module {mod_name} referenced in active pure-Rust docs",
                        )
                    )


def _check_counts_parity(
    md_texts: Mapping[str, str],
    conformance_counts: Mapping[str, int],
    violations: List[ParityViolation],
) -> None:
    expected_total = int(conformance_counts.get("total", 0))

    for doc_name in ("README.md", "README.zh-CN.md"):
        txt = md_texts.get(doc_name)
        if txt is None:
            continue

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


class _CliGrammarError(ValueError):
    """Raised when a documentation `vesper ...` command fails Clap grammar validation."""


class _StrictCliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliGrammarError(message)


def _build_pure_rust_reference_parser() -> argparse.ArgumentParser:
    """Pure-stdlib mirror of `crates/vesper/src/main.rs` Clap grammar for doc validation."""
    root = _StrictCliParser(prog="vesper", add_help=False)
    root.add_argument("--state-dir")
    root.add_argument("--json", action="store_true")
    root.add_argument("-h", "--help", action="store_true")
    root.add_argument("--help-all", action="store_true")
    root.add_argument("-V", "--version", action="store_true")

    sub = root.add_subparsers(dest="cmd", parser_class=_StrictCliParser)

    p_act = sub.add_parser("activate", add_help=False)
    p_act.add_argument("--host", default="all")
    p_act.add_argument("--home")
    p_act.add_argument("--bin-path")
    p_act.add_argument("--shims", action="store_true")
    p_act.add_argument("--bin-dir")
    p_act.add_argument("--policy")
    p_act.add_argument("--preset")
    p_act.add_argument("--rule-ledger")
    p_act.add_argument("--pin-file")
    p_act.add_argument("--no-profile", action="store_true")
    p_act.add_argument("--update-profile", action="store_true")
    p_act.add_argument("--force", action="store_true")
    p_act.add_argument("--state-dir")
    p_act.add_argument("--dry-run", action="store_true")
    p_act.add_argument("--json", action="store_true")
    p_act.add_argument("-h", "--help", action="store_true")

    for dname in ("deactivate", "disable"):
        p_dea = sub.add_parser(dname, add_help=False)
        p_dea.add_argument("--host", default="all")
        p_dea.add_argument("--home")
        p_dea.add_argument("--shims", action="store_true")
        p_dea.add_argument("--bin-dir")
        p_dea.add_argument("--pin-file")
        p_dea.add_argument("--state-dir")
        p_dea.add_argument("--dry-run", action="store_true")
        p_dea.add_argument("--json", action="store_true")
        p_dea.add_argument("-h", "--help", action="store_true")

    p_uni = sub.add_parser("uninstall", add_help=False)
    p_uni.add_argument("--home")
    p_uni.add_argument("--bin-dir")
    p_uni.add_argument("--state-dir")
    p_uni.add_argument("--purge-data", action="store_true")
    p_uni.add_argument("--dry-run", action="store_true")
    p_uni.add_argument("--json", action="store_true")
    p_uni.add_argument("-h", "--help", action="store_true")

    p_doc = sub.add_parser("doctor", add_help=False)
    p_doc.add_argument("--state-dir")
    p_doc.add_argument("--json", action="store_true")
    p_doc.add_argument("-h", "--help", action="store_true")

    p_tx = sub.add_parser("tx", add_help=False)
    p_tx.add_argument("--state-dir")
    p_tx.add_argument("--json", action="store_true")
    p_tx.add_argument("-h", "--help", action="store_true")
    tx_sub = p_tx.add_subparsers(dest="tx_cmd", required=True, parser_class=_StrictCliParser)

    p_tx_run = tx_sub.add_parser("run", add_help=False)
    p_tx_run.add_argument("--tier", default="L1")
    p_tx_run.add_argument("--workspace")
    p_tx_run.add_argument("--max-deletes", type=int, default=25)
    p_tx_run.add_argument("--depends-on", action="append", default=[])
    p_tx_run.add_argument("--threshold-bytes", type=int, default=4096)
    p_tx_run.add_argument("--threshold-lines", type=int, default=80)
    p_tx_run.add_argument("--force-fold", action="store_true")
    p_tx_run.add_argument("--tx-id")
    p_tx_run.add_argument("--state-dir")
    p_tx_run.add_argument("--json", action="store_true")
    p_tx_run.add_argument("argv", nargs=argparse.REMAINDER)

    p_tx_undo = tx_sub.add_parser("undo", add_help=False)
    p_tx_undo.add_argument("tx_id")
    p_tx_undo.add_argument("--workspace")
    p_tx_undo.add_argument("--dry-run", action="store_true")
    p_tx_undo.add_argument("--verify-cmd")
    p_tx_undo.add_argument("--force", action="store_true")
    p_tx_undo.add_argument("--state-dir")
    p_tx_undo.add_argument("--json", action="store_true")

    p_tx_read = tx_sub.add_parser("read", add_help=False)
    p_tx_read.add_argument("tx_id")
    p_tx_read.add_argument("--lines")
    p_tx_read.add_argument("--grep")
    p_tx_read.add_argument("--max-bytes", type=int, default=0)
    p_tx_read.add_argument("--verify", action="store_true")
    p_tx_read.add_argument("--state-dir")
    p_tx_read.add_argument("--json", action="store_true")

    p_tx_st = tx_sub.add_parser("status", add_help=False)
    p_tx_st.add_argument("--workspace")
    p_tx_st.add_argument("--limit", type=int, default=20)
    p_tx_st.add_argument("--state-dir")
    p_tx_st.add_argument("--json", action="store_true")

    p_rules = sub.add_parser("rules", add_help=False)
    p_rules.add_argument("--workspace", "--repo")
    p_rules.add_argument("--file", action="append", default=[])
    p_rules.add_argument("--ledger")
    p_rules.add_argument("--workspace-only", action="store_true")
    p_rules.add_argument("--all", action="store_true")
    p_rules.add_argument("--diff", action="store_true")
    p_rules.add_argument("--svg")
    p_rules.add_argument("--state-dir")
    p_rules.add_argument("--json", action="store_true")
    p_rules.add_argument("-h", "--help", action="store_true")
    p_rules.add_argument("rules_args", nargs="*")

    p_hook = sub.add_parser("hook", add_help=False)
    p_hook.add_argument("host")
    p_hook.add_argument("--json", action="store_true")
    p_hook.add_argument("-h", "--help", action="store_true")

    for ename in ("exec", "run"):
        p_ex = sub.add_parser(ename, add_help=False)
        p_ex.add_argument("--force-fold", action="store_true")
        p_ex.add_argument("--allow-retry", action="store_true")
        p_ex.add_argument("--threshold-bytes", type=int, default=4096)
        p_ex.add_argument("--threshold-lines", type=int, default=80)
        p_ex.add_argument("--state-dir")
        p_ex.add_argument("--json", action="store_true")
        p_ex.add_argument("--json-meta", action="store_true")
        p_ex.add_argument("argv", nargs=argparse.REMAINDER)

    p_pg = sub.add_parser("page", add_help=False)
    p_pg.add_argument("page_id")
    p_pg.add_argument("--lines")
    p_pg.add_argument("--grep")
    p_pg.add_argument("--raw", action="store_true")
    p_pg.add_argument("--verify", action="store_true")
    p_pg.add_argument("--max-bytes", type=int, default=0)
    p_pg.add_argument("--state-dir")
    p_pg.add_argument("--json", action="store_true")

    p_sr = sub.add_parser("search", add_help=False)
    p_sr.add_argument("query")
    p_sr.add_argument("--ref")
    p_sr.add_argument("--limit", type=int, default=10)
    p_sr.add_argument("--state-dir")
    p_sr.add_argument("--json", action="store_true")

    p_up = sub.add_parser("up", add_help=False)
    p_up.add_argument("--sessions-dir")
    p_up.add_argument("--days", type=int, default=7)
    p_up.add_argument("--state-dir")
    p_up.add_argument("--json", action="store_true")

    for cname in ("card", "gain"):
        p_cd = sub.add_parser(cname, add_help=False)
        p_cd.add_argument("--svg")
        p_cd.add_argument("--state-dir")
        p_cd.add_argument("--json", action="store_true")

    p_top = sub.add_parser("top", add_help=False)
    p_top.add_argument("--once", action="store_true")
    p_top.add_argument("--state-dir")
    p_top.add_argument("--json", action="store_true")

    p_rw = sub.add_parser("rewind", add_help=False)
    p_rw.add_argument("--list", action="store_true")
    p_rw.add_argument("--state-dir")
    p_rw.add_argument("--json", action="store_true")

    p_sh = sub.add_parser("shims", add_help=False)
    p_sh.add_argument("--state-dir")
    p_sh.add_argument("--json", action="store_true")
    p_sh.add_argument("-h", "--help", action="store_true")
    sh_sub = p_sh.add_subparsers(dest="shims_cmd", required=True, parser_class=_StrictCliParser)

    p_sh_inst = sh_sub.add_parser("install", add_help=False)
    p_sh_inst.add_argument("--bin-dir")
    p_sh_inst.add_argument("--policy")
    p_sh_inst.add_argument("--preset", default="recommended")
    p_sh_inst.add_argument("--rule-ledger")
    p_sh_inst.add_argument("--bin-path")
    p_sh_inst.add_argument("--pin-file")
    p_sh_inst.add_argument("--home")
    p_sh_inst.add_argument("--no-profile", action="store_true")
    p_sh_inst.add_argument("--update-profile", action="store_true")
    p_sh_inst.add_argument("--force", action="store_true")
    p_sh_inst.add_argument("--dry-run", action="store_true")
    p_sh_inst.add_argument("--state-dir")
    p_sh_inst.add_argument("--json", action="store_true")

    p_sh_st = sh_sub.add_parser("status", add_help=False)
    p_sh_st.add_argument("--bin-dir")
    p_sh_st.add_argument("--pin-file")
    p_sh_st.add_argument("--state-dir")
    p_sh_st.add_argument("--json", action="store_true")

    p_sh_un = sh_sub.add_parser("uninstall", add_help=False)
    p_sh_un.add_argument("--bin-dir")
    p_sh_un.add_argument("--pin-file")
    p_sh_un.add_argument("--home")
    p_sh_un.add_argument("--dry-run", action="store_true")
    p_sh_un.add_argument("--state-dir")
    p_sh_un.add_argument("--json", action="store_true")

    p_aud = sub.add_parser("audit", add_help=False)
    p_aud.add_argument("--bin-dir")
    p_aud.add_argument("--policy")
    p_aud.add_argument("--rule-ledger")
    p_aud.add_argument("--pin-file")
    p_aud.add_argument("--state-dir")
    p_aud.add_argument("--json", action="store_true")
    p_aud.add_argument("-h", "--help", action="store_true")

    p_har = sub.add_parser("harden", add_help=False)
    p_har.add_argument("--level", default="l1")
    p_har.add_argument("--unlock", action="store_true")
    p_har.add_argument("--bin-dir")
    p_har.add_argument("--pin-file")
    p_har.add_argument("--state-dir")
    p_har.add_argument("--json", action="store_true")
    p_har.add_argument("-h", "--help", action="store_true")

    return root


def _build_rules_subcommand_parser() -> argparse.ArgumentParser:
    """Validate optional `vesper rules <subcommand>` flags against pure-Rust Clap grammar."""
    p = _StrictCliParser(prog="vesper rules", add_help=False)
    sub = p.add_subparsers(dest="rules_sub", required=True, parser_class=_StrictCliParser)

    def _add_rules_globals(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--workspace", "--repo")
        sp.add_argument("--file", action="append", default=[])
        sp.add_argument("--ledger")
        sp.add_argument("--workspace-only", action="store_true")
        sp.add_argument("--all", action="store_true")
        sp.add_argument("--diff", action="store_true")
        sp.add_argument("--svg")
        sp.add_argument("--state-dir")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("-h", "--help", action="store_true")

    for simple_sub in ("list", "report"):
        sp = sub.add_parser(simple_sub, add_help=False)
        _add_rules_globals(sp)

    p_scan = sub.add_parser("scan", add_help=False)
    _add_rules_globals(p_scan)
    p_scan.add_argument("files", nargs="*")

    p_ver = sub.add_parser("verify", add_help=False)
    _add_rules_globals(p_ver)
    p_ver.add_argument("--rule-ledger")
    p_ver.add_argument("--fix", action="store_true")

    p_cmp = sub.add_parser("compile", add_help=False)
    _add_rules_globals(p_cmp)
    p_cmp.add_argument("--input")
    p_cmp.add_argument("--spec")
    p_cmp.add_argument("--from-prose", "--clause")
    p_cmp.add_argument("--rule-id")
    p_cmp.add_argument("--title")
    p_cmp.add_argument("--out", "--output")

    p_app = sub.add_parser("apply", add_help=False)
    _add_rules_globals(p_app)
    p_app.add_argument("--compiled", "--spec", "--input")
    p_app.add_argument("--rule-ledger")
    p_app.add_argument("--rule-id")
    p_app.add_argument("--status", default="staged")
    p_app.add_argument("--dry-run", action="store_true")

    p_gat = sub.add_parser("gate", add_help=False)
    _add_rules_globals(p_gat)
    p_gat.add_argument("--rule-ledger")
    p_gat.add_argument("--rule-id")
    p_gat.add_argument("--receipt-out")
    p_gat.add_argument("--token-out", "--approval-token-out")
    p_gat.add_argument("--min-mutation-score", type=float, default=0.80)

    p_pro = sub.add_parser("promote", add_help=False)
    _add_rules_globals(p_pro)
    p_pro.add_argument("--rule-id", required=True)
    p_pro.add_argument("--rule-ledger")
    p_pro.add_argument("--gate-receipt")
    p_pro.add_argument("--approval-token-file", "--token")

    p_dem = sub.add_parser("demote", add_help=False)
    _add_rules_globals(p_dem)
    p_dem.add_argument("--rule-id", required=True)
    p_dem.add_argument("--rule-ledger")
    p_dem.add_argument("--status", default="demoted")
    p_dem.add_argument("--reason")

    p_shw = sub.add_parser("show", add_help=False)
    _add_rules_globals(p_shw)
    p_shw.add_argument("rule_id")
    p_shw.add_argument("--rule-ledger")

    return p


def _split_shell_segments_quote_aware(cmd: str) -> List[str]:
    out: List[str] = []
    cur: List[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if escaped:
            cur.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            cur.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            cur.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            cur.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if cmd[i : i + 2] in ("&&", "||"):
                out.append("".join(cur))
                cur = []
                i += 2
                continue
            if ch == ";":
                out.append("".join(cur))
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def _check_cli_and_stale_m0(
    root: Path,
    md_texts: Mapping[str, str],
    violations: List[ParityViolation],
) -> None:
    for doc_name in ("README.md", "README.zh-CN.md"):
        txt = md_texts.get(doc_name)
        if txt is None:
            continue
        for cmd in PORCELAIN_CLI_COMMANDS:
            if not re.search(rf"\bvesper\s+{re.escape(cmd)}\b", txt):
                violations.append(
                    ParityViolation(
                        file=doc_name,
                        line=1,
                        rule_id="MISSING_CORE_CLI_ENTRYPOINT",
                        detail=f"Missing porcelain CLI command 'vesper {cmd}' in {doc_name}",
                    )
                )

    parser = _build_pure_rust_reference_parser()
    rules_sub_parser = _build_rules_subcommand_parser()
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
            for seg in _split_shell_segments_quote_aware(full_cmd):
                seg = seg.strip()
                if seg.startswith("(") or seg.startswith(")"):
                    seg = seg.strip("()").strip()
                for prefix in ("./target/release/vesper", "target/release/vesper", "vesper"):
                    if seg == prefix or seg.startswith(prefix + " "):
                        rest = seg[len(prefix) :].strip()
                        rest = re.sub(r"\|\s*.*$", "", rest).strip()
                        rest = re.sub(r"<[<\s]*\S+$", "", rest).strip()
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
                        if not argv or argv in (["-h"], ["--help"], ["--version"], ["-V"], ["--help-all"]):
                            break
                        sanitized = [
                            "placeholder_val" if (a.startswith("<") and a.endswith(">")) else a
                            for a in argv
                        ]
                        if "--" in sanitized:
                            dd = sanitized.index("--")
                            sanitized = sanitized[:dd] + ["placeholder_cmd"]
                        err_buf = io.StringIO()
                        old_stderr = sys.stderr
                        sys.stderr = err_buf
                        parse_error = None
                        try:
                            rules_subs = {
                                "list",
                                "report",
                                "scan",
                                "verify",
                                "compile",
                                "apply",
                                "gate",
                                "promote",
                                "demote",
                                "show",
                            }
                            if (
                                sanitized
                                and sanitized[0] == "rules"
                                and any(tok in rules_subs for tok in sanitized[1:])
                            ):
                                rules_sub_parser.parse_args(sanitized[1:])
                            else:
                                ns = parser.parse_args(sanitized)
                                if getattr(ns, "cmd", None) is None and not (
                                    getattr(ns, "help", False)
                                    or getattr(ns, "help_all", False)
                                    or getattr(ns, "version", False)
                                ):
                                    parse_error = "missing subcommand"
                                elif getattr(ns, "cmd", None) == "rules" and getattr(
                                    ns, "rules_args", None
                                ):
                                    rules_sub_parser.parse_args(ns.rules_args)
                        except ValueError as exc:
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
                                    detail=f"'vesper {rest}' rejected by pure-Rust CLI grammar: {parse_error}",
                                )
                            )
                        break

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


def scan_doc_parity(root: Path) -> ParityReport:
    """Run all mechanical documentation and version parity gates on `root`."""
    root_resolved = Path(root).resolve()
    violations: List[ParityViolation] = []

    md_files = _collect_markdown_files(root_resolved)
    md_texts: Dict[str, str] = {}
    for fpath in md_files:
        rel = fpath.resolve().relative_to(root_resolved).as_posix()
        md_texts[rel] = fpath.read_text(encoding="utf-8", errors="replace")

    _check_python_runtime_retirement(root_resolved, md_texts, violations)
    version = _check_version_parity(root_resolved, md_texts, violations)
    _check_links_and_paths(root_resolved, md_texts, violations)
    conf_counts = _compute_conformance_counts(root_resolved, violations)
    _check_counts_parity(md_texts, conf_counts, violations)
    _check_cli_and_stale_m0(root_resolved, md_texts, violations)
    _check_diagrams_and_layer25(root_resolved, version, md_texts, violations)

    return ParityReport(
        version=version,
        porcelain_commands_count=len(PORCELAIN_CLI_COMMANDS),
        conformance_counts=conf_counts,
        scanned_markdown_files=len(md_texts),
        violations=tuple(violations),
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="VesperOS Pure-Rust Documentation & Version Parity Mechanical Gate."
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
                f"porcelain_commands={report.porcelain_commands_count}, "
                f"conformance_total={report.conformance_counts.get('total', 0)}, "
                f"markdown_files={report.scanned_markdown_files})"
            )
        else:
            for violation in report.violations:
                print(violation.format_line())

    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
