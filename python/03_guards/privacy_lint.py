#!/usr/bin/env python3
"""VesperOS Day-1 Zero-Privacy Lint Guard (`03_guards/privacy_lint.py`).

Pure-stdlib repository scanner enforcing zero personal paths, zero leaked
credentials/private keys, and optional external plain or SHA-256 blocklists
without embedding any real sensitive strings in source code.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Iterable, List, Optional, Sequence, Set, Tuple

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
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

SKIP_FILE_NAMES: frozenset[str] = frozenset({".DS_Store"})
SKIP_SUFFIXES: Tuple[str, ...] = (".pyc", ".pyo", ".db-wal", ".db-shm")

# Strictly abstract generic placeholders allowed in documentation examples.
ABSTRACT_PATH_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "user",
        "username",
        "yourname",
        "placeholder",
        "example",
        "sample",
        "anonymous",
        "volume",
        "vol",
    }
)

_PATH_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIV_MAC_USER_PATH",
        re.compile(r"(?<![A-Za-z0-9_./-])/+Users/([A-Za-z0-9][A-Za-z0-9._-]*)(?=/|['\"\s`:;,)\]]|$)", re.IGNORECASE),
    ),
    (
        "PRIV_VOLUME_PATH",
        re.compile(r"(?<![A-Za-z0-9_./-])/+Volumes/([A-Za-z0-9][A-Za-z0-9._-]*)(?=/|['\"\s`:;,)\]]|$)", re.IGNORECASE),
    ),
    (
        "PRIV_LINUX_HOME_PATH",
        re.compile(r"(?<![A-Za-z0-9_./-])/+home/([A-Za-z0-9][A-Za-z0-9._-]*)(?=/|['\"\s`:;,)\]]|$)", re.IGNORECASE),
    ),
    (
        "PRIV_WIN_USER_PATH",
        re.compile(
            r"(?<![A-Za-z0-9_])[A-Za-z]:\\+Users\\+([A-Za-z0-9][A-Za-z0-9._-]*)(?=\\|['\"\s`:;,)\]]|$)", re.IGNORECASE
        ),
    ),
)

# Constructed via concatenation so scanning this file never triggers self-matches.
_SECRET_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIV_PRIVATE_KEY_HEADER",
        re.compile(r"-----BE" + r"GIN (?:[A-Z0-9]+ )*PRIV" + r"ATE KEY-----"),
    ),
    (
        "PRIV_GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|git" + r"hub_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    (
        "PRIV_SK_API_KEY",
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "PRIV_AWS_ACCESS_KEY",
        re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b"),
    ),
    (
        "PRIV_GOOGLE_API_KEY",
        re.compile(r"\bAI" + r"za[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "PRIV_SLACK_TOKEN",
        re.compile(r"\bxo" + r"x[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    (
        "PRIV_JWT_TOKEN",
        re.compile(r"\bey" + r"J[A-Za-z0-9_-]{10,}\.ey" + r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_TOKEN_EXTRACT_RE = re.compile(
    r"[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|[A-Za-z0-9_.-]{2,}"
)
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclasses.dataclass(frozen=True)
class PrivacyViolation:
    """Single privacy lint violation record (redacted, never echoes raw secrets)."""

    file: str
    line: int
    rule_id: str

    def format_line(self) -> str:
        return f"{self.file}:{self.line}:{self.rule_id}"

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "rule_id": self.rule_id,
        }


@dataclasses.dataclass(frozen=True)
class ScanReport:
    """Aggregated privacy scan report."""

    scanned_files: int
    violations: Tuple[PrivacyViolation, ...]

    @property
    def ok(self) -> bool:
        return len(self.violations) == 0

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "scanned_files": self.scanned_files,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
        }


def load_plain_blocklist(path: Path) -> List[str]:
    """Load newline-delimited sensitive terms from an external blocklist file."""
    terms: List[str] = []
    content = Path(path).read_text(encoding="utf-8")
    for raw_line in content.splitlines():
        item = raw_line.strip()
        if not item or item.startswith("#"):
            continue
        terms.append(item.lower())
    return terms


def load_sha256_blocklist(spec: str) -> Set[str]:
    """Load 64-hex SHA-256 digests from a JSON file path or inline JSON string."""
    stripped = spec.strip()
    is_existing_file = False
    if not stripped.startswith(("{", "[")):
        try:
            is_existing_file = Path(stripped).is_file()
        except OSError:
            is_existing_file = False

    if is_existing_file:
        raw_text = Path(stripped).read_text(encoding="utf-8")
    else:
        raw_text = stripped

    parsed = json.loads(raw_text)
    raw_items: Iterable[object]
    if isinstance(parsed, list):
        raw_items = parsed
    elif isinstance(parsed, dict):
        if "hashes" in parsed and isinstance(parsed["hashes"], list):
            raw_items = parsed["hashes"]
        else:
            raw_items = parsed.values()
    else:
        raise ValueError("SHA-256 blocklist JSON must be a list or object")

    digests: Set[str] = set()
    for entry in raw_items:
        if not isinstance(entry, str):
            raise ValueError("SHA-256 blocklist entries must be strings")
        normalized = entry.strip().lower()
        if not _SHA256_HEX_RE.match(normalized):
            raise ValueError(f"Invalid 64-char hex SHA-256 digest: {entry!r}")
        digests.add(normalized)
    return digests


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _line_matches_sha256_blocklist(line: str, blocked_hashes: Set[str]) -> bool:
    for match in _TOKEN_EXTRACT_RE.finditer(line):
        tok = match.group(0)
        if _sha256_hex(tok) in blocked_hashes or _sha256_hex(tok.lower()) in blocked_hashes:
            return True
        # Also test sub-tokens split on punctuation (e.g. brand inside domain or slug).
        for sub in re.split(r"[._+-]+", tok):
            if len(sub) >= 2:
                if _sha256_hex(sub) in blocked_hashes or _sha256_hex(sub.lower()) in blocked_hashes:
                    return True

    for cjk_match in _CJK_RUN_RE.finditer(line):
        run = cjk_match.group(0)
        max_n = min(16, len(run))
        for start in range(len(run)):
            for width in range(2, max_n + 1):
                if start + width > len(run):
                    break
                frag = run[start : start + width]
                if _sha256_hex(frag) in blocked_hashes:
                    return True
    return False


def _is_binary_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _iter_scannable_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        if not _is_binary_file(root):
            yield root
        return

    cargo_target = root / "target"
    has_cargo_artifacts = (root / "Cargo.toml").is_file() and (cargo_target / "CACHEDIR.TAG").is_file()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIR_NAMES and not d.startswith(".git") and not d.endswith(".egg-info")
        )
        for fname in sorted(filenames):
            if fname in SKIP_FILE_NAMES or fname.startswith("._") or fname.endswith(SKIP_SUFFIXES):
                continue
            fpath = Path(dirpath) / fname
            # Cargo dep-info records absolute source paths by design.
            if has_cargo_artifacts and fname.endswith(".d") and cargo_target in fpath.parents:
                continue
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if _is_binary_file(fpath):
                continue
            yield fpath


def scan_line(
    line: str,
    display_file: str,
    line_no: int,
    plain_terms_lower: Sequence[str] = (),
    sha256_hashes: Optional[Set[str]] = None,
) -> List[PrivacyViolation]:
    """Scan a single line of text and return all detected privacy violations."""
    found: List[PrivacyViolation] = []

    for rule_id, pattern in _PATH_RULES:
        for match in pattern.finditer(line):
            segment = match.group(1)
            if segment.lower() not in ABSTRACT_PATH_PLACEHOLDERS:
                found.append(PrivacyViolation(file=display_file, line=line_no, rule_id=rule_id))
                break

    for rule_id, pattern in _SECRET_RULES:
        if pattern.search(line):
            found.append(PrivacyViolation(file=display_file, line=line_no, rule_id=rule_id))

    if plain_terms_lower:
        lowered = line.lower()
        for term in plain_terms_lower:
            if term in lowered:
                found.append(
                    PrivacyViolation(
                        file=display_file,
                        line=line_no,
                        rule_id="PRIV_BLOCKLIST_PLAIN",
                    )
                )
                break

    if sha256_hashes and _line_matches_sha256_blocklist(line, sha256_hashes):
        found.append(
            PrivacyViolation(
                file=display_file,
                line=line_no,
                rule_id="PRIV_BLOCKLIST_SHA256",
            )
        )

    return found


def scan_repository(
    root: Path,
    plain_terms_lower: Sequence[str] = (),
    sha256_hashes: Optional[Set[str]] = None,
) -> ScanReport:
    """Scan `root` directory (or single file) for privacy and credential violations."""
    root_resolved = Path(root).resolve()
    base_dir = root_resolved.parent if root_resolved.is_file() else root_resolved

    violations: List[PrivacyViolation] = []
    scanned_count = 0

    for fpath in _iter_scannable_files(root_resolved):
        scanned_count += 1
        try:
            display_rel = fpath.resolve().relative_to(base_dir).as_posix()
        except ValueError:
            display_rel = fpath.name

        text = fpath.read_text(encoding="utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            violations.extend(
                scan_line(
                    line=line,
                    display_file=display_rel,
                    line_no=idx,
                    plain_terms_lower=plain_terms_lower,
                    sha256_hashes=sha256_hashes,
                )
            )

    return ScanReport(scanned_files=scanned_count, violations=tuple(violations))


def main(argv: Optional[Sequence[str]] = None) -> int:
    pkg_root = Path(__file__).resolve().parents[1]
    default_root = (
        pkg_root.parent
        if (pkg_root.name == "python" and (pkg_root.parent / "pyproject.toml").is_file())
        else pkg_root
    )
    parser = argparse.ArgumentParser(
        description="VesperOS Day-1 Zero-Privacy Lint Guard."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Target repository root or file to scan (defaults to repository root).",
    )
    parser.add_argument(
        "--blocklist-file",
        type=Path,
        action="append",
        default=[],
        help="Optional newline-delimited external sensitive word list file.",
    )
    parser.add_argument(
        "--blocklist-sha256",
        type=str,
        action="append",
        default=[],
        help="Optional path to JSON file (or inline JSON) containing 64-hex SHA-256 hashes.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON report.",
    )

    args = parser.parse_args(argv)
    if not args.root.exists():
        print(f"error: scan root does not exist: {args.root.name}", file=sys.stderr)
        return 2

    plain_terms: List[str] = []
    try:
        for bfile in args.blocklist_file:
            plain_terms.extend(load_plain_blocklist(bfile))
        sha_hashes: Set[str] = set()
        for sha_spec in args.blocklist_sha256:
            sha_hashes.update(load_sha256_blocklist(sha_spec))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: failed to load blocklist: {exc}", file=sys.stderr)
        return 2

    report = scan_repository(
        root=args.root,
        plain_terms_lower=plain_terms,
        sha256_hashes=sha_hashes if sha_hashes else None,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        for violation in report.violations:
            print(violation.format_line())

    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
