#!/usr/bin/env python3
"""Lazy-loaded G5 Prompt-Budget Closure Ratchet, Rule Conservation & 2-Bounce Breaker (`03_guards/_redline_prompt_budget.py`).

Pure-stdlib sibling module loaded on demand by `03_guards/redline_guard.py` ONLY when the
active custom policy configures `prompt_budgets` or `prompt_closure_budget` and the tool
can mutate files (0.0 ms overhead on read-only hot paths or when unset). Enforces:
  1. Exact 3x4 monotonic ratchet truth table across per-file and transitive
     SHA-256-deduplicated prompt-closure UTF-8 byte ceilings (with opt-in
     `allow_flat_rewrite` strictly for `O == B`).
  2. Dual-domain path contract (global absolute/home keys with controlled 1-hop
     symlink resolution vs workspace-relative keys with strict symlink rejection).
  3. Target-first short-circuit, literal-prefix `os.scandir` glob pruning (zero
     full-tree `os.walk`), cached XDG forward-reference index (depth <= 3), and
     single-pass before/after closure computation.
  4. Rule Conservation Law (`[G5:RULE_EVAPORATION_BLOCKED]`) against `rule_ledger.json`.
  5. Workspace-isolated XDG persistent 2-bounce circuit breaker (`0700`/`0600`,
     `O_NOFOLLOW`, UID check, fail-closed `COOLDOWN_DEFER`, legacy max-count migration).
"""

from __future__ import annotations

from enum import Enum
import fcntl
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import tempfile
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

DEFAULT_CLOSURE_BASENAMES: Tuple[str, ...] = (
    "agents.md",
    "claude.md",
    "gemini.md",
    "soul.md",
    "memory.md",
    "skill.md",
)

_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", ".vesper_worktrees", ".vesper_journal", "node_modules", ".venv", "venv"}
)
_MAX_CLOSURE_FILES = 256
_MAX_GLOBAL_CLOSURE_FILES = 256
_MAX_WORKSPACE_CLOSURE_FILES = 256
_MAX_CLOSURE_FILE_BYTES = 4 * 1024 * 1024
_MAX_LEDGER_BYTES = 2 * 1024 * 1024
_MAX_BOUNCE_STATE_BYTES = 1 * 1024 * 1024
_MAX_SCAN_ENTRIES = 5000
# S-R2-4: Enforced uniformly in both forward-index construction and closure BFS traversal.
_MAX_FORWARD_INDEX_DEPTH = 3
_FORWARD_INDEX_SCHEMA_VERSION = "1.1"

_ALLOWED_ENV_TEMPLATES: frozenset[str] = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.test.example"}
)
_CRITICAL_SYSTEM_PREFIXES: Tuple[str, ...] = (
    "/etc/",
    "/private/etc/",
    "/system/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/proc/",
    "/dev/",
)
_SECRET_PATH_RE = re.compile(
    r"(?:(?:^|[/\\\s'\"=<>|&;()`])(?:\.ssh|\.gnupg|\.aws|\.kube|\.netrc|\.npmrc|\.pypirc)(?:[/\\\s'\"<>|&;()`]|$)"
    r"|(?:^|[/\\\s'\"=<>|&;()`])id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?\b"
    r"|(?:^|[/\\\s'\"=<>|&;()`])[A-Za-z0-9_.-]+\.(?:pem|p12|pfx|key)\b"
    r"|(?:^|[/\\\s'\"=<>|&;()`])(?:credentials\.json|client_secret[A-Za-z0-9_.-]*\.json|secrets?\.(?:json|ya?ml|toml|ini))\b"
    r"|/proc/(?:self|[0-9]+|\*)/environ\b)",
    re.IGNORECASE,
)
_DOTENV_TOKEN_RE = re.compile(
    r"(?:^|[/\\\s'\"=<>|&;()`])(\.env(?:\.[A-Za-z0-9_.-]+)?)(?=[/\\\s'\"<>|&;()`]|$)"
)

_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_AT_IMPORT_RE = re.compile(
    r"(?:^|[\s(\[])@(\.?\.?/[A-Za-z0-9_./-]+\.(?:md|markdown|txt)|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.(?:md|markdown|txt)|[A-Za-z0-9_.-]+\.(?:md|markdown|txt))(?=$|[\s),;:\]])"
)
_INCLUDE_DIRECTIVE_RE = re.compile(
    r"^\s*(?:<!--\s*)?include\s*:\s*['\"]?([^\s'\"<>]+)['\"]?(?:\s*-->)?\s*$",
    re.IGNORECASE,
)
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_SHELL_WRITE_RE = re.compile(
    r"(?:>>?\|?|tee\s+(?:-a\s+)?|sed\s+-i(?:\s+['\"][^'\"]*['\"])?\s+[^\n]*?\s+|cp\s+\S+\s+|mv\s+\S+\s+"
    r"|rm\s+(?:-[A-Za-z]+\s+)*|truncate\s+[^\n]*?\s+|install\s+\S+\s+|ln\s+(?:-[A-Za-z]+\s+)*\S+\s+)"
    r"(['\"]?[^\s'\";&|]+['\"]?)"
)


class RatchetVerdict(str, Enum):
    """Explicit verdict enum driving every 3x4 ratchet decision and reason message."""

    ALLOW_NOOP = "ALLOW_NOOP"
    ALLOW_UNDER_BUDGET = "ALLOW_UNDER_BUDGET"
    ALLOW_SHRINK = "ALLOW_SHRINK"
    ALLOW_FLAT_OPT_IN = "ALLOW_FLAT_OPT_IN"
    DENY_BUDGET_EXCEEDED = "DENY_BUDGET_EXCEEDED"
    DENY_RATCHET_GROWTH = "DENY_RATCHET_GROWTH"
    DENY_RATCHET_FLAT_AT_BUDGET = "DENY_RATCHET_FLAT_AT_BUDGET"
    DENY_RATCHET_FLAT_OVER_BUDGET = "DENY_RATCHET_FLAT_OVER_BUDGET"


_VERDICT_TEMPLATES: Mapping[RatchetVerdict, str] = {
    RatchetVerdict.ALLOW_NOOP: (
        "{scope} {target!r} unchanged (true no-op, {old} B == {new} B; budget {budget} B)"
    ),
    RatchetVerdict.ALLOW_UNDER_BUDGET: (
        "{scope} {target!r} within budget ({old} B -> {new} B <= {budget} B)"
    ),
    RatchetVerdict.ALLOW_SHRINK: (
        "{scope} {target!r} strictly shrinking ({old} B -> {new} B; budget {budget} B)"
    ),
    RatchetVerdict.ALLOW_FLAT_OPT_IN: (
        "{scope} {target!r} equal-byte rewrite at exact budget allowed by allow_flat_rewrite "
        "({old} B == {budget} B)"
    ),
    RatchetVerdict.DENY_BUDGET_EXCEEDED: (
        "{scope} {target!r} projected {new} B exceeds budget {budget} B (was {old} B)"
    ),
    RatchetVerdict.DENY_RATCHET_GROWTH: (
        "{scope} {target!r} ratchet denied growth on at/over-budget target "
        "({old} B -> {new} B; budget {budget} B)"
    ),
    RatchetVerdict.DENY_RATCHET_FLAT_AT_BUDGET: (
        "{scope} {target!r} ratchet denied content-changing flat rewrite at exact budget "
        "({old} B == {budget} B; set allow_flat_rewrite=true to opt in)"
    ),
    RatchetVerdict.DENY_RATCHET_FLAT_OVER_BUDGET: (
        "{scope} {target!r} ratchet denied content-changing flat rewrite while over budget "
        "({old} B > {budget} B; strict shrink required)"
    ),
}


def evaluate_ratchet_cell(
    old_bytes: int,
    new_bytes: int,
    budget: int,
    *,
    same_content: bool,
    allow_flat_rewrite: bool = False,
) -> Tuple[bool, RatchetVerdict]:
    """Evaluate a single cell of the 3x4 ratchet truth table.

    States: O < B, O == B, O > B.
    Transitions:
      1. same_content (new_sha == old_sha): ALLOW_NOOP in all 3 states.
      2. new_bytes < old_bytes: ALLOW_SHRINK in all 3 states.
      3. new_bytes > old_bytes: ALLOW_UNDER_BUDGET iff O < B and N <= B;
         DENY_BUDGET_EXCEEDED if O < B and N > B; DENY_RATCHET_GROWTH if O >= B.
      4. new_bytes == old_bytes and not same_content:
         O < B -> ALLOW_UNDER_BUDGET;
         O == B -> ALLOW_FLAT_OPT_IN iff allow_flat_rewrite else DENY_RATCHET_FLAT_AT_BUDGET;
         O > B -> DENY_RATCHET_FLAT_OVER_BUDGET (even when allow_flat_rewrite is True).
    """
    if same_content:
        return True, RatchetVerdict.ALLOW_NOOP
    if new_bytes < old_bytes:
        return True, RatchetVerdict.ALLOW_SHRINK
    if new_bytes > old_bytes:
        if old_bytes < budget and new_bytes <= budget:
            return True, RatchetVerdict.ALLOW_UNDER_BUDGET
        if old_bytes < budget:
            return False, RatchetVerdict.DENY_BUDGET_EXCEEDED
        return False, RatchetVerdict.DENY_RATCHET_GROWTH
    # Content-changing flat edit (new_bytes == old_bytes and not same_content)
    if old_bytes < budget:
        return True, RatchetVerdict.ALLOW_UNDER_BUDGET
    if old_bytes == budget:
        if allow_flat_rewrite:
            return True, RatchetVerdict.ALLOW_FLAT_OPT_IN
        return False, RatchetVerdict.DENY_RATCHET_FLAT_AT_BUDGET
    return False, RatchetVerdict.DENY_RATCHET_FLAT_OVER_BUDGET


def format_ratchet_verdict_message(
    verdict: RatchetVerdict,
    *,
    scope: str,
    target: str,
    old_bytes: int,
    new_bytes: int,
    budget: int,
) -> str:
    """Format a deterministic verdict message directly from the verdict enum."""
    return _VERDICT_TEMPLATES[verdict].format(
        scope=scope,
        target=target,
        old=old_bytes,
        new=new_bytes,
        budget=budget,
    )


class _ResolvedTarget(NamedTuple):
    abs_path: Path
    display: str
    key: str
    is_global: bool
    is_declared_global_key: bool
    in_cwd: bool


class _ClosureRoot(NamedTuple):
    key: str
    display: str
    abs_path: Path
    domain_root: Path
    is_global: bool
    allow_1hop: bool


def _basename_lower(raw: str) -> str:
    norm = raw.replace("\\", "/")
    idx = norm.rfind("/")
    return (norm[idx + 1 :] if idx >= 0 else norm).lower()


def _is_forbidden_symlink_target(path_str: str) -> bool:
    low = path_str.replace("\\", "/").lower()
    if any(low.startswith(pref) or low == pref[:-1] for pref in _CRITICAL_SYSTEM_PREFIXES):
        return True
    if _SECRET_PATH_RE.search(path_str):
        return True
    if ".env" in low:
        for m in _DOTENV_TOKEN_RE.finditer(low):
            if _basename_lower(m.group(1)) not in _ALLOWED_ENV_TEMPLATES:
                return True
    return False


def _normalize_parent_real_abs(raw_abs: str) -> Tuple[str, str]:
    """Return `(norm_abs, parent_real_abs)` without resolving the leaf symlink."""
    norm_abs = os.path.normpath(raw_abs).replace("\\", "/")
    parent_dir, leaf = os.path.split(norm_abs)
    if parent_dir and leaf and os.path.isabs(norm_abs):
        parent_real = os.path.realpath(parent_dir).replace("\\", "/").rstrip("/")
        parent_real_abs = f"{parent_real}/{leaf}" if parent_real else f"/{leaf}"
    else:
        parent_real_abs = norm_abs
    return norm_abs, parent_real_abs


def _resolve_dual_domain_target(
    raw_path: str,
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
) -> Optional[_ResolvedTarget]:
    """Resolve target checking declared global absolute keys FIRST, then workspace-relative."""
    cleaned = raw_path.strip().strip("'\"")
    if not cleaned or "\x00" in cleaned:
        return None

    expanded = os.path.expanduser(cleaned)
    if os.path.isabs(expanded):
        raw_abs = expanded
    elif cwd_real is not None:
        raw_abs = os.path.join(str(cwd_real), expanded)
    else:
        norm_rel = posixpath.normpath(expanded.replace("\\", "/"))
        while norm_rel.startswith("./"):
            norm_rel = norm_rel[2:]
        return _ResolvedTarget(
            abs_path=Path(norm_rel),
            display=norm_rel,
            key=norm_rel.lower(),
            is_global=False,
            is_declared_global_key=False,
            in_cwd=True,
        )

    norm_abs, parent_real_abs = _normalize_parent_real_abs(raw_abs)
    norm_low = norm_abs.lower()
    preal_low = parent_real_abs.lower()

    # 1. Global absolute/home budget keys take precedence across ANY cwd (never folded to relative).
    # S-R2-2: Single-declared 1-hop global symlinks already register both the symlink path and its
    # 1-hop regular target in global_prompt_budget_aliases; never follow workspace-relative symlinks!
    global_aliases: Mapping[str, str] = custom_policy.get("global_prompt_budget_aliases") or {}
    global_display: Mapping[str, str] = custom_policy.get("global_prompt_budget_display") or {}
    matched_global_key = global_aliases.get(preal_low) or global_aliases.get(norm_low)
    if matched_global_key is not None:
        return _ResolvedTarget(
            abs_path=Path(parent_real_abs),
            display=global_display.get(matched_global_key, norm_abs),
            key=matched_global_key,
            is_global=True,
            is_declared_global_key=True,
            in_cwd=False,
        )

    # 2. Global absolute/home closure files (exact literal vs glob)
    global_closure_files: Sequence[str] = custom_policy.get("global_prompt_closure_files") or ()
    for gpat in global_closure_files:
        if not any(ch in gpat for ch in "*?["):
            g_norm, g_preal = _normalize_parent_real_abs(gpat)
            g_match = preal_low == g_preal.lower() or norm_low == g_norm.lower()
            if not g_match and os.path.islink(g_preal):
                _, _g_err, g_hop = _read_global_file_controlled_1hop(Path(g_preal))
                if _g_err is None and g_hop is not None:
                    g_hop_low = g_hop.as_posix().lower()
                    if preal_low == g_hop_low or norm_low == g_hop_low:
                        g_match = True
            if g_match:
                return _ResolvedTarget(
                    abs_path=Path(parent_real_abs),
                    display=g_norm,
                    key=g_preal.lower(),
                    is_global=True,
                    is_declared_global_key=True,
                    in_cwd=False,
                )
        else:
            if _matches_global_pattern(parent_real_abs, gpat) or _matches_global_pattern(norm_abs, gpat):
                return _ResolvedTarget(
                    abs_path=Path(parent_real_abs),
                    display=norm_abs,
                    key=preal_low,
                    is_global=True,
                    is_declared_global_key=False,
                    in_cwd=False,
                )

    # 3. Workspace-relative domain (confined strictly within cwd_real)
    if cwd_real is not None:
        cwd_real_fwd = cwd_real.as_posix().rstrip("/")
        if parent_real_abs == cwd_real_fwd:
            return _ResolvedTarget(
                abs_path=Path(parent_real_abs),
                display=".",
                key=".",
                is_global=False,
                is_declared_global_key=False,
                in_cwd=True,
            )
        if parent_real_abs.startswith(cwd_real_fwd + "/"):
            rel = parent_real_abs[len(cwd_real_fwd) + 1 :]
            return _ResolvedTarget(
                abs_path=Path(parent_real_abs),
                display=rel,
                key=rel.lower(),
                is_global=False,
                is_declared_global_key=False,
                in_cwd=True,
            )

    # Unmatched target outside cwd (still kept with absolute key in case referenced by a global root)
    return _ResolvedTarget(
        abs_path=Path(parent_real_abs),
        display=norm_abs,
        key=preal_low,
        is_global=False,
        is_declared_global_key=False,
        in_cwd=False,
    )


def _read_regular_file_confined(
    path: Path,
    boundary_real: Optional[Path],
    max_bytes: int = _MAX_CLOSURE_FILE_BYTES,
) -> Tuple[Optional[bytes], Optional[str]]:
    """Read a regular non-symlink file strictly confined under `boundary_real` when provided."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return None, "MISSING"
    except OSError as exc:
        return None, f"UNREADABLE: {exc}"
    if stat.S_ISLNK(lst.st_mode):
        return None, "SYMLINK_REJECTED"
    if not stat.S_ISREG(lst.st_mode):
        return None, "NOT_REGULAR_FILE"
    if lst.st_size > max_bytes:
        return None, f"FILE_TOO_LARGE>{max_bytes}"

    if boundary_real is not None:
        try:
            rel = Path(os.path.normpath(str(path))).relative_to(boundary_real)
        except ValueError:
            try:
                rel = path.resolve().relative_to(boundary_real)
            except (OSError, ValueError):
                return None, "OUTSIDE_CWD"
        cur = boundary_real
        for part in rel.parts:
            cur = cur / part
            try:
                plst = os.lstat(cur)
            except OSError:
                return None, "MISSING"
            if stat.S_ISLNK(plst.st_mode):
                return None, "SYMLINK_REJECTED"
        try:
            path.resolve().relative_to(boundary_real)
        except (OSError, ValueError):
            return None, "OUTSIDE_CWD"

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, "NOT_REGULAR_FILE"
            if fst.st_size > max_bytes:
                return None, f"FILE_TOO_LARGE>{max_bytes}"
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None, f"FILE_TOO_LARGE>{max_bytes}"
                chunks.append(chunk)
            return b"".join(chunks), None
        finally:
            os.close(fd)
    except OSError as exc:
        return None, f"UNREADABLE: {exc}"


def _read_global_file_controlled_1hop(
    path: Path,
    max_bytes: int = _MAX_CLOSURE_FILE_BYTES,
) -> Tuple[Optional[bytes], Optional[str], Optional[Path]]:
    """Read an explicitly declared global absolute key, allowing at most 1 controlled symlink hop.

    Returns `(bytes_or_none, error_or_none, resolved_regular_path_or_none)`.
    Controlled 1-hop symlink requires:
      - Target exists and resolves in exactly 1 hop (no multi-hop symlink chain, no symlinked
        non-OS-alias parent directory along the resolved hop).
      - Target is a regular file owned by `os.getuid()`.
      - Target is NOT a system critical path or G1 secret path.
    """
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return None, "MISSING", None
    except OSError as exc:
        return None, f"UNREADABLE: {exc}", None

    read_target = path
    if stat.S_ISLNK(lst.st_mode):
        try:
            link_raw = os.readlink(path)
        except OSError as exc:
            return None, f"UNREADABLE: {exc}", None
        if os.path.isabs(link_raw):
            hop1_str = os.path.normpath(link_raw)
        else:
            hop1_str = os.path.normpath(os.path.join(str(path.parent), link_raw))

        # Normalize macOS root-level OS aliases (/tmp -> /private/tmp, /var -> /private/var)
        for alias_root in ("/tmp", "/var"):
            if hop1_str == alias_root or hop1_str.startswith(alias_root + "/"):
                real_alias = os.path.realpath(alias_root)
                if real_alias != alias_root:
                    hop1_str = real_alias + hop1_str[len(alias_root) :]
                break

        # Verify every component of hop1 is free of symlinks (strictly 1 hop total)
        parts = [p for p in hop1_str.split("/") if p]
        cur = Path("/")
        for part in parts:
            cur = cur / part
            try:
                comp_st = os.lstat(cur)
            except FileNotFoundError:
                return None, "SYMLINK_BROKEN_REJECTED", None
            except OSError as exc:
                return None, f"UNREADABLE: {exc}", None
            if stat.S_ISLNK(comp_st.st_mode):
                return None, "SYMLINK_MULTI_HOP_REJECTED", None

        hop1_path = Path(hop1_str)
        try:
            hop1_st = os.lstat(hop1_path)
        except FileNotFoundError:
            return None, "SYMLINK_BROKEN_REJECTED", None
        except OSError as exc:
            return None, f"UNREADABLE: {exc}", None

        if stat.S_ISLNK(hop1_st.st_mode):
            return None, "SYMLINK_MULTI_HOP_REJECTED", None
        if not stat.S_ISREG(hop1_st.st_mode):
            return None, "NOT_REGULAR_FILE", None
        if hop1_st.st_uid != os.getuid():
            return None, "SYMLINK_UID_MISMATCH", None
        if hop1_st.st_size > max_bytes:
            return None, f"FILE_TOO_LARGE>{max_bytes}", None

        hop1_real = os.path.realpath(hop1_str)
        if _is_forbidden_symlink_target(hop1_str) or _is_forbidden_symlink_target(hop1_real):
            return None, "SYMLINK_FORBIDDEN_TARGET_REJECTED", None

        read_target = hop1_path
    else:
        if not stat.S_ISREG(lst.st_mode):
            return None, "NOT_REGULAR_FILE", None
        if lst.st_size > max_bytes:
            return None, f"FILE_TOO_LARGE>{max_bytes}", None

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(read_target), open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, "NOT_REGULAR_FILE", None
            if stat.S_ISLNK(lst.st_mode) and fst.st_uid != os.getuid():
                return None, "SYMLINK_UID_MISMATCH", None
            if fst.st_size > max_bytes:
                return None, f"FILE_TOO_LARGE>{max_bytes}", None
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None, f"FILE_TOO_LARGE>{max_bytes}", None
                chunks.append(chunk)
            return b"".join(chunks), None, read_target
        finally:
            os.close(fd)
    except OSError as exc:
        return None, f"UNREADABLE: {exc}", None


def _match_file_budget(
    target: _ResolvedTarget,
    custom_policy: Mapping[str, Any],
) -> Optional[int]:
    """Match target against global absolute budgets first, then workspace-relative budgets."""
    if target.is_global:
        global_budgets: Mapping[str, int] = custom_policy.get("global_prompt_budgets") or {}
        if target.key in global_budgets:
            return int(global_budgets[target.key])
        return None

    if not target.in_cwd:
        return None

    prompt_budgets: Mapping[str, int] = custom_policy.get("prompt_budgets") or {}
    if not prompt_budgets or not target.key:
        return None
    base = _basename_lower(target.key)
    matched: List[int] = []
    for k, ceiling in prompt_budgets.items():
        if "/" in k:
            if target.key == k:
                matched.append(int(ceiling))
        else:
            if base == k or target.key == k:
                matched.append(int(ceiling))
    return min(matched) if matched else None


def _matches_closure_pattern(rel_posix: str, patterns: Sequence[str]) -> bool:
    cand = rel_posix.replace("\\", "/").lower()
    while cand.startswith("./"):
        cand = cand[2:]
    base = _basename_lower(cand)
    for raw_pat in patterns:
        pat = raw_pat.strip().replace("\\", "/").lower()
        while pat.startswith("./"):
            pat = pat[2:]
        if not pat:
            continue
        if fnmatch.fnmatchcase(cand, pat):
            return True
        if pat.startswith("**/") and fnmatch.fnmatchcase(cand, pat[3:]):
            return True
        if "/**/" in pat and fnmatch.fnmatchcase(cand, pat.replace("/**/", "/")):
            return True
        if "/" not in pat and fnmatch.fnmatchcase(base, pat):
            return True
    return False


def _matches_global_pattern(abs_posix: str, raw_pat: str) -> bool:
    cand = abs_posix.replace("\\", "/").lower()
    pat = os.path.normpath(os.path.expanduser(raw_pat.strip())).replace("\\", "/").lower()
    if not pat:
        return False
    if fnmatch.fnmatchcase(cand, pat):
        return True
    if "/**/" in pat and fnmatch.fnmatchcase(cand, pat.replace("/**/", "/")):
        return True
    # Also compare with parent-real prefix normalized
    prefix = _literal_glob_prefix(pat)
    if prefix:
        prefix_real = os.path.realpath(prefix).replace("\\", "/").lower().rstrip("/")
        if prefix_real and prefix_real != prefix.rstrip("/"):
            alt_pat = prefix_real + pat[len(prefix.rstrip("/")) :]
            if fnmatch.fnmatchcase(cand, alt_pat):
                return True
            if "/**/" in alt_pat and fnmatch.fnmatchcase(cand, alt_pat.replace("/**/", "/")):
                return True
    return False


def _use_default_closure_basenames(custom_policy: Mapping[str, Any]) -> bool:
    """Enable DEFAULT_CLOSURE_BASENAMES only when prompt_closure_files was omitted and not pure global."""
    if custom_policy.get("prompt_closure_files_explicit", False):
        return False
    if custom_policy.get("is_pure_global_budget_policy", False):
        return False
    return True


def _extract_local_links(text: str) -> List[str]:
    """Extract local relative Markdown links, @-imports, and include: directives (skipping fenced code)."""
    links: List[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        if in_fence:
            continue

        inc_m = _INCLUDE_DIRECTIVE_RE.match(line)
        if inc_m:
            links.append(inc_m.group(1))

        for m in _MD_LINK_RE.finditer(line):
            links.append(m.group(1).replace("%20", " "))

        for m in _AT_IMPORT_RE.finditer(line):
            links.append(m.group(1))

    cleaned: List[str] = []
    seen: Set[str] = set()
    for raw in links:
        item = raw.strip().strip("<>'\"")
        if not item or item.startswith("#") or item.startswith("/"):
            continue
        if _SCHEME_RE.match(item):
            continue
        item = item.split("#", 1)[0].split("?", 1)[0].strip()
        if not item or "\x00" in item:
            continue
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    return cleaned


def _has_glob_meta(text: str) -> bool:
    return any(ch in text for ch in "*?[")


def _literal_glob_prefix(pat: str) -> str:
    """Return longest wildcard-free directory prefix of a POSIX glob pattern."""
    norm = pat.replace("\\", "/")
    is_abs = norm.startswith("/")
    parts = [p for p in norm.split("/") if p]
    lit: List[str] = []
    for seg in parts:
        if _has_glob_meta(seg) or seg == "**":
            break
        lit.append(seg)
    if not lit:
        return "/" if is_abs else ""
    joined = "/".join(lit)
    return ("/" + joined) if is_abs else joined


def _dir_is_symlink_free_under(target_dir: Path, base_real: Path) -> bool:
    try:
        rel = Path(os.path.normpath(str(target_dir))).relative_to(base_real)
    except ValueError:
        return False
    cur = base_real
    for part in rel.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
    return True


def _bounded_scandir_recursive(
    root_dir: Path,
    *,
    max_entries: int = _MAX_SCAN_ENTRIES,
) -> List[Path]:
    """Bounded iterative os.scandir traversal (never calls os.walk, skips symlinks and vendor dirs)."""
    results: List[Path] = []
    stack: List[Path] = [root_dir]
    seen_entries = 0
    while stack and seen_entries < max_entries:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs: List[Path] = []
        for entry in entries:
            seen_entries += 1
            if seen_entries > max_entries:
                break
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in _SKIP_WALK_DIRS:
                        subdirs.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    results.append(Path(entry.path))
            except OSError:
                continue
        for sd in reversed(subdirs):
            stack.append(sd)
    return results


def _expand_workspace_glob_pruned(
    cwd_real: Path,
    pat: str,
    scan_roots: Sequence[str],
) -> List[str]:
    """Expand a workspace-relative glob using literal-prefix pruning and os.scandir (zero os.walk)."""
    clean_pat = pat.strip().replace("\\", "/")
    while clean_pat.startswith("./"):
        clean_pat = clean_pat[2:]
    if not clean_pat or clean_pat.startswith("/") or clean_pat.startswith(".."):
        return []

    if not _has_glob_meta(clean_pat):
        norm = posixpath.normpath(clean_pat)
        if not norm or norm.startswith("..") or norm.startswith("/"):
            return []
        cand = cwd_real / norm
        if _dir_is_symlink_free_under(cand.parent, cwd_real):
            try:
                st = os.lstat(cand)
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                    return [norm]
            except OSError:
                pass
        return []

    parts = [p for p in clean_pat.split("/") if p]
    first_wild = next((i for i, seg in enumerate(parts) if _has_glob_meta(seg) or seg == "**"), len(parts))

    # Case 1: Bare top-level glob (e.g. "*.md") -> scan top-level directory only
    if len(parts) == 1 and "**" not in clean_pat:
        found: List[str] = []
        try:
            with os.scandir(cwd_real) as it:
                for entry in sorted(it, key=lambda e: e.name):
                    try:
                        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    if _matches_closure_pattern(entry.name, (clean_pat,)):
                        found.append(entry.name)
        except OSError:
            pass
        return found

    # Case 2: Single-level glob under a literal prefix (e.g. "skills/x/references/*.md")
    if "**" not in parts and first_wild == len(parts) - 1:
        prefix_rel = "/".join(parts[:first_wild])
        prefix_dir = cwd_real / prefix_rel if prefix_rel else cwd_real
        if not _dir_is_symlink_free_under(prefix_dir, cwd_real):
            return []
        found = []
        try:
            with os.scandir(prefix_dir) as it:
                for entry in sorted(it, key=lambda e: e.name):
                    try:
                        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    rel = f"{prefix_rel}/{entry.name}" if prefix_rel else entry.name
                    if _matches_closure_pattern(rel, (clean_pat,)):
                        found.append(rel)
        except OSError:
            pass
        return found

    # Case 3: Multi-level glob without "**" (e.g. "skills/*/references/*.md")
    if "**" not in parts:
        prefix_rel = "/".join(parts[:first_wild])
        start_dir = cwd_real / prefix_rel if prefix_rel else cwd_real
        if not _dir_is_symlink_free_under(start_dir, cwd_real):
            return []
        frontier: List[Tuple[Path, str]] = [(start_dir, prefix_rel)]
        scanned = 0
        for depth in range(first_wild, len(parts) - 1):
            seg_pat = parts[depth].lower()
            next_frontier: List[Tuple[Path, str]] = []
            for cur_dir, cur_rel in frontier:
                if scanned >= _MAX_SCAN_ENTRIES:
                    break
                try:
                    with os.scandir(cur_dir) as it:
                        for entry in sorted(it, key=lambda e: e.name):
                            scanned += 1
                            if scanned > _MAX_SCAN_ENTRIES:
                                break
                            try:
                                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                                    continue
                            except OSError:
                                continue
                            if entry.name in _SKIP_WALK_DIRS:
                                continue
                            if fnmatch.fnmatchcase(entry.name.lower(), seg_pat):
                                rel_sub = f"{cur_rel}/{entry.name}" if cur_rel else entry.name
                                next_frontier.append((Path(entry.path), rel_sub))
                except OSError:
                    continue
            frontier = next_frontier
        leaf_pat = parts[-1].lower()
        found = []
        for cur_dir, cur_rel in frontier:
            if scanned >= _MAX_SCAN_ENTRIES:
                break
            try:
                with os.scandir(cur_dir) as it:
                    for entry in sorted(it, key=lambda e: e.name):
                        scanned += 1
                        if scanned > _MAX_SCAN_ENTRIES:
                            break
                        try:
                            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        if fnmatch.fnmatchcase(entry.name.lower(), leaf_pat):
                            rel = f"{cur_rel}/{entry.name}" if cur_rel else entry.name
                            if _matches_closure_pattern(rel, (clean_pat,)):
                                found.append(rel)
            except OSError:
                continue
        return found

    # Case 4: Recursive "**" glob -> strictly bounded under literal prefix or closure_scan_roots
    walk_roots: List[Path] = []
    if first_wild > 0:
        prefix_rel = "/".join(parts[:first_wild])
        pdir = cwd_real / prefix_rel
        if _dir_is_symlink_free_under(pdir, cwd_real):
            walk_roots.append(pdir)
    elif scan_roots:
        for sr in scan_roots:
            sr_exp = os.path.expanduser(sr.strip())
            cand = Path(sr_exp) if os.path.isabs(sr_exp) else (cwd_real / sr_exp)
            cand_norm = Path(os.path.normpath(str(cand)))
            if _dir_is_symlink_free_under(cand_norm, cwd_real):
                walk_roots.append(cand_norm)
    else:
        walk_roots.append(cwd_real)

    found = []
    remaining = _MAX_SCAN_ENTRIES
    for wr in walk_roots:
        if remaining <= 0:
            break
        files = _bounded_scandir_recursive(wr, max_entries=remaining)
        remaining -= len(files)
        for fpath in files:
            try:
                rel = fpath.relative_to(cwd_real).as_posix()
            except ValueError:
                continue
            if _matches_closure_pattern(rel, (clean_pat,)):
                found.append(rel)
    return found


def _expand_global_closure_entry(pat: str, scan_roots: Sequence[str]) -> List[_ClosureRoot]:
    """Expand a global absolute/home prompt_closure_files entry using prefix-pruned os.scandir."""
    exp_pat = os.path.normpath(os.path.expanduser(pat.strip())).replace("\\", "/")
    if not _has_glob_meta(exp_pat):
        norm_abs, parent_real_abs = _normalize_parent_real_abs(exp_pat)
        p = Path(parent_real_abs)
        if os.path.lexists(p):
            return [
                _ClosureRoot(
                    key=parent_real_abs.lower(),
                    display=norm_abs,
                    abs_path=p,
                    domain_root=p.parent,
                    is_global=True,
                    allow_1hop=True,
                )
            ]
        return []

    prefix = _literal_glob_prefix(exp_pat)
    if not prefix or prefix == "/":
        # Use closure_scan_roots if provided; refuse unbounded scan of filesystem root "/"
        roots_to_scan = [Path(os.path.realpath(os.path.expanduser(sr))) for sr in scan_roots if sr.strip()]
    else:
        pdir = Path(os.path.realpath(prefix))
        roots_to_scan = [pdir] if pdir.is_dir() else []

    found: List[_ClosureRoot] = []
    if "**" not in exp_pat.split("/") and prefix and prefix != "/":
        pdir = Path(os.path.realpath(prefix))
        if pdir.is_dir():
            try:
                with os.scandir(pdir) as it:
                    for entry in sorted(it, key=lambda e: e.name):
                        try:
                            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        fpath = Path(entry.path)
                        if _matches_global_pattern(fpath.as_posix(), exp_pat):
                            found.append(
                                _ClosureRoot(
                                    key=fpath.as_posix().lower(),
                                    display=fpath.as_posix(),
                                    abs_path=fpath,
                                    domain_root=pdir,
                                    is_global=True,
                                    allow_1hop=False,
                                )
                            )
            except OSError:
                pass
        return found

    remaining = _MAX_SCAN_ENTRIES
    for rdir in roots_to_scan:
        if remaining <= 0 or not rdir.is_dir():
            continue
        files = _bounded_scandir_recursive(rdir, max_entries=remaining)
        remaining -= len(files)
        for fpath in files:
            if _matches_global_pattern(fpath.as_posix(), exp_pat):
                found.append(
                    _ClosureRoot(
                        key=fpath.as_posix().lower(),
                        display=fpath.as_posix(),
                        abs_path=fpath,
                        domain_root=rdir,
                        is_global=True,
                        allow_1hop=False,
                    )
                )
    return found


def _discover_closure_roots(
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
    virtual_roots: Sequence[_ClosureRoot] = (),
) -> List[_ClosureRoot]:
    """Return sorted closure roots across global and workspace domains using zero os.walk."""
    roots: Dict[str, _ClosureRoot] = {}
    closure_files: Sequence[str] = custom_policy.get("prompt_closure_files") or ()
    global_closure_files: Sequence[str] = custom_policy.get("global_prompt_closure_files") or ()
    prompt_budgets: Mapping[str, int] = custom_policy.get("prompt_budgets") or {}
    global_budgets: Mapping[str, int] = custom_policy.get("global_prompt_budgets") or {}
    global_display: Mapping[str, str] = custom_policy.get("global_prompt_budget_display") or {}
    scan_roots: Sequence[str] = custom_policy.get("closure_scan_roots") or ()
    closure_explicit = bool(custom_policy.get("prompt_closure_files_explicit", False))

    # 1. Global closure files (explicit) or global prompt budgets
    if global_closure_files:
        for gpat in global_closure_files:
            for item in _expand_global_closure_entry(gpat, scan_roots):
                roots[item.key] = item
    if not closure_explicit and global_budgets:
        for g_canon, _ceiling in sorted(global_budgets.items()):
            disp = global_display.get(g_canon, g_canon)
            _, preal = _normalize_parent_real_abs(disp)
            p = Path(preal)
            if os.path.lexists(p):
                roots[g_canon] = _ClosureRoot(
                    key=g_canon,
                    display=disp,
                    abs_path=p,
                    domain_root=p.parent,
                    is_global=True,
                    allow_1hop=True,
                )

    # 2. Workspace closure files
    if cwd_real is not None:
        if closure_explicit:
            for pat in closure_files:
                for rel in _expand_workspace_glob_pruned(cwd_real, pat, scan_roots):
                    roots[rel.lower()] = _ClosureRoot(
                        key=rel.lower(),
                        display=rel,
                        abs_path=cwd_real / rel,
                        domain_root=cwd_real,
                        is_global=False,
                        allow_1hop=False,
                    )
        else:
            use_defaults = _use_default_closure_basenames(custom_policy)
            top_entries: List[str] = []
            if use_defaults or any("/" not in bk for bk in prompt_budgets):
                try:
                    with os.scandir(cwd_real) as it:
                        for entry in sorted(it, key=lambda e: e.name):
                            try:
                                if not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                                    top_entries.append(entry.name)
                            except OSError:
                                continue
                except OSError:
                    top_entries = []

            if use_defaults:
                for entry_name in top_entries:
                    if entry_name.lower() in DEFAULT_CLOSURE_BASENAMES:
                        roots[entry_name.lower()] = _ClosureRoot(
                            key=entry_name.lower(),
                            display=entry_name,
                            abs_path=cwd_real / entry_name,
                            domain_root=cwd_real,
                            is_global=False,
                            allow_1hop=False,
                        )

            for bk in prompt_budgets:
                if "/" in bk:
                    cand = cwd_real / bk
                    if _dir_is_symlink_free_under(cand.parent, cwd_real):
                        try:
                            st = os.lstat(cand)
                            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                                roots[bk.lower()] = _ClosureRoot(
                                    key=bk.lower(),
                                    display=bk,
                                    abs_path=cand,
                                    domain_root=cwd_real,
                                    is_global=False,
                                    allow_1hop=False,
                                )
                        except OSError:
                            pass
                else:
                    for entry_name in top_entries:
                        if entry_name.lower() == bk:
                            roots[entry_name.lower()] = _ClosureRoot(
                                key=entry_name.lower(),
                                display=entry_name,
                                abs_path=cwd_real / entry_name,
                                domain_root=cwd_real,
                                is_global=False,
                                allow_1hop=False,
                            )

    for vr in virtual_roots:
        roots.setdefault(vr.key, vr)

    return [roots[k] for k in sorted(roots)]


def _read_closure_node_bytes(
    abs_path: Path,
    domain_root: Path,
    *,
    allow_1hop: bool,
) -> Tuple[Optional[bytes], Optional[str], Optional[Path]]:
    if allow_1hop:
        return _read_global_file_controlled_1hop(abs_path)
    data, err = _read_regular_file_confined(abs_path, domain_root)
    return data, err, (abs_path if err is None else None)


def _resolve_child_link(
    parent_key: str,
    parent_display: str,
    parent_abs: Path,
    domain_root: Path,
    is_global: bool,
    link: str,
) -> Optional[Tuple[str, str, Path, Path]]:
    """Resolve a relative link from a closure node, keeping workspace confinement strict."""
    if is_global:
        base_dir = parent_abs.parent
        joined_abs = os.path.normpath(os.path.join(str(base_dir), link)).replace("\\", "/")
        if not os.path.isabs(joined_abs):
            return None
        # Keep descendants confined under the root's domain directory (no ../ escape above domain_root)
        domain_fwd = domain_root.as_posix().rstrip("/")
        if not (joined_abs == domain_fwd or joined_abs.startswith(domain_fwd + "/")):
            return None
        return joined_abs.lower(), joined_abs, Path(joined_abs), domain_root

    parent_posix = posixpath.dirname(parent_display.replace("\\", "/"))
    joined = posixpath.normpath(posixpath.join(parent_posix, link) if parent_posix else link)
    while joined.startswith("./"):
        joined = joined[2:]
    if not joined or joined == ".." or joined.startswith("../") or joined.startswith("/"):
        return None
    return joined.lower(), joined, domain_root / joined, domain_root


def _xdg_cache_home() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(os.path.normpath(os.path.expanduser(xdg)))
    return Path(os.path.normpath(os.path.join(os.path.expanduser("~"), ".cache")))


def _forward_index_cache_path(
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
) -> Path:
    scope_doc = {
        "cwd": str(cwd_real) if cwd_real is not None else "",
        "policy_hash": _compute_policy_hash(custom_policy),
        "global_prompt_budgets": sorted((custom_policy.get("global_prompt_budgets") or {}).items()),
        "global_prompt_closure_files": list(custom_policy.get("global_prompt_closure_files") or ()),
        "prompt_closure_files_explicit": bool(custom_policy.get("prompt_closure_files_explicit", False)),
    }
    digest = hashlib.sha256(
        json.dumps(scope_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    return _xdg_cache_home() / "vesper" / "closure_index" / f"{digest}.json"


def _stat_for_index(abs_path: Path, *, allow_1hop: bool) -> Optional[List[int]]:
    try:
        lst = os.lstat(abs_path)
    except OSError:
        return None
    if stat.S_ISLNK(lst.st_mode):
        if not allow_1hop:
            return None
        _, err, resolved = _read_global_file_controlled_1hop(abs_path)
        if err is not None or resolved is None:
            return None
        try:
            lst = os.lstat(resolved)
        except OSError:
            return None
    if not stat.S_ISREG(lst.st_mode):
        return None
    return [lst.st_dev, lst.st_ino, lst.st_mtime_ns, lst.st_ctime_ns, lst.st_size]


def _read_cached_forward_index(cache_path: Path) -> Optional[Dict[str, Any]]:
    try:
        lst = os.lstat(cache_path)
    except OSError:
        return None
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_uid != os.getuid():
        return None
    if lst.st_size > _MAX_BOUNCE_STATE_BYTES:
        return None
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(cache_path), open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                return None
            chunks: List[bytes] = []
            while True:
                chunk = os.read(fd, 16384)
                if not chunk:
                    break
                chunks.append(chunk)
            data = json.loads(b"".join(chunks).decode("utf-8"))
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("schema_version") != _FORWARD_INDEX_SCHEMA_VERSION:
        return None
    return data


def _write_cached_forward_index(cache_path: Path, doc: Mapping[str, Any]) -> None:
    tmp_name: Optional[str] = None
    try:
        parent = cache_path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        if os.path.lexists(cache_path):
            lst = os.lstat(cache_path)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                return
        payload = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".vesper_cidx_", suffix=".tmp", dir=str(parent))
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
        os.replace(tmp_name, str(cache_path))
        tmp_name = None
    except OSError:
        pass
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _load_or_build_forward_index(
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
) -> Tuple[Set[str], List[_ClosureRoot]]:
    """Build or validate cached forward-reference index from closure roots (depth <= 3, zero os.walk)."""
    roots = _discover_closure_roots(cwd_real, custom_policy)
    if not roots:
        return set(), roots

    root_stats: Dict[str, List[int]] = {}
    for r in roots:
        st_pair = _stat_for_index(r.abs_path, allow_1hop=r.allow_1hop)
        if st_pair is not None:
            root_stats[r.key] = st_pair

    cache_path = _forward_index_cache_path(cwd_real, custom_policy)
    cached = _read_cached_forward_index(cache_path)
    if cached is not None:
        c_root_stats = cached.get("root_stats")
        c_node_stats = cached.get("node_stats")
        c_members = cached.get("members")
        c_missing = cached.get("missing_targets")
        if (
            isinstance(c_root_stats, dict)
            and isinstance(c_node_stats, dict)
            and isinstance(c_members, list)
            and isinstance(c_missing, list)
            and c_root_stats == root_stats
        ):
            # Validate non-root existing nodes and check if any previously missing target now exists
            valid = True
            for n_abs_str, expected_pair in c_node_stats.items():
                cur_pair = _stat_for_index(Path(n_abs_str), allow_1hop=False)
                if cur_pair != expected_pair:
                    valid = False
                    break
            if valid:
                for m_abs_str in c_missing:
                    if os.path.lexists(m_abs_str):
                        valid = False
                        break
            if valid:
                return set(str(x) for x in c_members), roots

    # Cache miss or stale: BFS forward traversal from known roots (max depth _MAX_FORWARD_INDEX_DEPTH, cycle-safe)
    # S-R2-1: Independent 256-entry caps per domain (global vs workspace) rather than one shared pool.
    members: Set[str] = set()
    visited_global: Set[str] = set()
    visited_workspace: Set[str] = set()
    node_stats: Dict[str, List[int]] = {}
    missing_abs: List[str] = []
    queue: List[Tuple[str, str, Path, Path, bool, bool, int]] = [
        (r.key, r.display, r.abs_path, r.domain_root, r.is_global, r.allow_1hop, 0) for r in roots
    ]

    while queue and (
        len(visited_global) < _MAX_GLOBAL_CLOSURE_FILES
        or len(visited_workspace) < _MAX_WORKSPACE_CLOSURE_FILES
    ):
        key, disp, abs_p, dom_root, is_glob, allow_1hop, depth = queue.pop(0)
        dom_visited = visited_global if is_glob else visited_workspace
        dom_cap = _MAX_GLOBAL_CLOSURE_FILES if is_glob else _MAX_WORKSPACE_CLOSURE_FILES
        if key in dom_visited or len(dom_visited) >= dom_cap:
            continue
        members.add(key)
        dom_visited.add(key)

        raw_bytes, err, resolved_p = _read_closure_node_bytes(abs_p, dom_root, allow_1hop=allow_1hop)
        if err == "MISSING":
            missing_abs.append(str(abs_p))
            continue
        if err is not None or raw_bytes is None:
            continue

        if depth > 0 and resolved_p is not None:
            st_pair = _stat_for_index(resolved_p, allow_1hop=False)
            if st_pair is not None:
                node_stats[str(resolved_p)] = st_pair

        if depth >= _MAX_FORWARD_INDEX_DEPTH:
            continue

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue

        link_base_abs = resolved_p if resolved_p is not None else abs_p
        link_dom_root = link_base_abs.parent if is_glob else dom_root
        for link in _extract_local_links(text):
            child = _resolve_child_link(key, disp, link_base_abs, link_dom_root, is_glob, link)
            if child is None:
                continue
            c_key, c_disp, c_abs, c_dom = child
            members.add(c_key)
            if c_key not in dom_visited:
                queue.append((c_key, c_disp, c_abs, c_dom, is_glob, False, depth + 1))

    _write_cached_forward_index(
        cache_path,
        {
            "schema_version": _FORWARD_INDEX_SCHEMA_VERSION,
            "root_stats": root_stats,
            "node_stats": node_stats,
            "members": sorted(members),
            "missing_targets": sorted(set(missing_abs)),
        },
    )
    return members, roots


def _compute_closure_bytes(
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
    *,
    roots: Optional[List[_ClosureRoot]] = None,
    target: Optional[_ResolvedTarget] = None,
    old_target_bytes: Optional[bytes] = None,
    new_target_bytes: Optional[bytes] = None,
    has_projected_edit: bool = False,
    target_is_root: bool = False,
    include_missing: bool = False,
) -> Tuple[int, str, Optional[int], Optional[str], Set[str]]:
    """Compute SHA-256-deduplicated closure bytes in a single pass with shared per-call file cache.

    When `has_projected_edit` is True, evaluates both before (`old_target_bytes`, or None if new file)
    and after (`new_target_bytes`, or None if delete_file) within ONE call, reading every unchanged
    file from disk at most once.

    Returns `(old_bytes, old_digest, new_bytes_or_none, new_digest_or_none, visited_keys)`.
    """
    virtual_roots: List[_ClosureRoot] = []
    if target is not None and target_is_root:
        dom = target.abs_path.parent if target.is_global else (cwd_real or target.abs_path.parent)
        virtual_roots.append(
            _ClosureRoot(
                key=target.key,
                display=target.display,
                abs_path=target.abs_path,
                domain_root=dom,
                is_global=target.is_global,
                allow_1hop=target.is_declared_global_key,
            )
        )

    base_roots = list(roots) if roots is not None else _discover_closure_roots(cwd_real, custom_policy)
    if virtual_roots:
        existing_keys = {r.key for r in base_roots}
        for vr in virtual_roots:
            if vr.key not in existing_keys:
                base_roots.append(vr)
        base_roots.sort(key=lambda r: r.key)

    disk_cache: Dict[str, Tuple[Optional[bytes], Optional[str], Optional[Path]]] = {}

    def _read_cached(abs_p: Path, dom_root: Path, allow_1hop: bool) -> Tuple[Optional[bytes], Optional[str], Optional[Path]]:
        ck = f"{int(allow_1hop)}::{abs_p}"
        if ck not in disk_cache:
            disk_cache[ck] = _read_closure_node_bytes(abs_p, dom_root, allow_1hop=allow_1hop)
        return disk_cache[ck]

    def _traverse(override_key: Optional[str], override_bytes: Optional[bytes], override_active: bool) -> Tuple[int, str, Set[str]]:
        # S-R2-1: Independent 256-entry caps per domain (global vs workspace).
        # S-R2-4: Enforce _MAX_FORWARD_INDEX_DEPTH consistently with forward-index construction.
        queue: List[Tuple[str, str, Path, Path, bool, bool, int]] = [
            (r.key, r.display, r.abs_path, r.domain_root, r.is_global, r.allow_1hop, 0) for r in base_roots
        ]
        visited_global: Set[str] = set()
        visited_workspace: Set[str] = set()
        missing: Set[str] = set()
        unique_sha_sizes: Dict[str, int] = {}

        while queue and (
            len(visited_global) < _MAX_GLOBAL_CLOSURE_FILES
            or len(visited_workspace) < _MAX_WORKSPACE_CLOSURE_FILES
        ):
            key, disp, abs_p, dom_root, is_glob, allow_1hop, depth = queue.pop(0)
            dom_visited = visited_global if is_glob else visited_workspace
            dom_cap = _MAX_GLOBAL_CLOSURE_FILES if is_glob else _MAX_WORKSPACE_CLOSURE_FILES
            if key in dom_visited or key in missing or len(dom_visited) >= dom_cap:
                continue

            raw_bytes: Optional[bytes] = None
            resolved_p: Optional[Path] = abs_p
            if override_active and override_key == key:
                if override_bytes is None:
                    # Target does not exist (new file before creation, or deleted file after deletion)
                    if include_missing:
                        missing.add(key)
                    continue
                raw_bytes = override_bytes
                if allow_1hop and os.path.islink(abs_p):
                    _, _, rp = _read_cached(abs_p, dom_root, True)
                    if rp is not None:
                        resolved_p = rp
            else:
                data, err, rp = _read_cached(abs_p, dom_root, allow_1hop)
                if include_missing and err == "MISSING":
                    missing.add(key)
                if err is not None or data is None:
                    continue
                raw_bytes = data
                if rp is not None:
                    resolved_p = rp

            dom_visited.add(key)
            digest = hashlib.sha256(raw_bytes).hexdigest()
            if digest not in unique_sha_sizes:
                unique_sha_sizes[digest] = len(raw_bytes)

            if depth >= _MAX_FORWARD_INDEX_DEPTH:
                continue

            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                continue

            link_base_abs = resolved_p if resolved_p is not None else abs_p
            link_dom_root = link_base_abs.parent if is_glob else dom_root
            for link in _extract_local_links(text):
                child = _resolve_child_link(key, disp, link_base_abs, link_dom_root, is_glob, link)
                if child is None:
                    continue
                c_key, c_disp, c_abs, c_dom = child
                if c_key not in dom_visited:
                    queue.append((c_key, c_disp, c_abs, c_dom, is_glob, False, depth + 1))

        total_bytes = sum(unique_sha_sizes.values())
        graph_digest = hashlib.sha256(
            "|".join(sorted(unique_sha_sizes.keys())).encode("ascii")
        ).hexdigest()
        return total_bytes, graph_digest, visited_global | visited_workspace | missing

    t_key = target.key if target is not None else None
    old_total, old_digest, old_seen = _traverse(t_key, old_target_bytes, has_projected_edit)
    if not has_projected_edit:
        return old_total, old_digest, None, None, old_seen

    new_total, new_digest, new_seen = _traverse(t_key, new_target_bytes, True)
    return old_total, old_digest, new_total, new_digest, old_seen | new_seen


def _compute_policy_hash(custom_policy: Mapping[str, Any]) -> str:
    canonical: Dict[str, Any] = {
        "prompt_budgets": sorted((custom_policy.get("prompt_budgets") or {}).items()),
        "prompt_closure_budget": custom_policy.get("prompt_closure_budget"),
        "prompt_closure_files": list(custom_policy.get("prompt_closure_files") or ()),
        "rule_ledger_path": custom_policy.get("rule_ledger_path"),
        "prompt_bounce_limit": custom_policy.get("prompt_bounce_limit", 2),
    }
    if custom_policy.get("global_prompt_budgets"):
        canonical["global_prompt_budgets"] = sorted(custom_policy["global_prompt_budgets"].items())
    if custom_policy.get("global_prompt_closure_files"):
        canonical["global_prompt_closure_files"] = list(custom_policy["global_prompt_closure_files"])
    if custom_policy.get("allow_flat_rewrite"):
        canonical["allow_flat_rewrite"] = True
    if custom_policy.get("closure_scan_roots"):
        canonical["closure_scan_roots"] = list(custom_policy["closure_scan_roots"])
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _resolve_bounce_state_path(
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
) -> Tuple[Optional[Path], Optional[Path]]:
    """Return `(effective_state_path, legacy_workspace_path_or_none)`."""
    legacy_path = (cwd_real / ".vesper" / "prompt_bounce_state.json") if cwd_real is not None else None
    eff_raw = custom_policy.get("effective_bounce_state_path")
    if isinstance(eff_raw, str) and eff_raw.strip():
        eff = Path(os.path.normpath(os.path.expanduser(eff_raw.strip())))
        is_explicit = bool(custom_policy.get("bounce_state_is_explicit", False))
        return eff, (None if is_explicit else legacy_path)

    raw = custom_policy.get("prompt_bounce_state_path")
    if isinstance(raw, str) and raw.strip():
        p = Path(os.path.expanduser(raw.strip()))
        if not p.is_absolute() and cwd_real is not None:
            p = cwd_real / p
        return Path(os.path.normpath(str(p))), None

    # Fallback default XDG path if custom_policy was constructed directly without load_custom_protected_policy
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(os.path.expanduser(xdg)) if xdg else (Path(os.path.expanduser("~")) / ".local" / "state")
    scope_key = f"{cwd_real or ''}::{_compute_policy_hash(custom_policy)}"
    scope_hash = hashlib.sha256(scope_key.encode("utf-8")).hexdigest()[:16]
    return Path(os.path.normpath(str(base / "vesper" / "bounce" / f"{scope_hash}.json"))), legacy_path


def _read_bounce_state(state_path: Path) -> Tuple[Optional[Dict[str, int]], Optional[str]]:
    """Read bounce state file with O_NOFOLLOW, regular-file, and UID verification."""
    try:
        lst = os.lstat(state_path)
    except FileNotFoundError:
        return {}, None
    except OSError as exc:
        return None, f"Unable to stat bounce state file: {exc}"
    if stat.S_ISLNK(lst.st_mode):
        return None, "Bounce state file must not be a symlink"
    if not stat.S_ISREG(lst.st_mode):
        return None, "Bounce state file must be a regular file"
    if lst.st_uid != os.getuid():
        return None, "Bounce state file ownership mismatch"
    if lst.st_size > _MAX_BOUNCE_STATE_BYTES:
        return None, f"Bounce state file exceeds {_MAX_BOUNCE_STATE_BYTES} bytes"

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(state_path), open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, "Bounce state file must be a regular file"
            if fst.st_uid != os.getuid():
                return None, "Bounce state file ownership mismatch"
            if fst.st_size > _MAX_BOUNCE_STATE_BYTES:
                return None, f"Bounce state file exceeds {_MAX_BOUNCE_STATE_BYTES} bytes"
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 16384)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_BOUNCE_STATE_BYTES:
                    return None, f"Bounce state file exceeds {_MAX_BOUNCE_STATE_BYTES} bytes"
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Corrupt bounce state file: {exc}"
    if not isinstance(data, dict):
        return None, "Bounce state JSON root must be an object"
    out: Dict[str, int] = {}
    for k, v in data.items():
        if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int) or v < 0:
            return None, "Corrupt bounce state entry"
        out[k] = v
    return out, None


def _write_bounce_state_atomic(state_path: Path, state: Mapping[str, int]) -> Optional[str]:
    tmp_name: Optional[str] = None
    try:
        parent = state_path.parent
        if os.path.lexists(state_path):
            lst = os.lstat(state_path)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                return "Bounce state target is a symlink or non-regular file"
            if lst.st_uid != os.getuid():
                return "Bounce state file ownership mismatch"
        payload = json.dumps(dict(sorted(state.items())), indent=2, sort_keys=True).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".vesper_bounce_", suffix=".tmp", dir=str(parent))
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, str(state_path))
        tmp_name = None
        return None
    except OSError as exc:
        return f"Unable to persist bounce state: {exc}"
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _merge_legacy_bounce_state(
    state: Dict[str, int],
    key: str,
    legacy_path: Optional[Path],
    state_path: Path,
) -> None:
    """Merge counts via max(old, new) from legacy workspace bounce state if key is not yet migrated."""
    if legacy_path is None or key in state or legacy_path == state_path:
        return
    if not os.path.lexists(legacy_path):
        return
    legacy_data, legacy_err = _read_bounce_state(legacy_path)
    if legacy_err is not None or not legacy_data:
        return
    for lk, lv in legacy_data.items():
        cur = state.get(lk, 0)
        if lv > cur:
            state[lk] = lv


def _check_bounce_state_integrity(state_path: Optional[Path]) -> Optional[str]:
    """Verify existing bounce state file (and parent dir) is untampered; return error or None."""
    if state_path is None:
        return None
    parent = state_path.parent
    if os.path.lexists(parent):
        try:
            pst = os.lstat(parent)
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
                return "Bounce state parent directory must not be a symlink or non-directory"
        except OSError as exc:
            return f"Unable to stat bounce state parent directory: {exc}"
    if os.path.lexists(state_path):
        _, err = _read_bounce_state(state_path)
        return err
    return None


def _update_bounce_counter(
    state_path: Optional[Path],
    key: str,
    *,
    increment: bool,
    legacy_path: Optional[Path] = None,
    enforce_0700_dir: bool = True,
) -> Tuple[int, Optional[str]]:
    if state_path is None:
        return (1 if increment else 0), None
    parent = state_path.parent
    try:
        if os.path.lexists(parent):
            pst = os.lstat(parent)
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
                return 0, "Bounce state parent directory must not be a symlink"
        elif increment:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if enforce_0700_dir:
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
        lock_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError as exc:
        return 0, (f"Unable to open bounce state directory: {exc}" if increment else None)
    except OSError as exc:
        return 0, f"Unable to open bounce state directory: {exc}"

    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state, err = _read_bounce_state(state_path)
        if err is not None or state is None:
            return 0, err or "Bounce state unreadable"
        _merge_legacy_bounce_state(state, key, legacy_path, state_path)
        old_val = state.get(key, 0)
        new_val = old_val + 1 if increment else 0
        if new_val == old_val and key in state:
            return new_val, None
        if not increment and key not in state and old_val == 0:
            return 0, None
        state[key] = new_val
        return new_val, _write_bounce_state_atomic(state_path, state)
    except OSError as exc:
        return 0, f"Unable to lock bounce state directory: {exc}"
    finally:
        os.close(lock_fd)


def _load_active_rule_ledger(
    cwd_real: Optional[Path],
    custom_policy: Mapping[str, Any],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Load `rule_ledger.json` when explicitly configured or auto-present at `<cwd>/.vesper/rule_ledger.json`."""
    explicit_path = custom_policy.get("rule_ledger_path")
    ledger_path: Optional[Path] = None
    explicit = False

    if isinstance(explicit_path, str) and explicit_path.strip():
        explicit = True
        p = Path(os.path.expanduser(explicit_path.strip()))
        if not p.is_absolute() and cwd_real is not None:
            p = cwd_real / p
        ledger_path = Path(os.path.normpath(str(p)))
    elif cwd_real is not None:
        auto_cand = cwd_real / ".vesper" / "rule_ledger.json"
        if os.path.lexists(auto_cand):
            ledger_path = auto_cand

    if ledger_path is None:
        return None, None

    raw_bytes, err = _read_regular_file_confined(
        ledger_path,
        cwd_real if not explicit else None,
        max_bytes=_MAX_LEDGER_BYTES,
    )
    if err is not None or raw_bytes is None:
        return None, f"Active rule_ledger.json invalid or unreadable ({err}): {ledger_path}"
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Active rule_ledger.json invalid JSON: {exc}"
    if not isinstance(data, dict) or data.get("schema_version") != "1.0" or not isinstance(data.get("rules"), list):
        return None, "Active rule_ledger.json schema invalid (requires schema_version='1.0' and rules array)"
    return data, None


def _project_edit_content(
    tool_lower: str,
    args: Mapping[str, Any],
    target: _ResolvedTarget,
    cwd_real: Optional[Path],
) -> Tuple[Optional[str], Optional[bytes], int, Optional[str]]:
    """Compute `(projected_text, old_bytes_raw_or_none, old_file_bytes, error_reason)` without modifying disk."""
    old_bytes_raw: Optional[bytes] = None
    old_file_bytes = 0
    if os.path.lexists(target.abs_path):
        if target.is_declared_global_key:
            old_bytes_raw, r_err, _ = _read_global_file_controlled_1hop(target.abs_path)
        elif target.is_global:
            old_bytes_raw, r_err = _read_regular_file_confined(target.abs_path, target.abs_path.parent)
        else:
            old_bytes_raw, r_err = _read_regular_file_confined(target.abs_path, cwd_real)
        if r_err is not None:
            return None, None, 0, f"Cannot read existing prompt file safely ({r_err})"
        old_file_bytes = len(old_bytes_raw or b"")

    if tool_lower == "delete_file":
        return "", old_bytes_raw, old_file_bytes, None

    if tool_lower in ("write_file", "create_file"):
        content = next(
            (args[k] for k in ("Content", "content", "new_content") if isinstance(args.get(k), str)),
            None,
        )
        if content is None:
            return None, old_bytes_raw, old_file_bytes, "Write tool missing string Content payload"
        return content, old_bytes_raw, old_file_bytes, None

    has_edits_list = any(isinstance(args.get(k), list) for k in ("Edits", "edits", "ReplacementChunks"))
    has_single_pair = (
        isinstance(args.get("Target"), str)
        or isinstance(args.get("old_string"), str)
        or isinstance(args.get("TargetContent"), str)
    )

    if not has_edits_list and not has_single_pair:
        content = next(
            (args[k] for k in ("Content", "content", "new_content") if isinstance(args.get(k), str)),
            None,
        )
        if content is not None:
            return content, old_bytes_raw, old_file_bytes, None
        return None, old_bytes_raw, old_file_bytes, "Edit tool missing Target/old_string/Edits or Content payload"

    if old_bytes_raw is None:
        return None, None, 0, "Cannot compute projected edit size: target file does not exist on disk"
    try:
        current_text = old_bytes_raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, old_bytes_raw, old_file_bytes, "Cannot compute projected edit size: target file is not valid UTF-8"

    if has_edits_list:
        edits_raw = next(args[k] for k in ("Edits", "edits", "ReplacementChunks") if isinstance(args.get(k), list))
        if not edits_raw:
            return None, old_bytes_raw, old_file_bytes, "Edit list is empty"
        projected = current_text
        for item in edits_raw:
            if not isinstance(item, Mapping):
                return None, old_bytes_raw, old_file_bytes, "Malformed edit entry in Edits list"
            tgt = next(
                (item[k] for k in ("Target", "old_string", "TargetContent") if isinstance(item.get(k), str)),
                None,
            )
            rep = next(
                (item[k] for k in ("Replacement", "new_string", "ReplacementContent") if isinstance(item.get(k), str)),
                None,
            )
            if tgt is None or rep is None or not tgt:
                return None, old_bytes_raw, old_file_bytes, "Edit entry missing non-empty Target/Replacement strings"
            if tgt not in projected:
                return None, old_bytes_raw, old_file_bytes, "Edit Target not found in current file content"
            replace_all = item.get("replace_all")
            if replace_all is False:
                projected = projected.replace(tgt, rep, 1)
            else:
                projected = projected.replace(tgt, rep)
        return projected, old_bytes_raw, old_file_bytes, None

    if isinstance(args.get("Target"), str):
        tgt = args["Target"]
        rep = args.get("Replacement")
        replace_all = args.get("replace_all", True)
    elif isinstance(args.get("old_string"), str):
        tgt = args["old_string"]
        rep = args.get("new_string")
        replace_all = args.get("replace_all", False)
    else:
        tgt = str(args.get("TargetContent", ""))
        rep = args.get("ReplacementContent")
        replace_all = args.get("AllowMultiple", False)

    if not isinstance(rep, str) or not tgt:
        return None, old_bytes_raw, old_file_bytes, "Edit missing non-empty target/replacement strings"
    if tgt not in current_text:
        return None, old_bytes_raw, old_file_bytes, "Edit target string not found in current file content"
    projected = current_text.replace(tgt, rep) if replace_all else current_text.replace(tgt, rep, 1)
    return projected, old_bytes_raw, old_file_bytes, None


def _slice_intact_in_text(projected_text: str, line_start: int, line_end: int, expected_sha256: str) -> bool:
    """Return True if the exact LF-normalized slice matching `expected_sha256` survives in `projected_text`."""
    normalized = projected_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines()
    span = line_end - line_start + 1
    if span < 1 or len(lines) < span:
        return False

    if line_end <= len(lines):
        same_slice = "\n".join(lines[line_start - 1 : line_end])
        if hashlib.sha256(same_slice.encode("utf-8")).hexdigest() == expected_sha256:
            return True

    for idx in range(0, len(lines) - span + 1):
        window = "\n".join(lines[idx : idx + span])
        if hashlib.sha256(window.encode("utf-8")).hexdigest() == expected_sha256:
            return True
    return False


def _rule_is_verified_on_disk(rule: Mapping[str, Any], cwd_real: Path) -> bool:
    """True iff clause-origin rule has status=='verified', existing validator matching SHA-256, and existing test_paths.

    Pure-spec rules (`origin == 'pure_spec'` / `source_mode == 'pure_spec'` / `source_file is None`)
    NEVER grant prompt-budget ratchet clause-evaporation exemption.
    """
    if (
        rule.get("origin") == "pure_spec"
        or rule.get("source_mode") == "pure_spec"
        or rule.get("evaporation_check") == "skipped"
        or rule.get("source_file") is None
    ):
        return False
    if rule.get("status") != "verified":
        return False
    val_rel = rule.get("validator_path")
    val_sha = rule.get("validator_sha256")
    test_paths = rule.get("test_paths")
    if (
        not isinstance(val_rel, str)
        or not val_rel.strip()
        or not isinstance(val_sha, str)
        or len(val_sha) != 64
        or not isinstance(test_paths, list)
        or not test_paths
    ):
        return False

    val_norm = posixpath.normpath(val_rel.strip().replace("\\", "/"))
    if val_norm.startswith("/") or val_norm.startswith(".."):
        return False
    val_bytes, v_err = _read_regular_file_confined(cwd_real / val_norm, cwd_real)
    if v_err is not None or val_bytes is None:
        return False
    if hashlib.sha256(val_bytes).hexdigest() != val_sha.lower():
        return False

    for tp in test_paths:
        if not isinstance(tp, str) or not tp.strip():
            return False
        tp_norm = posixpath.normpath(tp.strip().replace("\\", "/"))
        if tp_norm.startswith("/") or tp_norm.startswith(".."):
            return False
        tp_bytes, t_err = _read_regular_file_confined(cwd_real / tp_norm, cwd_real)
        if t_err is not None or tp_bytes is None:
            return False
    return True


def _check_rule_conservation(
    ledger: Mapping[str, Any],
    target_rel_lower: str,
    target_display: str,
    projected_text: str,
    cwd: Optional[str],
    cwd_real: Optional[Path],
    payload: Mapping[str, Any],
    args: Mapping[str, Any],
    now_ts: float,
    load_crypto_fn: Callable[[], Any],
) -> Tuple[List[str], Optional[str]]:
    """Return `(missing_rule_ids, unlock_error_detail)` for any conserved rule evaporating from target."""
    tracked_rules: List[Mapping[str, Any]] = []
    for rule in ledger.get("rules", ()):
        if not isinstance(rule, Mapping):
            continue
        if (
            rule.get("origin") == "pure_spec"
            or rule.get("source_mode") == "pure_spec"
            or rule.get("evaporation_check") == "skipped"
        ):
            continue
        sf = rule.get("source_file")
        if not isinstance(sf, str) or not sf.strip():
            continue
        sf_norm = posixpath.normpath(sf.strip().replace("\\", "/"))
        while sf_norm.startswith("./"):
            sf_norm = sf_norm[2:]
        if sf_norm.lower() == target_rel_lower:
            tracked_rules.append(rule)

    if not tracked_rules:
        return [], None

    evaporated: List[str] = []
    for rule in tracked_rules:
        rule_id = str(rule.get("rule_id", "<unknown>"))
        ls = rule.get("line_start")
        le = rule.get("line_end")
        src_sha = rule.get("source_sha256")
        if (
            isinstance(ls, bool)
            or not isinstance(ls, int)
            or isinstance(le, bool)
            or not isinstance(le, int)
            or ls < 1
            or le < ls
            or not isinstance(src_sha, str)
            or len(src_sha) != 64
        ):
            evaporated.append(rule_id)
            continue

        if _slice_intact_in_text(projected_text, ls, le, src_sha.lower()):
            continue

        codifiable = rule.get("codifiable")
        if codifiable is True:
            if cwd_real is not None and _rule_is_verified_on_disk(rule, cwd_real):
                continue
            evaporated.append(rule_id)
        elif codifiable is False and rule.get("protected_judgment") is True:
            evaporated.append(rule_id)

    if not evaporated:
        return [], None

    crypto = load_crypto_fn()
    env_obj = crypto.resolve_unlock_envelope(payload, args, "")
    if env_obj is not None:
        ok, env_reason = crypto.verify_unlock_envelope(
            env_obj,
            target_display,
            projected_text,
            cwd,
            now_ts,
            allow_delete_grant=False,
            required_action="retire_prompt_rule",
        )
        if ok:
            return [], None
        return evaporated, env_reason

    return evaporated, "missing signed retire_prompt_rule unlock envelope"


_MEMORY_SLIM_DENY_VERDICTS: frozenset[RatchetVerdict] = frozenset(
    {
        RatchetVerdict.DENY_BUDGET_EXCEEDED,
        RatchetVerdict.DENY_RATCHET_GROWTH,
        RatchetVerdict.DENY_RATCHET_FLAT_AT_BUDGET,
        RatchetVerdict.DENY_RATCHET_FLAT_OVER_BUDGET,
    }
)


def _build_denial(
    *,
    underlying_code: str,
    summary: str,
    target_display: str,
    old_bytes: int,
    projected_bytes: Optional[int],
    budget_bytes: Optional[int],
    old_closure_bytes: Optional[int],
    projected_closure_bytes: Optional[int],
    closure_budget: Optional[int],
    missing_rule_ids: Sequence[str],
    bounce_count: int,
    bounce_limit: int,
    verdict: Optional[RatchetVerdict] = None,
    file_verdict: Optional[RatchetVerdict] = None,
    closure_verdict: Optional[RatchetVerdict] = None,
) -> Dict[str, Any]:
    is_breaker = bounce_count > bounce_limit
    code = "PROMPT_BOUNCE_BREAKER" if is_breaker else underlying_code
    status = "COOLDOWN_DEFER" if is_breaker else "DENIED"
    bounces_remaining = max(0, bounce_limit - bounce_count)
    excess_bytes = 0
    if budget_bytes is not None and projected_bytes is not None and projected_bytes > budget_bytes:
        excess_bytes = projected_bytes - budget_bytes
    elif closure_budget is not None and projected_closure_bytes is not None and projected_closure_bytes > closure_budget:
        excess_bytes = projected_closure_bytes - closure_budget

    contract: Dict[str, Any] = {
        "code": code,
        "status": status,
        "underlying_code": underlying_code,
        "verdict": verdict.value if verdict is not None else None,
        "file_verdict": file_verdict.value if file_verdict is not None else None,
        "closure_verdict": closure_verdict.value if closure_verdict is not None else None,
        "target": target_display,
        "old_bytes": old_bytes,
        "projected_bytes": projected_bytes,
        "budget_bytes": budget_bytes,
        "excess_bytes": excess_bytes,
        "old_closure_bytes": old_closure_bytes,
        "projected_closure_bytes": projected_closure_bytes,
        "closure_budget": closure_budget,
        "missing_rule_ids": list(missing_rule_ids),
        "bounces": bounce_count,
        "bounce_limit": bounce_limit,
        "bounces_remaining": bounces_remaining,
        "remediation": [
            f"vesper rules scan {target_display} --json",
            "vesper rules compile --spec <spec.json> --rule-id <RULE_ID> --validator-out <validator.py> --test-out <test.py> --json",
            "vesper rules gate --ledger .vesper/rule_ledger.json --repo . --json",
            "06_playbooks/prompt_to_code_extraction.md",
        ],
    }
    if _basename_lower(target_display) == "memory.md" and (
        verdict in _MEMORY_SLIM_DENY_VERDICTS
        or file_verdict in _MEMORY_SLIM_DENY_VERDICTS
        or closure_verdict in _MEMORY_SLIM_DENY_VERDICTS
    ):
        from shlex import quote

        arg = "./" + target_display if target_display.startswith("-") else target_display
        contract["suggested_command"] = f"vesper slim memory {quote(arg)} --plan"
    prefix = f"[G5:{code}]"
    if is_breaker:
        msg = (
            f"{prefix} Circuit breaker COOLDOWN_DEFER after {bounce_count} consecutive denials "
            f"(limit={bounce_limit}) on {target_display!r}: {summary}. Stop retrying and compile rules or hand off."
        )
    else:
        msg = f"{prefix} {summary}"
    return {
        "decision": "deny",
        "reason": f"{msg} | contract={json.dumps(contract, separators=(',', ':'), ensure_ascii=False)}",
    }


def _target_matches_closure_root(
    target: _ResolvedTarget,
    custom_policy: Mapping[str, Any],
) -> bool:
    if target.is_global:
        if target.is_declared_global_key:
            return True
        g_pats = custom_policy.get("global_prompt_closure_files") or ()
        if g_pats and any(_matches_global_pattern(target.abs_path.as_posix(), gp) for gp in g_pats):
            return True
        return False

    if not target.in_cwd:
        return False

    closure_patterns = custom_policy.get("prompt_closure_files") or ()
    scan_roots = custom_policy.get("closure_scan_roots") or ()
    if closure_patterns:
        cand_low = target.display.replace("\\", "/").lower()
        while cand_low.startswith("./"):
            cand_low = cand_low[2:]
        for raw_pat in closure_patterns:
            pat = raw_pat.strip().replace("\\", "/").lower()
            while pat.startswith("./"):
                pat = pat[2:]
            if not pat:
                continue
            if pat.startswith("**/") and scan_roots:
                in_scan_root = False
                for sr in scan_roots:
                    sr_clean = sr.strip().replace("\\", "/").strip("/")
                    while sr_clean.startswith("./"):
                        sr_clean = sr_clean[2:]
                    sr_low = sr_clean.lower()
                    if sr_low and (cand_low == sr_low or cand_low.startswith(sr_low + "/")):
                        in_scan_root = True
                        break
                if not in_scan_root:
                    continue
            if _matches_closure_pattern(target.display, (raw_pat,)):
                return True
    if _use_default_closure_basenames(custom_policy):
        if "/" not in target.display and target.key in DEFAULT_CLOSURE_BASENAMES:
            return True
    return False


def evaluate_prompt_budget_gate(
    *,
    tool_lower: str,
    args: Mapping[str, Any],
    path_values: Sequence[str],
    is_shell: bool,
    cmd_text: str,
    cwd: Optional[str],
    payload: Mapping[str, Any],
    custom_policy: Mapping[str, Any],
    now_ts: float,
    load_ast_fn: Callable[[], Any],
    load_crypto_fn: Callable[[], Any],
) -> Tuple[Optional[Dict[str, Any]], Optional[Callable[[], None]]]:
    """Evaluate Prompt-Budget Closure Ratchet & Rule Conservation Lock.

    Returns `(denial_dict_or_none, on_allow_reset_callback_or_none)`.
    """
    prompt_budgets: Mapping[str, int] = custom_policy.get("prompt_budgets") or {}
    global_budgets: Mapping[str, int] = custom_policy.get("global_prompt_budgets") or {}
    closure_budget: Optional[int] = custom_policy.get("prompt_closure_budget")
    if not prompt_budgets and not global_budgets and closure_budget is None:
        return None, None

    cwd_real: Optional[Path] = Path(cwd).expanduser().resolve() if cwd else None
    bounce_limit = int(custom_policy.get("prompt_bounce_limit", 2))
    allow_flat_rewrite = bool(custom_policy.get("allow_flat_rewrite", False))
    policy_hash = _compute_policy_hash(custom_policy)
    state_path, legacy_bounce_path = _resolve_bounce_state_path(cwd_real, custom_policy)
    enforce_0700 = not bool(custom_policy.get("bounce_state_is_explicit", False))

    # Load rule ledger if configured or auto-present
    ledger_data, ledger_err = _load_active_rule_ledger(cwd_real, custom_policy)
    if ledger_err is not None:
        return {
            "decision": "deny",
            "reason": f"[G5:RULE_EVAPORATION_BLOCKED] {ledger_err}",
        }, None

    ledger_source_files: Set[str] = set()
    if ledger_data is not None:
        for r in ledger_data.get("rules", ()):
            if isinstance(r, Mapping) and isinstance(r.get("source_file"), str):
                sf = posixpath.normpath(r["source_file"].strip().replace("\\", "/"))
                while sf.startswith("./"):
                    sf = sf[2:]
                if sf:
                    ledger_source_files.add(sf.lower())

    index_cache: Dict[str, Any] = {}

    def _get_forward_index() -> Tuple[Set[str], List[_ClosureRoot]]:
        if "data" not in index_cache:
            index_cache["data"] = _load_or_build_forward_index(cwd_real, custom_policy)
        return index_cache["data"]

    def _classify_target_relevance(target: _ResolvedTarget) -> Tuple[Optional[int], bool, bool, bool]:
        """Return `(file_budget, is_ledger_tracked, is_closure_root, in_closure_index)`."""
        f_budget = _match_file_budget(target, custom_policy)
        is_ledger = (not target.is_global) and target.in_cwd and (target.key in ledger_source_files)
        is_root = _target_matches_closure_root(target, custom_policy) or (
            f_budget is not None and not custom_policy.get("prompt_closure_files_explicit", False)
        )
        in_index = False
        if closure_budget is not None and not is_root:
            idx_members, _ = _get_forward_index()
            if target.key in idx_members:
                in_index = True
        return f_budget, is_ledger, is_root, in_index

    # 1. Shell mutations: Target-First Short-Circuit (zero os.walk / zero closure calc for unrelated targets)
    if is_shell and cmd_text.strip():
        raw_shell_candidates: List[str] = []

        def _collect_shell_target(raw_p: str) -> bool:
            if raw_p:
                raw_shell_candidates.append(raw_p)
            return True

        ast_mod = load_ast_fn()
        shell_callbacks = {
            "is_secret_path": lambda _p: False,
            "is_critical_root": lambda _p: False,
            "is_protected_path": _collect_shell_target,
            "is_guarded_script": None,
            "check_g1_raw_cred": lambda _t, _tl=None: False,
        }
        ast_mod.analyze_shell_command(cmd_text, shell_callbacks, 0)
        for m in _SHELL_WRITE_RE.finditer(cmd_text):
            cand = m.group(1).strip().strip("'\"")
            if cand:
                raw_shell_candidates.append(cand)

        if not raw_shell_candidates:
            return None, None

        matched_shell_target: Optional[Tuple[_ResolvedTarget, Optional[int], bool]] = None
        seen_cands: Set[str] = set()
        for raw_cand in raw_shell_candidates:
            if raw_cand in seen_cands:
                continue
            seen_cands.add(raw_cand)
            resolved = _resolve_dual_domain_target(raw_cand, cwd_real, custom_policy)
            if resolved is None:
                continue
            f_budget, is_ledger, is_root, in_index = _classify_target_relevance(resolved)
            if f_budget is not None or is_ledger or (closure_budget is not None and (is_root or in_index)):
                matched_shell_target = (resolved, f_budget, is_root)
                break

        if matched_shell_target is None:
            return None, None

        tgt_res, f_budget, is_root = matched_shell_target
        old_b = 0
        if os.path.lexists(tgt_res.abs_path):
            if tgt_res.is_declared_global_key:
                raw_d, err_d, _ = _read_global_file_controlled_1hop(tgt_res.abs_path)
                if err_d is None and raw_d is not None:
                    old_b = len(raw_d)
            elif not os.path.islink(tgt_res.abs_path) and tgt_res.abs_path.is_file():
                try:
                    old_b = tgt_res.abs_path.stat().st_size
                except OSError:
                    old_b = 0

        old_closure_bytes: Optional[int] = None
        if closure_budget is not None:
            _, cached_roots = _get_forward_index() if "data" in index_cache else (set(), None)
            old_closure_bytes, _, _, _, _ = _compute_closure_bytes(
                cwd_real,
                custom_policy,
                roots=cached_roots,
                include_missing=True,
            )

        b_key = f"{tgt_res.key}::{policy_hash}"
        b_count, b_err = _update_bounce_counter(
            state_path,
            b_key,
            increment=True,
            legacy_path=legacy_bounce_path,
            enforce_0700_dir=enforce_0700,
        )
        if b_err is not None:
            return _build_denial(
                underlying_code="PROMPT_BUDGET_EXCEEDED",
                summary=f"Fail-closed cooldown due to bounce state integrity error: {b_err}",
                target_display=tgt_res.display,
                old_bytes=old_b,
                projected_bytes=None,
                budget_bytes=f_budget,
                old_closure_bytes=old_closure_bytes,
                projected_closure_bytes=None,
                closure_budget=closure_budget,
                missing_rule_ids=[],
                bounce_count=bounce_limit + 1,
                bounce_limit=bounce_limit,
            ), None

        return _build_denial(
            underlying_code="PROMPT_BUDGET_EXCEEDED",
            summary=(
                f"Blind/unmeasured shell mutation to budgeted prompt file {tgt_res.display!r} is blocked; "
                "use structured file tools (edit_file/write_file) or compile mechanical rules first."
            ),
            target_display=tgt_res.display,
            old_bytes=old_b,
            projected_bytes=None,
            budget_bytes=f_budget,
            old_closure_bytes=old_closure_bytes,
            projected_closure_bytes=None,
            closure_budget=closure_budget,
            missing_rule_ids=[],
            bounce_count=b_count,
            bounce_limit=bounce_limit,
        ), None

    # 2. Structured write / edit / delete tools: Target-First Short-Circuit
    if not path_values:
        return None, None

    target = _resolve_dual_domain_target(path_values[0], cwd_real, custom_policy)
    if target is None:
        return None, None

    file_budget, is_ledger_tracked, is_closure_root, in_closure_index = _classify_target_relevance(target)
    in_closure_scope = closure_budget is not None and (is_closure_root or in_closure_index)

    # If target was an indirect member of a global root (starts with /), mark is_global=True
    if in_closure_index and not target.is_global and target.key.startswith("/"):
        target = _ResolvedTarget(
            abs_path=target.abs_path,
            display=target.display,
            key=target.key,
            is_global=True,
            is_declared_global_key=False,
            in_cwd=target.in_cwd,
        )

    if file_budget is None and not in_closure_scope and not is_ledger_tracked:
        return None, None

    # Fail closed as cooling down if bounce state file itself is symlinked/corrupt/wrong-UID
    integrity_err = _check_bounce_state_integrity(state_path)
    if integrity_err is not None:
        return _build_denial(
            underlying_code="PROMPT_BUDGET_EXCEEDED",
            summary=f"Fail-closed cooldown due to bounce state integrity error: {integrity_err}",
            target_display=target.display,
            old_bytes=0,
            projected_bytes=None,
            budget_bytes=file_budget,
            old_closure_bytes=None,
            projected_closure_bytes=None,
            closure_budget=closure_budget,
            missing_rule_ids=[],
            bounce_count=bounce_limit + 1,
            bounce_limit=bounce_limit,
        ), None

    # Compute exact projected content in memory (never touches disk)
    projected_text, old_bytes_raw, old_file_bytes, proj_err = _project_edit_content(
        tool_lower, args, target, cwd_real
    )
    bounce_key = f"{target.key}::{policy_hash}"

    if proj_err is not None or projected_text is None:
        b_count, b_err = _update_bounce_counter(
            state_path,
            bounce_key,
            increment=True,
            legacy_path=legacy_bounce_path,
            enforce_0700_dir=enforce_0700,
        )
        if b_err is not None:
            return _build_denial(
                underlying_code="PROMPT_BUDGET_EXCEEDED",
                summary=f"Fail-closed cooldown due to bounce state integrity error: {b_err}",
                target_display=target.display,
                old_bytes=old_file_bytes,
                projected_bytes=None,
                budget_bytes=file_budget,
                old_closure_bytes=None,
                projected_closure_bytes=None,
                closure_budget=closure_budget,
                missing_rule_ids=[],
                bounce_count=bounce_limit + 1,
                bounce_limit=bounce_limit,
            ), None
        return _build_denial(
            underlying_code="PROMPT_BUDGET_EXCEEDED",
            summary=f"Fail-closed prompt budget check on {target.display!r}: {proj_err or 'unable to project size'}.",
            target_display=target.display,
            old_bytes=old_file_bytes,
            projected_bytes=None,
            budget_bytes=file_budget,
            old_closure_bytes=None,
            projected_closure_bytes=None,
            closure_budget=closure_budget,
            missing_rule_ids=[],
            bounce_count=b_count,
            bounce_limit=bounce_limit,
        ), None

    is_delete = tool_lower == "delete_file"
    projected_bytes_raw = b"" if is_delete else projected_text.encode("utf-8")
    new_file_bytes = 0 if is_delete else len(projected_bytes_raw)

    old_file_sha = hashlib.sha256(old_bytes_raw).hexdigest() if old_bytes_raw is not None else None
    new_file_sha = None if is_delete else hashlib.sha256(projected_bytes_raw).hexdigest()
    file_same_content = (
        (not is_delete)
        and (old_file_sha is not None)
        and (new_file_sha == old_file_sha)
    )

    # True no-op: ALLOW in all 3 states (O < B, O == B, O > B), do NOT increment bounce counter
    if file_same_content:
        return None, None

    # Compute closure bytes AT MOST ONCE per matching call (before + after in single pass)
    old_closure_bytes_val: Optional[int] = None
    new_closure_bytes_val: Optional[int] = None
    old_closure_digest: Optional[str] = None
    new_closure_digest: Optional[str] = None
    if closure_budget is not None and in_closure_scope:
        cached_roots = index_cache["data"][1] if "data" in index_cache else None
        (
            old_closure_bytes_val,
            old_closure_digest,
            new_closure_bytes_val,
            new_closure_digest,
            _,
        ) = _compute_closure_bytes(
            cwd_real,
            custom_policy,
            roots=cached_roots,
            target=target,
            old_target_bytes=old_bytes_raw,
            new_target_bytes=(None if is_delete else projected_bytes_raw),
            has_projected_edit=True,
            target_is_root=is_closure_root,
        )

    # 3. Evaluate 3x4 Ratchet Truth Table independently for per-file and closure budgets
    file_allowed = True
    file_verdict: Optional[RatchetVerdict] = None
    if file_budget is not None:
        file_allowed, file_verdict = evaluate_ratchet_cell(
            old_file_bytes,
            new_file_bytes,
            file_budget,
            same_content=file_same_content,
            allow_flat_rewrite=allow_flat_rewrite,
        )

    closure_allowed = True
    closure_verdict: Optional[RatchetVerdict] = None
    if (
        closure_budget is not None
        and old_closure_bytes_val is not None
        and new_closure_bytes_val is not None
    ):
        closure_same = (
            (old_closure_digest is not None)
            and (new_closure_digest == old_closure_digest)
            and (not is_delete or old_bytes_raw is None)
        )
        closure_allowed, closure_verdict = evaluate_ratchet_cell(
            old_closure_bytes_val,
            new_closure_bytes_val,
            closure_budget,
            same_content=closure_same,
            allow_flat_rewrite=allow_flat_rewrite,
        )

    if not file_allowed or not closure_allowed:
        parts: List[str] = []
        primary_verdict: Optional[RatchetVerdict] = None
        if not file_allowed and file_verdict is not None and file_budget is not None:
            primary_verdict = file_verdict
            parts.append(
                format_ratchet_verdict_message(
                    file_verdict,
                    scope="file",
                    target=target.display,
                    old_bytes=old_file_bytes,
                    new_bytes=new_file_bytes,
                    budget=file_budget,
                )
            )
        if (
            not closure_allowed
            and closure_verdict is not None
            and closure_budget is not None
            and old_closure_bytes_val is not None
            and new_closure_bytes_val is not None
        ):
            if primary_verdict is None:
                primary_verdict = closure_verdict
            parts.append(
                format_ratchet_verdict_message(
                    closure_verdict,
                    scope="prompt closure",
                    target=target.display,
                    old_bytes=old_closure_bytes_val,
                    new_bytes=new_closure_bytes_val,
                    budget=closure_budget,
                )
            )

        b_count, b_err = _update_bounce_counter(
            state_path,
            bounce_key,
            increment=True,
            legacy_path=legacy_bounce_path,
            enforce_0700_dir=enforce_0700,
        )
        if b_err is not None:
            return _build_denial(
                underlying_code="PROMPT_BUDGET_EXCEEDED",
                summary=f"Fail-closed cooldown due to bounce state integrity error: {b_err}",
                target_display=target.display,
                old_bytes=old_file_bytes,
                projected_bytes=new_file_bytes,
                budget_bytes=file_budget,
                old_closure_bytes=old_closure_bytes_val,
                projected_closure_bytes=new_closure_bytes_val,
                closure_budget=closure_budget,
                missing_rule_ids=[],
                bounce_count=bounce_limit + 1,
                bounce_limit=bounce_limit,
                verdict=primary_verdict,
                file_verdict=file_verdict,
                closure_verdict=closure_verdict,
            ), None

        return _build_denial(
            underlying_code="PROMPT_BUDGET_EXCEEDED",
            summary="Prompt budget ratchet denied edit: " + "; ".join(parts) + ".",
            target_display=target.display,
            old_bytes=old_file_bytes,
            projected_bytes=new_file_bytes,
            budget_bytes=file_budget,
            old_closure_bytes=old_closure_bytes_val,
            projected_closure_bytes=new_closure_bytes_val,
            closure_budget=closure_budget,
            missing_rule_ids=[],
            bounce_count=b_count,
            bounce_limit=bounce_limit,
            verdict=primary_verdict,
            file_verdict=file_verdict,
            closure_verdict=closure_verdict,
        ), None

    # 4. Rule Conservation Law Check (still runs on strict shrink & delete!)
    if ledger_data is not None and is_ledger_tracked:
        missing_ids, unlock_err = _check_rule_conservation(
            ledger_data,
            target.key,
            target.display,
            projected_text,
            cwd,
            cwd_real,
            payload,
            args,
            now_ts,
            load_crypto_fn,
        )
        if missing_ids:
            b_count, b_err = _update_bounce_counter(
                state_path,
                bounce_key,
                increment=True,
                legacy_path=legacy_bounce_path,
                enforce_0700_dir=enforce_0700,
            )
            if b_err is not None:
                return _build_denial(
                    underlying_code="RULE_EVAPORATION_BLOCKED",
                    summary=f"Fail-closed cooldown due to bounce state integrity error: {b_err}",
                    target_display=target.display,
                    old_bytes=old_file_bytes,
                    projected_bytes=new_file_bytes,
                    budget_bytes=file_budget,
                    old_closure_bytes=old_closure_bytes_val,
                    projected_closure_bytes=new_closure_bytes_val,
                    closure_budget=closure_budget,
                    missing_rule_ids=missing_ids,
                    bounce_count=bounce_limit + 1,
                    bounce_limit=bounce_limit,
                ), None
            return _build_denial(
                underlying_code="RULE_EVAPORATION_BLOCKED",
                summary=(
                    f"Rule conservation lock blocked unverified removal/mutation of rule(s) {missing_ids} "
                    f"in {target.display!r} ({unlock_err}). Verify crystallized validator/tests or supply a "
                    "signed retire_prompt_rule unlock envelope."
                ),
                target_display=target.display,
                old_bytes=old_file_bytes,
                projected_bytes=new_file_bytes,
                budget_bytes=file_budget,
                old_closure_bytes=old_closure_bytes_val,
                projected_closure_bytes=new_closure_bytes_val,
                closure_budget=closure_budget,
                missing_rule_ids=missing_ids,
                bounce_count=b_count,
                bounce_limit=bounce_limit,
            ), None

    # Compliant or strictly shrinking edit -> defer bounce-counter reset until final allow
    def _reset_bounce() -> None:
        _update_bounce_counter(
            state_path,
            bounce_key,
            increment=False,
            legacy_path=legacy_bounce_path,
            enforce_0700_dir=enforce_0700,
        )

    return None, _reset_bounce
