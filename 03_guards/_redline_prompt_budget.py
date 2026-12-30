#!/usr/bin/env python3
"""Lazy-loaded G5 Prompt-Budget Closure Ratchet, Rule Conservation & 2-Bounce Breaker (`03_guards/_redline_prompt_budget.py`).

Pure-stdlib sibling module loaded on demand by `03_guards/redline_guard.py` ONLY when the
active custom policy configures `prompt_budgets` or `prompt_closure_budget` (0.0 ms
overhead when unset). Enforces:
  1. Per-file and transitive SHA-256-deduplicated prompt-closure UTF-8 byte ceilings.
  2. Monotonic ratchet anti-deadlock (strict shrink always allowed on legacy bloated files).
  3. Rule Conservation Law (`[G5:RULE_EVAPORATION_BLOCKED]`) against `rule_ledger.json`,
     allowing retirement only when a mechanical rule is verified on disk or unlocked by a
     signed `retire_prompt_rule` G6 envelope matching exact projected bytes.
  4. Per-target persistent 2-bounce circuit breaker (`[G5:PROMPT_BOUNCE_BREAKER]`, `COOLDOWN_DEFER`).
"""

from __future__ import annotations

import fcntl
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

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
_MAX_CLOSURE_FILE_BYTES = 4 * 1024 * 1024
_MAX_LEDGER_BYTES = 2 * 1024 * 1024

_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_AT_IMPORT_RE = re.compile(
    r"(?:^|[\s(\[])@(\.?\.?/[A-Za-z0-9_./-]+\.(?:md|markdown|txt)|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.(?:md|markdown|txt)|[A-Za-z0-9_.-]+\.(?:md|markdown|txt))(?=$|[\s),;:\]])"
)
_INCLUDE_DIRECTIVE_RE = re.compile(
    r"^\s*(?:<!--\s*)?include\s*:\s*['\"]?([^\s'\"<>]+)['\"]?(?:\s*-->)?\s*$",
    re.IGNORECASE,
)
_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_SHELL_WRITE_RE = re.compile(
    r"(?:>>?\|?|tee\s+(?:-a\s+)?|sed\s+-i(?:\s+['\"][^'\"]*['\"])?\s+[^\n]*?\s+|cp\s+\S+\s+|mv\s+\S+\s+"
    r"|rm\s+(?:-[A-Za-z]+\s+)*|truncate\s+[^\n]*?\s+|install\s+\S+\s+|ln\s+(?:-[A-Za-z]+\s+)*\S+\s+)"
    r"(['\"]?[^\s'\";&|]+['\"]?)"
)


def _basename_lower(raw: str) -> str:
    norm = raw.replace("\\", "/")
    idx = norm.rfind("/")
    return (norm[idx + 1 :] if idx >= 0 else norm).lower()


def _normalize_target_rel(raw_path: str, cwd: Optional[str]) -> Tuple[Optional[Path], str, str]:
    """Return `(abs_path_or_none, display_rel_or_norm, canonical_key_lower)`."""
    cleaned = raw_path.strip().strip("'\"")
    fwd = cleaned.replace("\\", "/")
    if not cleaned:
        return None, "", ""
    if cwd:
        cwd_abs = Path(cwd).expanduser().resolve()
        cand = Path(os.path.expanduser(cleaned))
        if not cand.is_absolute():
            cand = cwd_abs / cand
        norm_abs = Path(os.path.normpath(str(cand)))
        try:
            rel = norm_abs.relative_to(cwd_abs).as_posix()
            return norm_abs, rel, rel.lower()
        except ValueError:
            try:
                rel_real = norm_abs.resolve().relative_to(cwd_abs).as_posix()
                return norm_abs, rel_real, rel_real.lower()
            except (OSError, ValueError):
                abs_str = norm_abs.as_posix()
                return norm_abs, abs_str, abs_str.lower()
    norm_rel = posixpath.normpath(fwd)
    while norm_rel.startswith("./"):
        norm_rel = norm_rel[2:]
    return Path(os.path.expanduser(cleaned)), norm_rel, norm_rel.lower()


def _read_regular_file_confined(path: Path, cwd_real: Optional[Path], max_bytes: int = _MAX_CLOSURE_FILE_BYTES) -> Tuple[Optional[bytes], Optional[str]]:
    """Read a regular non-symlink file strictly confined under `cwd_real` when provided."""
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

    if cwd_real is not None:
        # Walk every path component under cwd_real to reject symlinked parents.
        try:
            rel = Path(os.path.normpath(str(path))).relative_to(cwd_real)
        except ValueError:
            try:
                rel = path.resolve().relative_to(cwd_real)
            except (OSError, ValueError):
                return None, "OUTSIDE_CWD"
        cur = cwd_real
        for part in rel.parts:
            cur = cur / part
            try:
                plst = os.lstat(cur)
            except OSError:
                return None, "MISSING"
            if stat.S_ISLNK(plst.st_mode):
                return None, "SYMLINK_REJECTED"
        try:
            path.resolve().relative_to(cwd_real)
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


def _match_file_budget(rel_lower: str, prompt_budgets: Mapping[str, int]) -> Optional[int]:
    if not prompt_budgets or not rel_lower:
        return None
    base = _basename_lower(rel_lower)
    matched: List[int] = []
    for k, ceiling in prompt_budgets.items():
        if "/" in k:
            if rel_lower == k:
                matched.append(int(ceiling))
        else:
            if base == k or rel_lower == k:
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


def _extract_local_links(text: str) -> List[str]:
    """Extract local relative Markdown links, @-imports, and include: directives (skipping fenced code)."""
    links: List[str] = []
    in_fence = False
    fence_char = ""
    for line in text.splitlines():
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
            elif marker[0] == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if in_fence:
            continue

        inc_m = _INCLUDE_DIRECTIVE_RE.match(line)
        if inc_m:
            links.append(inc_m.group(1))

        for m in _MD_LINK_RE.finditer(line):
            links.append(m.group(1))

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
        # Strip fragment / query
        item = item.split("#", 1)[0].split("?", 1)[0].strip()
        if not item or "\x00" in item:
            continue
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    return cleaned


def _discover_closure_roots(
    cwd_real: Path,
    custom_policy: Mapping[str, Any],
    virtual_rel_lower_to_rel: Mapping[str, str],
) -> List[str]:
    """Return sorted repo-relative POSIX paths of closure root files."""
    roots: Dict[str, str] = {}
    closure_files: Sequence[str] = custom_policy.get("prompt_closure_files") or ()
    prompt_budgets: Mapping[str, int] = custom_policy.get("prompt_budgets") or {}

    if closure_files:
        has_glob = any(any(ch in p for ch in "*?[") for p in closure_files)
        for pat in closure_files:
            if not any(ch in pat for ch in "*?["):
                norm = posixpath.normpath(pat.replace("\\", "/"))
                while norm.startswith("./"):
                    norm = norm[2:]
                if norm and not norm.startswith("..") and not norm.startswith("/"):
                    cand = cwd_real / norm
                    if os.path.lexists(cand) and not os.path.islink(cand) and os.path.isfile(cand):
                        roots[norm.lower()] = norm
        if has_glob:
            for dirpath, dirnames, filenames in os.walk(cwd_real):
                dirnames[:] = sorted(
                    d for d in dirnames
                    if d not in _SKIP_WALK_DIRS and not os.path.islink(os.path.join(dirpath, d))
                )
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if os.path.islink(fpath):
                        continue
                    rel = fpath.relative_to(cwd_real).as_posix()
                    if _matches_closure_pattern(rel, closure_files):
                        roots[rel.lower()] = rel
        for v_low, v_rel in virtual_rel_lower_to_rel.items():
            if _matches_closure_pattern(v_rel, closure_files):
                roots[v_low] = v_rel
    else:
        # Default top-level prompt files in cwd + any files matching prompt_budgets keys
        try:
            top_entries = sorted(os.listdir(cwd_real))
        except OSError:
            top_entries = []
        for entry in top_entries:
            if entry.lower() in DEFAULT_CLOSURE_BASENAMES:
                fpath = cwd_real / entry
                if not os.path.islink(fpath) and fpath.is_file():
                    roots[entry.lower()] = entry

        for bk in prompt_budgets:
            if "/" in bk:
                cand = cwd_real / bk
                if os.path.lexists(cand) and not os.path.islink(cand) and cand.is_file():
                    roots[bk.lower()] = bk
            else:
                for entry in top_entries:
                    if entry.lower() == bk:
                        fpath = cwd_real / entry
                        if not os.path.islink(fpath) and fpath.is_file():
                            roots[entry.lower()] = entry

        for v_low, v_rel in virtual_rel_lower_to_rel.items():
            if ("/" not in v_rel and v_low in DEFAULT_CLOSURE_BASENAMES) or (
                _match_file_budget(v_low, prompt_budgets) is not None
            ):
                roots[v_low] = v_rel

    return [roots[k] for k in sorted(roots)]


def _compute_closure_bytes(
    cwd_real: Path,
    custom_policy: Mapping[str, Any],
    virtual_overrides: Mapping[str, Tuple[str, bytes]],
    *,
    include_missing: bool = False,
) -> Tuple[int, Set[str]]:
    """Compute SHA-256-deduplicated UTF-8 byte total across transitive prompt closure.

    `virtual_overrides` maps `rel_lower -> (rel_posix, projected_bytes)`.
    Returns `(total_unique_bytes, visited_rel_lowers)`.
    """
    virtual_names = {k: v[0] for k, v in virtual_overrides.items()}
    root_rels = _discover_closure_roots(cwd_real, custom_policy, virtual_names)

    queue: List[str] = list(root_rels)
    visited: Set[str] = set()
    missing: Set[str] = set()
    unique_sha_sizes: Dict[str, int] = {}

    while queue and len(visited) < _MAX_CLOSURE_FILES:
        rel = queue.pop(0)
        rel_norm = posixpath.normpath(rel.replace("\\", "/"))
        while rel_norm.startswith("./"):
            rel_norm = rel_norm[2:]
        if not rel_norm or rel_norm.startswith("..") or rel_norm.startswith("/"):
            continue
        rel_low = rel_norm.lower()
        if rel_low in visited or rel_low in missing:
            continue

        raw_bytes: Optional[bytes] = None
        if rel_low in virtual_overrides:
            raw_bytes = virtual_overrides[rel_low][1]
        else:
            abs_p = cwd_real / rel_norm
            data, err = _read_regular_file_confined(abs_p, cwd_real)
            if include_missing and err == "MISSING":
                missing.add(rel_low)
            if err is not None or data is None:
                continue
            raw_bytes = data

        visited.add(rel_low)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if digest not in unique_sha_sizes:
            unique_sha_sizes[digest] = len(raw_bytes)

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue

        parent_posix = posixpath.dirname(rel_norm)
        for link in _extract_local_links(text):
            joined = posixpath.normpath(posixpath.join(parent_posix, link) if parent_posix else link)
            while joined.startswith("./"):
                joined = joined[2:]
            if not joined or joined.startswith("..") or joined.startswith("/"):
                continue
            if joined.lower() not in visited:
                queue.append(joined)

    return sum(unique_sha_sizes.values()), visited | missing


def _compute_policy_hash(custom_policy: Mapping[str, Any]) -> str:
    canonical = {
        "prompt_budgets": sorted((custom_policy.get("prompt_budgets") or {}).items()),
        "prompt_closure_budget": custom_policy.get("prompt_closure_budget"),
        "prompt_closure_files": list(custom_policy.get("prompt_closure_files") or ()),
        "rule_ledger_path": custom_policy.get("rule_ledger_path"),
        "prompt_bounce_limit": custom_policy.get("prompt_bounce_limit", 2),
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _resolve_bounce_state_path(cwd_real: Optional[Path], custom_policy: Mapping[str, Any]) -> Optional[Path]:
    raw = custom_policy.get("prompt_bounce_state_path")
    if isinstance(raw, str) and raw.strip():
        p = Path(os.path.expanduser(raw.strip()))
        if not p.is_absolute() and cwd_real is not None:
            p = cwd_real / p
        return Path(os.path.normpath(str(p)))
    if cwd_real is not None:
        return cwd_real / ".vesper" / "prompt_bounce_state.json"
    return None


def _read_bounce_state(state_path: Path) -> Tuple[Optional[Dict[str, int]], Optional[str]]:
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
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(state_path), open_flags)
        try:
            chunks: List[bytes] = []
            while True:
                chunk = os.read(fd, 16384)
                if not chunk:
                    break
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
        if isinstance(k, str) and not isinstance(v, bool) and isinstance(v, int) and v >= 0:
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


def _update_bounce_counter(
    state_path: Optional[Path],
    key: str,
    *,
    increment: bool,
) -> Tuple[int, Optional[str]]:
    if state_path is None:
        return (1 if increment else 0), None
    parent = state_path.parent
    try:
        if increment:
            parent.mkdir(parents=True, exist_ok=True)
        # The directory inode stays stable when the JSON file is replaced.
        lock_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError as exc:
        return 0, f"Unable to open bounce state directory: {exc}" if increment else None
    except OSError as exc:
        return 0, f"Unable to open bounce state directory: {exc}"

    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state, err = _read_bounce_state(state_path)
        if err is not None or state is None:
            return 0, err or "Bounce state unreadable"
        old_val = state.get(key, 0)
        new_val = old_val + 1 if increment else 0
        if new_val == old_val:
            return new_val, None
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

    raw_bytes, err = _read_regular_file_confined(ledger_path, cwd_real if not explicit else None, max_bytes=_MAX_LEDGER_BYTES)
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
    abs_path: Optional[Path],
    cwd_real: Optional[Path],
) -> Tuple[Optional[str], int, Optional[str]]:
    """Compute `(projected_text, old_file_bytes, error_reason)` without modifying disk."""
    old_bytes_raw: Optional[bytes] = None
    old_file_bytes = 0
    if abs_path is not None and os.path.lexists(abs_path):
        old_bytes_raw, r_err = _read_regular_file_confined(abs_path, cwd_real)
        if r_err is not None:
            return None, 0, f"Cannot read existing prompt file safely ({r_err})"
        old_file_bytes = len(old_bytes_raw or b"")

    if tool_lower == "delete_file":
        return "", old_file_bytes, None

    if tool_lower in ("write_file", "create_file"):
        content = next(
            (args[k] for k in ("Content", "content", "new_content") if isinstance(args.get(k), str)),
            None,
        )
        if content is None:
            return None, old_file_bytes, "Write tool missing string Content payload"
        return content, old_file_bytes, None

    # edit_file / replace_file_content / multi_replace_file_content
    has_edits_list = any(isinstance(args.get(k), list) for k in ("Edits", "edits", "ReplacementChunks"))
    has_single_pair = (
        isinstance(args.get("Target"), str)
        or isinstance(args.get("old_string"), str)
        or isinstance(args.get("TargetContent"), str)
    )

    if not has_edits_list and not has_single_pair:
        # Fallback: full replacement Content (e.g. generic edit without old_string)
        content = next(
            (args[k] for k in ("Content", "content", "new_content") if isinstance(args.get(k), str)),
            None,
        )
        if content is not None:
            return content, old_file_bytes, None
        return None, old_file_bytes, "Edit tool missing Target/old_string/Edits or Content payload"

    if old_bytes_raw is None:
        return None, 0, "Cannot compute projected edit size: target file does not exist on disk"
    try:
        current_text = old_bytes_raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, old_file_bytes, "Cannot compute projected edit size: target file is not valid UTF-8"

    if has_edits_list:
        edits_raw = next(args[k] for k in ("Edits", "edits", "ReplacementChunks") if isinstance(args.get(k), list))
        if not edits_raw:
            return None, old_file_bytes, "Edit list is empty"
        projected = current_text
        for item in edits_raw:
            if not isinstance(item, Mapping):
                return None, old_file_bytes, "Malformed edit entry in Edits list"
            tgt = next(
                (item[k] for k in ("Target", "old_string", "TargetContent") if isinstance(item.get(k), str)),
                None,
            )
            rep = next(
                (item[k] for k in ("Replacement", "new_string", "ReplacementContent") if isinstance(item.get(k), str)),
                None,
            )
            if tgt is None or rep is None or not tgt:
                return None, old_file_bytes, "Edit entry missing non-empty Target/Replacement strings"
            if tgt not in projected:
                return None, old_file_bytes, "Edit Target not found in current file content"
            replace_all = item.get("replace_all")
            if replace_all is False:
                projected = projected.replace(tgt, rep, 1)
            else:
                projected = projected.replace(tgt, rep)
        return projected, old_file_bytes, None

    # Single replacement pair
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
        return None, old_file_bytes, "Edit missing non-empty target/replacement strings"
    if tgt not in current_text:
        return None, old_file_bytes, "Edit target string not found in current file content"
    projected = current_text.replace(tgt, rep) if replace_all else current_text.replace(tgt, rep, 1)
    return projected, old_file_bytes, None


def _slice_intact_in_text(projected_text: str, line_start: int, line_end: int, expected_sha256: str) -> bool:
    """Return True if the exact LF-normalized slice matching `expected_sha256` survives in `projected_text`."""
    normalized = projected_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines()
    span = line_end - line_start + 1
    if span < 1 or len(lines) < span:
        return False

    # Fast path: same line coordinates
    if line_end <= len(lines):
        same_slice = "\n".join(lines[line_start - 1 : line_end])
        if hashlib.sha256(same_slice.encode("utf-8")).hexdigest() == expected_sha256:
            return True

    # Line-shift tolerant scan (allows shrinking earlier retired rules without false positives)
    for idx in range(0, len(lines) - span + 1):
        window = "\n".join(lines[idx : idx + span])
        if hashlib.sha256(window.encode("utf-8")).hexdigest() == expected_sha256:
            return True
    return False


def _rule_is_verified_on_disk(rule: Mapping[str, Any], cwd_real: Path) -> bool:
    """True iff rule has status=='verified', existing validator matching SHA-256, and existing test_paths."""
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

        # Exact slice vanished or mutated!
        codifiable = rule.get("codifiable")
        if codifiable is True:
            if cwd_real is not None and _rule_is_verified_on_disk(rule, cwd_real):
                continue
            evaporated.append(rule_id)
        elif codifiable is False and rule.get("protected_judgment") is True:
            evaporated.append(rule_id)

    if not evaporated:
        return [], None

    # Check for signed retire_prompt_rule G6 unlock envelope matching exact projected_text SHA-256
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

    contract = {
        "code": code,
        "status": status,
        "underlying_code": underlying_code,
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
    closure_budget: Optional[int] = custom_policy.get("prompt_closure_budget")
    if not prompt_budgets and closure_budget is None:
        return None, None

    cwd_real: Optional[Path] = Path(cwd).expanduser().resolve() if cwd else None
    bounce_limit = int(custom_policy.get("prompt_bounce_limit", 2))
    policy_hash = _compute_policy_hash(custom_policy)
    state_path = _resolve_bounce_state_path(cwd_real, custom_policy)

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

    # 1. Shell mutations targeting budgeted / closure / ledger-tracked prompt files
    if is_shell and cmd_text.strip():
        closure_targets: Set[str] = set()
        old_closure_bytes: Optional[int] = None
        if cwd_real is not None and closure_budget is not None:
            # A shell write can create a file that an existing prompt already references.
            old_closure_bytes, closure_targets = _compute_closure_bytes(
                cwd_real, custom_policy, {}, include_missing=True
            )

        def _is_prompt_target(raw_p: str) -> bool:
            _, rel_disp, rel_low = _normalize_target_rel(raw_p, cwd)
            if not rel_low:
                return False
            if _match_file_budget(rel_low, prompt_budgets) is not None:
                return True
            if rel_low in closure_targets or rel_low in ledger_source_files:
                return True
            closure_patterns = custom_policy.get("prompt_closure_files") or ()
            if closure_patterns and _matches_closure_pattern(rel_disp, closure_patterns):
                return True
            if closure_budget is not None and "/" not in rel_disp and rel_low in DEFAULT_CLOSURE_BASENAMES:
                return True
            return False

        ast_mod = load_ast_fn()
        shell_callbacks = {
            "is_secret_path": lambda _p: False,
            "is_critical_root": lambda _p: False,
            "is_protected_path": _is_prompt_target,
            "is_guarded_script": None,
            "check_g1_raw_cred": lambda _t, _tl=None: False,
        }
        sem = ast_mod.analyze_shell_command(cmd_text, shell_callbacks, 0)
        shell_hits: List[str] = list(sem.get("g6_targets") or [])
        for m in _SHELL_WRITE_RE.finditer(cmd_text):
            cand = m.group(1).strip().strip("'\"")
            if cand and _is_prompt_target(cand):
                shell_hits.append(cand)

        if shell_hits:
            raw_tgt = shell_hits[0]
            abs_p, disp, key_low = _normalize_target_rel(raw_tgt, cwd)
            old_b = 0
            if abs_p is not None and os.path.lexists(abs_p) and not os.path.islink(abs_p) and abs_p.is_file():
                try:
                    old_b = abs_p.stat().st_size
                except OSError:
                    old_b = 0
            f_budget = _match_file_budget(key_low, prompt_budgets)
            b_key = f"{key_low}::{policy_hash}"
            b_count, b_err = _update_bounce_counter(state_path, b_key, increment=True)
            if b_err is not None:
                return {"decision": "deny", "reason": f"[G5:PROMPT_BUDGET_EXCEEDED] {b_err}"}, None
            return _build_denial(
                underlying_code="PROMPT_BUDGET_EXCEEDED",
                summary=(
                    f"Blind/unmeasured shell mutation to budgeted prompt file {disp!r} is blocked; "
                    "use structured file tools (edit_file/write_file) or compile mechanical rules first."
                ),
                target_display=disp,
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
        return None, None

    # 2. Structured write / edit / delete tools
    if not path_values:
        return None, None

    raw_target = path_values[0]
    abs_path, target_display, target_rel_lower = _normalize_target_rel(raw_target, cwd)
    if not target_rel_lower:
        return None, None

    file_budget = _match_file_budget(target_rel_lower, prompt_budgets)
    is_ledger_tracked = target_rel_lower in ledger_source_files

    # Determine whether target participates in old or projected closure
    old_closure_bytes_val: Optional[int] = None
    old_closure_members: Set[str] = set()
    if cwd_real is not None and closure_budget is not None:
        old_closure_bytes_val, old_closure_members = _compute_closure_bytes(cwd_real, custom_policy, {})

    closure_patterns = custom_policy.get("prompt_closure_files") or ()
    in_closure_candidate = (
        target_rel_lower in old_closure_members
        or (bool(closure_patterns) and _matches_closure_pattern(target_display, closure_patterns))
        or (closure_budget is not None and "/" not in target_display and target_rel_lower in DEFAULT_CLOSURE_BASENAMES)
    )

    # Also check if any existing root links to this (not-yet-existing) target!
    if cwd_real is not None and closure_budget is not None and not in_closure_candidate:
        probe_overrides = {target_rel_lower: (target_display, b"")}
        _, probe_members = _compute_closure_bytes(cwd_real, custom_policy, probe_overrides)
        if target_rel_lower in probe_members:
            in_closure_candidate = True

    if file_budget is None and not in_closure_candidate and not is_ledger_tracked:
        return None, None

    # Compute exact projected content in memory (never touches disk)
    projected_text, old_file_bytes, proj_err = _project_edit_content(tool_lower, args, abs_path, cwd_real)
    bounce_key = f"{target_rel_lower}::{policy_hash}"

    if proj_err is not None or projected_text is None:
        b_count, b_err = _update_bounce_counter(state_path, bounce_key, increment=True)
        if b_err is not None:
            return {"decision": "deny", "reason": f"[G5:PROMPT_BUDGET_EXCEEDED] {b_err}"}, None
        return _build_denial(
            underlying_code="PROMPT_BUDGET_EXCEEDED",
            summary=f"Fail-closed prompt budget check on {target_display!r}: {proj_err or 'unable to project size'}.",
            target_display=target_display,
            old_bytes=old_file_bytes,
            projected_bytes=None,
            budget_bytes=file_budget,
            old_closure_bytes=old_closure_bytes_val,
            projected_closure_bytes=None,
            closure_budget=closure_budget,
            missing_rule_ids=[],
            bounce_count=b_count,
            bounce_limit=bounce_limit,
        ), None

    projected_bytes_raw = projected_text.encode("utf-8")
    new_file_bytes = len(projected_bytes_raw)

    new_closure_bytes_val: Optional[int] = None
    if cwd_real is not None and closure_budget is not None:
        virtual_overrides = {target_rel_lower: (target_display, projected_bytes_raw)}
        new_closure_bytes_val, _ = _compute_closure_bytes(cwd_real, custom_policy, virtual_overrides)

    # 3. Monotonic Ratchet Anti-Deadlock Check
    file_over = file_budget is not None and new_file_bytes > file_budget
    closure_over = (
        closure_budget is not None
        and new_closure_bytes_val is not None
        and new_closure_bytes_val > closure_budget
    )

    budget_ok = True
    budget_summary = ""
    if file_over or closure_over:
        file_strictly_shrinking = (
            not file_over
            or (old_file_bytes > (file_budget or 0) and new_file_bytes < old_file_bytes)
        )
        closure_strictly_shrinking = (
            not closure_over
            or (
                old_closure_bytes_val is not None
                and old_closure_bytes_val > (closure_budget or 0)
                and new_closure_bytes_val is not None
                and new_closure_bytes_val < old_closure_bytes_val
            )
        )
        if not (file_strictly_shrinking and closure_strictly_shrinking):
            budget_ok = False
            parts: List[str] = []
            if file_over:
                parts.append(
                    f"file {target_display!r} projected {new_file_bytes} B > budget {file_budget} B "
                    f"(was {old_file_bytes} B)"
                )
            if closure_over:
                parts.append(
                    f"prompt closure projected {new_closure_bytes_val} B > closure budget {closure_budget} B "
                    f"(was {old_closure_bytes_val} B)"
                )
            budget_summary = "Prompt budget ratchet denied growth/flat edit: " + "; ".join(parts) + "."

    if not budget_ok:
        b_count, b_err = _update_bounce_counter(state_path, bounce_key, increment=True)
        if b_err is not None:
            return {"decision": "deny", "reason": f"[G5:PROMPT_BUDGET_EXCEEDED] {b_err}"}, None
        return _build_denial(
            underlying_code="PROMPT_BUDGET_EXCEEDED",
            summary=budget_summary,
            target_display=target_display,
            old_bytes=old_file_bytes,
            projected_bytes=new_file_bytes,
            budget_bytes=file_budget,
            old_closure_bytes=old_closure_bytes_val,
            projected_closure_bytes=new_closure_bytes_val,
            closure_budget=closure_budget,
            missing_rule_ids=[],
            bounce_count=b_count,
            bounce_limit=bounce_limit,
        ), None

    # 4. Rule Conservation Law Check
    if ledger_data is not None and is_ledger_tracked:
        missing_ids, unlock_err = _check_rule_conservation(
            ledger_data,
            target_rel_lower,
            target_display,
            projected_text,
            cwd,
            cwd_real,
            payload,
            args,
            now_ts,
            load_crypto_fn,
        )
        if missing_ids:
            b_count, b_err = _update_bounce_counter(state_path, bounce_key, increment=True)
            if b_err is not None:
                return {"decision": "deny", "reason": f"[G5:RULE_EVAPORATION_BLOCKED] {b_err}"}, None
            return _build_denial(
                underlying_code="RULE_EVAPORATION_BLOCKED",
                summary=(
                    f"Rule conservation lock blocked unverified removal/mutation of rule(s) {missing_ids} "
                    f"in {target_display!r} ({unlock_err}). Verify crystallized validator/tests or supply a "
                    "signed retire_prompt_rule unlock envelope."
                ),
                target_display=target_display,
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
        _update_bounce_counter(state_path, bounce_key, increment=False)

    return None, _reset_bounce
