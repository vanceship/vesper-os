#!/usr/bin/env python3
"""Lazy-loaded G6 user-defined custom protected paths policy loader (`03_guards/_redline_policy.py`).

Pure-stdlib sibling module loaded on demand by `03_guards/redline_guard.py` only when
`VESPER_PROTECTED_PATHS_FILE`, payload `protectedPathsFile`/`protected_paths_file`, or
`<cwd>/.vesper/protected_paths.json` is present. Imports only `json`, `os`, and `stat`
at module load time, and lazy-imports `fnmatch` only when `protected_globs` is non-empty.
"""

from __future__ import annotations

import json
import os
import stat
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple, Union

CUSTOM_POLICY_MAX_BYTES = 65536
CUSTOM_POLICY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "protected_paths",
        "protected_basenames",
        "protected_dir_segments",
        "protected_globs",
        "guarded_script_patterns",
    }
)


def _basename_lower(raw: str) -> str:
    norm = raw.replace("\\", "/")
    idx = norm.rfind("/")
    return (norm[idx + 1 :] if idx >= 0 else norm).lower()


def _norm_policy_forms(
    raw_path: str,
    cwd_norm_fwd: Optional[str],
    cwd_real_fwd: Optional[str],
) -> Tuple[str, str, Optional[str]]:
    cleaned = raw_path.strip().strip("'\"").replace("\\", "/")
    expanded = os.path.expanduser(cleaned)
    if os.path.isabs(expanded):
        an = os.path.normpath(expanded).replace("\\", "/")
    elif cwd_norm_fwd is not None:
        an = os.path.normpath(os.path.join(cwd_norm_fwd, expanded)).replace("\\", "/")
    else:
        an = os.path.normpath(expanded).replace("\\", "/")
    ar = os.path.realpath(an).replace("\\", "/") if os.path.isabs(an) else an
    rel: Optional[str]
    if cwd_norm_fwd is not None:
        if an == cwd_norm_fwd:
            rel = "."
        elif an.startswith(cwd_norm_fwd + "/"):
            rel = an[len(cwd_norm_fwd) + 1 :]
        elif cwd_real_fwd is not None and ar == cwd_real_fwd:
            rel = "."
        elif cwd_real_fwd is not None and ar.startswith(cwd_real_fwd + "/"):
            rel = ar[len(cwd_real_fwd) + 1 :]
        elif not os.path.isabs(expanded):
            rel = os.path.normpath(expanded).replace("\\", "/")
        else:
            rel = None
    else:
        rel = an if not os.path.isabs(an) else None
    return an.lower(), ar.lower(), (rel.lower() if rel is not None else None)


def load_custom_protected_policy(
    payload: Mapping[str, Any],
    cwd: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Discover and strictly validate optional user-defined G6 protected paths policy files."""
    candidates: list[str] = []
    for pkey in ("protectedPathsFile", "protected_paths_file"):
        if pkey in payload and payload[pkey] is not None:
            pval = payload[pkey]
            if not isinstance(pval, str) or not pval.strip() or "\x00" in pval:
                return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Payload {pkey} must be a non-empty string."
            candidates.append(pval.strip())

    env_pol = os.environ.get("VESPER_PROTECTED_PATHS_FILE", "")
    if env_pol.strip():
        if "\x00" in env_pol:
            return None, "[G6:PROTECTED_PATHS_POLICY_INVALID] VESPER_PROTECTED_PATHS_FILE contains invalid null byte."
        candidates.append(env_pol.strip())

    if cwd:
        auto_cand = os.path.join(cwd, ".vesper", "protected_paths.json")
        if os.path.lexists(auto_cand):
            candidates.append(auto_cand)

    if not candidates:
        return None, None

    cwd_norm_fwd = os.path.normpath(os.path.abspath(cwd)).replace("\\", "/") if cwd else None
    cwd_real_fwd = os.path.realpath(cwd).replace("\\", "/") if cwd else None

    self_paths: set[str] = set()
    exact_paths: set[str] = set()
    basenames: set[str] = set()
    dir_segments: set[str] = set()
    globs: list[str] = []
    guarded_scripts: list[str] = []
    seen_files: set[str] = set()

    for raw_cand in candidates:
        cand_exp = os.path.expanduser(raw_cand)
        if not os.path.isabs(cand_exp) and cwd_norm_fwd is not None:
            cand_path = os.path.normpath(os.path.join(cwd_norm_fwd, cand_exp))
        else:
            cand_path = os.path.normpath(cand_exp)

        # File discovery follows filesystem semantics; matching targets remains case-insensitive.
        if cand_path in seen_files:
            continue
        seen_files.add(cand_path)

        try:
            lst = os.lstat(cand_path)
        except OSError:
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file is missing or unreadable: {raw_cand!r}."
        if stat.S_ISLNK(lst.st_mode):
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file must not be a symlink: {raw_cand!r}."
        if not stat.S_ISREG(lst.st_mode):
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file must be a regular file: {raw_cand!r}."
        if lst.st_size > CUSTOM_POLICY_MAX_BYTES:
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds {CUSTOM_POLICY_MAX_BYTES} bytes: {raw_cand!r}."

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(cand_path, open_flags)
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file must be a regular file: {raw_cand!r}."
                if fst.st_size > CUSTOM_POLICY_MAX_BYTES:
                    return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds {CUSTOM_POLICY_MAX_BYTES} bytes: {raw_cand!r}."
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 8192)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > CUSTOM_POLICY_MAX_BYTES:
                        return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds {CUSTOM_POLICY_MAX_BYTES} bytes: {raw_cand!r}."
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
            finally:
                os.close(fd)
            data = json.loads(raw_bytes.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file is unreadable or invalid JSON: {raw_cand!r}."

        if not isinstance(data, dict):
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy root must be a JSON object: {raw_cand!r}."
        unknown = set(data.keys()) - CUSTOM_POLICY_ALLOWED_KEYS
        if unknown:
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy contains unknown keys {sorted(unknown)}: {raw_cand!r}."
        if data.get("schema_version") != "1.0":
            return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy schema_version must be '1.0': {raw_cand!r}."

        for field_name in (
            "protected_paths",
            "protected_basenames",
            "protected_dir_segments",
            "protected_globs",
            "guarded_script_patterns",
        ):
            if field_name not in data:
                continue
            val = data[field_name]
            if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() and "\x00" not in x for x in val):
                return None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field {field_name!r} must be an array of non-empty strings."

        for form in _norm_policy_forms(cand_path, cwd_norm_fwd, cwd_real_fwd):
            if form is not None:
                self_paths.add(form)

        for entry in data.get("protected_paths", ()):
            for form in _norm_policy_forms(entry, cwd_norm_fwd, cwd_real_fwd):
                if form is not None:
                    exact_paths.add(form)

        for entry in data.get("protected_basenames", ()):
            basenames.add(entry.strip().lower())

        for entry in data.get("protected_dir_segments", ()):
            dir_segments.add(entry.strip().lower())

        for entry in data.get("protected_globs", ()):
            globs.append(entry.strip().replace("\\", "/").lower())

        for entry in data.get("guarded_script_patterns", ()):
            guarded_scripts.append(entry.strip().replace("\\", "/").lower())

    return {
        "cwd_norm_fwd": cwd_norm_fwd,
        "cwd_real_fwd": cwd_real_fwd,
        "self_paths": frozenset(self_paths),
        "exact_paths": frozenset(exact_paths),
        "basenames": frozenset(basenames),
        "dir_segments": frozenset(dir_segments),
        "globs": tuple(globs),
        "guarded_script_patterns": tuple(guarded_scripts),
    }, None


def match_guarded_script(
    candidate: str,
    cwd: Optional[str],
    patterns: Union[Mapping[str, Any], Sequence[str]],
) -> bool:
    """Match a script path candidate against guarded_script_patterns (lazy-imports fnmatch)."""
    if isinstance(patterns, Mapping):
        raw_patterns = patterns.get("guarded_script_patterns") or ()
        pol_cwd_norm = patterns.get("cwd_norm_fwd")
        pol_cwd_real = patterns.get("cwd_real_fwd")
    else:
        raw_patterns = patterns
        pol_cwd_norm = None
        pol_cwd_real = None

    if not raw_patterns:
        return False

    cleaned = candidate.strip().strip("'\"")
    if not cleaned:
        return False

    if cwd is not None:
        cwd_norm_fwd = os.path.normpath(os.path.abspath(cwd)).replace("\\", "/")
        cwd_real_fwd = os.path.realpath(cwd).replace("\\", "/")
    else:
        cwd_norm_fwd = pol_cwd_norm
        cwd_real_fwd = pol_cwd_real

    an, ar, rel = _norm_policy_forms(cleaned, cwd_norm_fwd, cwd_real_fwd)
    base = _basename_lower(an)
    cands = tuple(c for c in (rel, an, ar) if c is not None)

    import fnmatch

    for raw_pat in raw_patterns:
        pat = str(raw_pat).strip().replace("\\", "/").lower()
        while pat.startswith("./"):
            pat = pat[2:]
        if not pat:
            continue
        for cand in cands:
            if fnmatch.fnmatchcase(cand, pat):
                return True
            if pat.startswith("**/") and fnmatch.fnmatchcase(cand, pat[3:]):
                return True
            if "/**/" in pat and fnmatch.fnmatchcase(cand, pat.replace("/**/", "/")):
                return True
        if "/" not in pat and fnmatch.fnmatchcase(base, pat):
            return True
    return False


def make_guarded_script_matcher(
    custom_policy: Mapping[str, Any],
) -> Optional[Callable[[str], bool]]:
    """Return a call-local matcher for guarded_script_patterns, or None when empty."""
    if not custom_policy.get("guarded_script_patterns"):
        return None

    def _is_guarded(candidate: str) -> bool:
        return match_guarded_script(candidate, None, custom_policy)

    return _is_guarded


def make_protected_path_matcher(
    custom_policy: Mapping[str, Any],
    builtin_matcher: Callable[[str], bool],
) -> Callable[[str], bool]:
    cwd_norm_fwd = custom_policy["cwd_norm_fwd"]
    cwd_real_fwd = custom_policy["cwd_real_fwd"]
    self_paths = custom_policy["self_paths"]
    exact_paths = custom_policy["exact_paths"]
    basenames = custom_policy["basenames"]
    dir_segments = custom_policy["dir_segments"]
    globs = custom_policy["globs"]

    def _is_protected(raw_path: str) -> bool:
        if builtin_matcher(raw_path):
            return True
        cleaned = raw_path.strip().strip("'\"")
        if not cleaned:
            return False
        an, ar, rel = _norm_policy_forms(cleaned, cwd_norm_fwd, cwd_real_fwd)
        if an in self_paths or ar in self_paths or (rel is not None and rel in self_paths):
            return True
        if exact_paths:
            for cand in (an, ar, rel):
                if cand is None:
                    continue
                if cand in exact_paths:
                    return True
                for ep in exact_paths:
                    if cand.startswith(ep + "/"):
                        return True
        if basenames:
            if _basename_lower(an) in basenames:
                return True
        if dir_segments:
            seg_src = rel if (rel is not None and not rel.startswith("../")) else an
            segs = [s for s in seg_src.split("/") if s and s != "."]
            if any(seg in dir_segments for seg in segs):
                return True
        if globs:
            import fnmatch

            base = _basename_lower(an)
            cands = tuple(c for c in (rel, an, ar) if c is not None)
            for pat in globs:
                for cand in cands:
                    if fnmatch.fnmatchcase(cand, pat):
                        return True
                    if pat.startswith("**/") and fnmatch.fnmatchcase(cand, pat[3:]):
                        return True
                if "/" not in pat and fnmatch.fnmatchcase(base, pat):
                    return True
        return False

    return _is_protected
