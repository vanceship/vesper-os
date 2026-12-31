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
PROMPT_BUDGET_MIN_BYTES = 64
PROMPT_BUDGET_MAX_BYTES = 1048576
PROMPT_CLOSURE_BUDGET_MIN_BYTES = 128
PROMPT_CLOSURE_BUDGET_MAX_BYTES = 4194304
DEFAULT_PROMPT_BOUNCE_LIMIT = 2

CUSTOM_POLICY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "protected_paths",
        "protected_basenames",
        "protected_dir_segments",
        "protected_globs",
        "guarded_script_patterns",
        "prompt_budgets",
        "prompt_closure_budget",
        "prompt_closure_files",
        "closure_scan_roots",
        "allow_flat_rewrite",
        "rule_ledger_path",
        "prompt_bounce_limit",
        "prompt_bounce_state_path",
        "scratch_roots",
    }
)

MINIMAL_VALID_POLICY_EXAMPLE: Dict[str, Any] = {
    "schema_version": "1.0",
    "protected_paths": ["deploy/prod/k8s.yaml"],
}

_STRING_ARRAY_FIELDS: Tuple[str, ...] = (
    "protected_paths",
    "protected_basenames",
    "protected_dir_segments",
    "protected_globs",
    "guarded_script_patterns",
    "prompt_closure_files",
    "closure_scan_roots",
    "scratch_roots",
)


def _is_global_path_spec(raw: str) -> bool:
    s = raw.strip()
    return s.startswith("/") or s == "~" or s.startswith("~/") or s.startswith("~\\")


def _normalize_global_path_forms(raw: str) -> Tuple[str, str]:
    """Expand ~ and normpath without resolving leaf symlinks (resolves parent aliases only)."""
    expanded = os.path.expanduser(raw.strip())
    norm_abs = os.path.normpath(expanded).replace("\\", "/")
    parent_dir, leaf = os.path.split(norm_abs)
    if parent_dir and leaf:
        parent_real = os.path.realpath(parent_dir).replace("\\", "/").rstrip("/")
        parent_real_abs = f"{parent_real}/{leaf}" if parent_real else f"/{leaf}"
    else:
        parent_real_abs = norm_abs
    return norm_abs, parent_real_abs


def _xdg_state_home() -> str:
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg:
        return os.path.normpath(os.path.expanduser(xdg))
    return os.path.normpath(os.path.join(os.path.expanduser("~"), ".local", "state"))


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


def _read_and_validate_policy_file(
    cand_path: str,
    raw_label: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[bytes], Optional[str]]:
    """Read and strictly validate one protected_paths policy file (fail-closed)."""
    try:
        lst = os.lstat(cand_path)
    except OSError:
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file is missing or unreadable: {raw_label!r}."
    if stat.S_ISLNK(lst.st_mode):
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file must not be a symlink: {raw_label!r}."
    if not stat.S_ISREG(lst.st_mode):
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file must be a regular file: {raw_label!r}."
    if lst.st_size > CUSTOM_POLICY_MAX_BYTES:
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds {CUSTOM_POLICY_MAX_BYTES} bytes: {raw_label!r}."

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cand_path, open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file must be a regular file: {raw_label!r}."
            if fst.st_size > CUSTOM_POLICY_MAX_BYTES:
                return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds {CUSTOM_POLICY_MAX_BYTES} bytes: {raw_label!r}."
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > CUSTOM_POLICY_MAX_BYTES:
                    return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file exceeds {CUSTOM_POLICY_MAX_BYTES} bytes: {raw_label!r}."
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        finally:
            os.close(fd)
        data = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy file is unreadable or invalid JSON: {raw_label!r}."

    if not isinstance(data, dict):
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy root must be a JSON object: {raw_label!r}."
    unknown = set(data.keys()) - CUSTOM_POLICY_ALLOWED_KEYS
    if unknown:
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy contains unknown keys {sorted(unknown)}: {raw_label!r}."
    if data.get("schema_version") != "1.0":
        return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy schema_version must be '1.0': {raw_label!r}."

    for field_name in _STRING_ARRAY_FIELDS:
        if field_name not in data:
            continue
        val = data[field_name]
        if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() and "\x00" not in x for x in val):
            return None, None, f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field {field_name!r} must be an array of non-empty strings."

    if "prompt_budgets" in data:
        pb = data["prompt_budgets"]
        if not isinstance(pb, dict):
            return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field 'prompt_budgets' must be a JSON object."
        for pb_k, pb_v in pb.items():
            if not isinstance(pb_k, str) or not pb_k.strip() or "\x00" in pb_k:
                return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy 'prompt_budgets' keys must be non-empty strings without null bytes."
            if isinstance(pb_v, bool) or not isinstance(pb_v, int) or not (PROMPT_BUDGET_MIN_BYTES <= pb_v <= PROMPT_BUDGET_MAX_BYTES):
                return None, None, (
                    f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy 'prompt_budgets[{pb_k!r}]' must be an integer "
                    f"between {PROMPT_BUDGET_MIN_BYTES} and {PROMPT_BUDGET_MAX_BYTES}."
                )
            if _is_global_path_spec(pb_k):
                exp_k = os.path.normpath(os.path.expanduser(pb_k.strip())).replace("\\", "/")
                if not exp_k or not exp_k.startswith("/"):
                    return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy 'prompt_budgets' contains invalid global path key."
            else:
                norm_k = pb_k.strip().replace("\\", "/")
                while norm_k.startswith("./"):
                    norm_k = norm_k[2:]
                if not norm_k:
                    return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy 'prompt_budgets' contains empty normalized key."

    if "prompt_closure_budget" in data:
        pcb = data["prompt_closure_budget"]
        if isinstance(pcb, bool) or not isinstance(pcb, int) or not (PROMPT_CLOSURE_BUDGET_MIN_BYTES <= pcb <= PROMPT_CLOSURE_BUDGET_MAX_BYTES):
            return None, None, (
                f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field 'prompt_closure_budget' must be an integer "
                f"between {PROMPT_CLOSURE_BUDGET_MIN_BYTES} and {PROMPT_CLOSURE_BUDGET_MAX_BYTES}."
            )

    if "allow_flat_rewrite" in data:
        afr = data["allow_flat_rewrite"]
        if not isinstance(afr, bool):
            return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field 'allow_flat_rewrite' must be a strict boolean."

    if "rule_ledger_path" in data:
        rlp = data["rule_ledger_path"]
        if not isinstance(rlp, str) or not rlp.strip() or "\x00" in rlp:
            return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field 'rule_ledger_path' must be a non-empty string."

    if "prompt_bounce_limit" in data:
        pbl = data["prompt_bounce_limit"]
        if isinstance(pbl, bool) or not isinstance(pbl, int) or pbl < 1:
            return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field 'prompt_bounce_limit' must be an integer >= 1."

    if "prompt_bounce_state_path" in data:
        pbsp = data["prompt_bounce_state_path"]
        if not isinstance(pbsp, str) or not pbsp.strip() or "\x00" in pbsp:
            return None, None, "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy field 'prompt_bounce_state_path' must be a non-empty string."

    return data, raw_bytes, None


def validate_policy_file(
    path: Union[str, os.PathLike[str]],
    cwd: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate a protected_paths policy file using the shared fail-closed runtime rules.

    Returns a structured dict with `ok: True`, `path`, `sha256`, `schema_version`, `keys`,
    and `policy` on success, or `ok: False`, `path`, `error`, and `minimal_valid_example` on error.
    """
    raw_str = os.fspath(path)
    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        return {
            "ok": False,
            "path": str(raw_str),
            "error": "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy path must be a non-empty string without null bytes.",
            "minimal_valid_example": MINIMAL_VALID_POLICY_EXAMPLE,
        }

    cleaned = raw_str.strip()
    cand_exp = os.path.expanduser(cleaned)
    if not os.path.isabs(cand_exp):
        base_dir = os.path.abspath(cwd) if cwd else os.getcwd()
        cand_path = os.path.normpath(os.path.join(base_dir, cand_exp))
    else:
        cand_path = os.path.normpath(cand_exp)

    data, raw_bytes, err = _read_and_validate_policy_file(cand_path, cleaned)
    if err is not None or data is None or raw_bytes is None:
        return {
            "ok": False,
            "path": cand_path,
            "error": err or "[G6:PROTECTED_PATHS_POLICY_INVALID] Policy validation failed.",
            "minimal_valid_example": MINIMAL_VALID_POLICY_EXAMPLE,
        }

    import hashlib

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    return {
        "ok": True,
        "path": cand_path,
        "sha256": sha256_hex,
        "schema_version": data["schema_version"],
        "keys": sorted(data.keys()),
        "policy": data,
    }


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
    scratch_roots: list[str] = []
    prompt_budgets: dict[str, int] = {}
    global_prompt_budgets: dict[str, int] = {}
    global_prompt_budget_aliases: dict[str, str] = {}
    global_prompt_budget_display: dict[str, str] = {}
    prompt_closure_budget: Optional[int] = None
    prompt_closure_files: list[str] = []
    global_prompt_closure_files: list[str] = []
    prompt_closure_files_explicit = False
    closure_scan_roots: list[str] = []
    allow_flat_rewrite_flags: list[bool] = []
    rule_ledger_path: Optional[str] = None
    prompt_bounce_limit: Optional[int] = None
    prompt_bounce_state_path: Optional[str] = None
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

        data, _raw_bytes, err = _read_and_validate_policy_file(cand_path, raw_cand)
        if err is not None or data is None:
            return None, err or f"[G6:PROTECTED_PATHS_POLICY_INVALID] Policy validation failed: {raw_cand!r}."

        if "prompt_budgets" in data:
            for pb_k, pb_v in data["prompt_budgets"].items():
                if _is_global_path_spec(pb_k):
                    norm_abs, parent_real_abs = _normalize_global_path_forms(pb_k)
                    canon_low = parent_real_abs.lower()
                    if canon_low in global_prompt_budgets:
                        global_prompt_budgets[canon_low] = min(global_prompt_budgets[canon_low], pb_v)
                    else:
                        global_prompt_budgets[canon_low] = pb_v
                    global_prompt_budget_aliases[norm_abs.lower()] = canon_low
                    global_prompt_budget_aliases[canon_low] = canon_low
                    global_prompt_budget_display.setdefault(canon_low, norm_abs)
                else:
                    norm_k = pb_k.strip().replace("\\", "/")
                    while norm_k.startswith("./"):
                        norm_k = norm_k[2:]
                    norm_k_low = norm_k.lower()
                    if norm_k_low in prompt_budgets:
                        prompt_budgets[norm_k_low] = min(prompt_budgets[norm_k_low], pb_v)
                    else:
                        prompt_budgets[norm_k_low] = pb_v

        if "prompt_closure_budget" in data:
            pcb = data["prompt_closure_budget"]
            prompt_closure_budget = pcb if prompt_closure_budget is None else min(prompt_closure_budget, pcb)

        if "allow_flat_rewrite" in data:
            allow_flat_rewrite_flags.append(bool(data["allow_flat_rewrite"]))

        if "rule_ledger_path" in data:
            if rule_ledger_path is None:
                rule_ledger_path = data["rule_ledger_path"].strip()

        if "prompt_bounce_limit" in data:
            pbl = data["prompt_bounce_limit"]
            prompt_bounce_limit = pbl if prompt_bounce_limit is None else min(prompt_bounce_limit, pbl)

        if "prompt_bounce_state_path" in data:
            pbsp = data["prompt_bounce_state_path"].strip()
            if prompt_bounce_state_path is None:
                prompt_bounce_state_path = pbsp
            for form in _norm_policy_forms(pbsp, cwd_norm_fwd, cwd_real_fwd):
                if form is not None:
                    self_paths.add(form)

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

        for entry in data.get("scratch_roots", ()):
            cleaned_sr = entry.strip()
            if cleaned_sr and cleaned_sr not in scratch_roots:
                scratch_roots.append(cleaned_sr)

        for entry in data.get("closure_scan_roots", ()):
            cleaned_csr = entry.strip().replace("\\", "/")
            if cleaned_csr and cleaned_csr not in closure_scan_roots:
                closure_scan_roots.append(cleaned_csr)

        if "prompt_closure_files" in data:
            prompt_closure_files_explicit = True
            for entry in data.get("prompt_closure_files", ()):
                if _is_global_path_spec(entry):
                    norm_abs, _ = _normalize_global_path_forms(entry)
                    if norm_abs and norm_abs not in global_prompt_closure_files:
                        global_prompt_closure_files.append(norm_abs)
                else:
                    cleaned_cf = entry.strip().replace("\\", "/")
                    while cleaned_cf.startswith("./"):
                        cleaned_cf = cleaned_cf[2:]
                    if cleaned_cf and cleaned_cf not in prompt_closure_files:
                        prompt_closure_files.append(cleaned_cf)

    has_prompt_budget_policy = bool(
        prompt_budgets or global_prompt_budgets or prompt_closure_budget is not None
    )
    has_any_global_budget = bool(global_prompt_budgets or global_prompt_closure_files)
    has_any_workspace_budget = bool(prompt_budgets or prompt_closure_files)
    is_pure_global_budget_policy = has_any_global_budget and not has_any_workspace_budget
    allow_flat_rewrite = bool(allow_flat_rewrite_flags) and all(allow_flat_rewrite_flags)
    eff_bounce_limit = DEFAULT_PROMPT_BOUNCE_LIMIT if prompt_bounce_limit is None else prompt_bounce_limit

    effective_bounce_state_path: Optional[str] = None
    bounce_state_is_explicit = False
    if has_prompt_budget_policy:
        if prompt_bounce_state_path is not None:
            bounce_state_is_explicit = True
            exp_b = os.path.expanduser(prompt_bounce_state_path)
            if not os.path.isabs(exp_b) and cwd_norm_fwd is not None:
                effective_bounce_state_path = os.path.normpath(os.path.join(cwd_norm_fwd, exp_b))
            else:
                effective_bounce_state_path = os.path.normpath(exp_b)
        else:
            import hashlib

            scope_payload = {
                "scope": "global" if is_pure_global_budget_policy else (cwd_real_fwd or cwd_norm_fwd or ""),
                "policy_files": sorted(os.path.realpath(p) for p in seen_files),
                "prompt_budgets": sorted(prompt_budgets.items()),
                "global_prompt_budgets": sorted(global_prompt_budgets.items()),
                "prompt_closure_budget": prompt_closure_budget,
                "prompt_closure_files": prompt_closure_files,
                "global_prompt_closure_files": global_prompt_closure_files,
                "prompt_closure_files_explicit": prompt_closure_files_explicit,
                "rule_ledger_path": rule_ledger_path,
                "prompt_bounce_limit": eff_bounce_limit,
            }
            scope_hash = hashlib.sha256(
                json.dumps(scope_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()[:16]
            effective_bounce_state_path = os.path.normpath(
                os.path.join(_xdg_state_home(), "vesper", "bounce", f"{scope_hash}.json")
            )

        # Automatic G6 protection for BOTH effective bounce state path (and lockfile)
        # AND legacy <cwd>/.vesper/prompt_bounce_state.json (and lockfile).
        for prot_target in (
            effective_bounce_state_path,
            f"{effective_bounce_state_path}.lock",
        ):
            for form in _norm_policy_forms(prot_target, cwd_norm_fwd, cwd_real_fwd):
                if form is not None:
                    self_paths.add(form)
        if cwd_norm_fwd is not None:
            legacy_bounce = os.path.join(cwd_norm_fwd, ".vesper", "prompt_bounce_state.json")
            for prot_target in (legacy_bounce, f"{legacy_bounce}.lock"):
                for form in _norm_policy_forms(prot_target, cwd_norm_fwd, cwd_real_fwd):
                    if form is not None:
                        self_paths.add(form)

    return {
        "cwd_norm_fwd": cwd_norm_fwd,
        "cwd_real_fwd": cwd_real_fwd,
        "policy_files": tuple(sorted(seen_files)),
        "self_paths": frozenset(self_paths),
        "exact_paths": frozenset(exact_paths),
        "basenames": frozenset(basenames),
        "dir_segments": frozenset(dir_segments),
        "globs": tuple(globs),
        "guarded_script_patterns": tuple(guarded_scripts),
        "scratch_roots": tuple(scratch_roots),
        "prompt_budgets": prompt_budgets,
        "global_prompt_budgets": global_prompt_budgets,
        "global_prompt_budget_aliases": global_prompt_budget_aliases,
        "global_prompt_budget_display": global_prompt_budget_display,
        "prompt_closure_budget": prompt_closure_budget,
        "prompt_closure_files": tuple(prompt_closure_files),
        "global_prompt_closure_files": tuple(global_prompt_closure_files),
        "prompt_closure_files_explicit": prompt_closure_files_explicit,
        "is_pure_global_budget_policy": is_pure_global_budget_policy,
        "closure_scan_roots": tuple(closure_scan_roots),
        "allow_flat_rewrite": allow_flat_rewrite,
        "rule_ledger_path": rule_ledger_path,
        "prompt_bounce_limit": eff_bounce_limit,
        "prompt_bounce_state_path": prompt_bounce_state_path,
        "effective_bounce_state_path": effective_bounce_state_path,
        "bounce_state_is_explicit": bounce_state_is_explicit,
        "has_prompt_budget_policy": has_prompt_budget_policy,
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
