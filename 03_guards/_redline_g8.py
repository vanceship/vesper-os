#!/usr/bin/env python3
"""Lazy-loaded G8 Zero-ACE Declarative IR Runtime Evaluator (`03_guards/_redline_g8.py`).

Pure-stdlib sibling module loaded on demand by `03_guards/redline_guard.py` ONLY on
mutating operations when a `rule_ledger.json` is configured or present (0.0 ms overhead
on benign read-only fast paths).

Security invariant (Zero-ACE):
  This module NEVER imports, `exec`s, `eval`s, or subprocesses any `validators/*.py`.
  Runtime enforcement evaluates strictly the canonical pure-data JSON IR stored in
  `rule_ledger.json` for entries with `status == "verified"`, failing closed on
  integrity drift (`[G8:INTEGRITY_DRIFT]`) for mutating operations while never
  bricking pure read-only host operations.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

IR_SCHEMA_VERSION = "1.0"
_MAX_LEDGER_BYTES = 2 * 1024 * 1024
_MAX_PROJECTION_BYTES = 32 * 1024 * 1024
_HEX64_CHARS = frozenset("0123456789abcdef")

RUNTIME_ENFORCEABLE_KINDS: frozenset[str] = frozenset(
    {
        "forbid_path",
        "forbid_command_pattern",
        "max_file_bytes",
        "forbid_regex_in_files",
        "require_json_keys",
    }
)
OFFLINE_ONLY_KINDS: frozenset[str] = frozenset({"require_file_exists"})
KNOWN_IR_KINDS: frozenset[str] = RUNTIME_ENFORCEABLE_KINDS | OFFLINE_ONLY_KINDS


def compute_ir_sha256(ir_obj: Mapping[str, Any]) -> str:
    """Compute deterministic lowercase 64-hex SHA-256 of canonical sorted-key UTF-8 JSON bytes."""
    canonical = json.dumps(
        ir_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _safe_ir_sha256(ir_obj: Mapping[str, Any]) -> str:
    """Like `compute_ir_sha256`, but un-encodable IR (e.g. lone surrogates) yields a never-matching value."""
    try:
        return compute_ir_sha256(ir_obj)
    except (ValueError, RecursionError):
        return "unhashable"


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in _HEX64_CHARS for ch in val)


def _strip_dot_slash(raw: str) -> str:
    s = str(raw).strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _normalize_target_variants(raw_path: str, cwd: Optional[str]) -> Tuple[str, Optional[str], Optional[str], str]:
    """Return `(rel_or_norm_low, abs_norm_low, abs_real_low, base_low)` for path matching."""
    cleaned = str(raw_path).strip().strip("'\"").replace("\\", "/")
    if not cleaned:
        return "", None, None, ""
    expanded = os.path.expanduser(cleaned)
    cwd_norm = os.path.normpath(os.path.abspath(cwd)).replace("\\", "/") if cwd else None
    cwd_real = os.path.realpath(cwd).replace("\\", "/") if cwd else None

    if os.path.isabs(expanded):
        abs_norm = os.path.normpath(expanded).replace("\\", "/")
    elif cwd_norm is not None:
        abs_norm = os.path.normpath(os.path.join(cwd_norm, expanded)).replace("\\", "/")
    else:
        abs_norm = None

    abs_real = os.path.realpath(abs_norm).replace("\\", "/") if abs_norm is not None else None

    rel_val: str
    if cwd_norm is not None and abs_norm is not None:
        if abs_norm == cwd_norm:
            rel_val = "."
        elif abs_norm.startswith(cwd_norm + "/"):
            rel_val = abs_norm[len(cwd_norm) + 1 :]
        elif cwd_real is not None and abs_real is not None and abs_real == cwd_real:
            rel_val = "."
        elif cwd_real is not None and abs_real is not None and abs_real.startswith(cwd_real + "/"):
            rel_val = abs_real[len(cwd_real) + 1 :]
        else:
            rel_val = abs_norm
    else:
        rel_val = _strip_dot_slash(posixpath.normpath(cleaned))

    rel_low = _strip_dot_slash(rel_val).lower()
    abs_norm_low = abs_norm.lower() if abs_norm is not None else None
    abs_real_low = abs_real.lower() if abs_real is not None else None
    base_low = rel_low.rsplit("/", 1)[-1]
    return rel_low, abs_norm_low, abs_real_low, base_low


def _validate_ir_params(kind: str, params: Any) -> Optional[str]:
    """Validate declarative IR params structure for known kinds; return error string or None."""
    if not isinstance(params, dict):
        return "ir.params must be a JSON object"
    if kind == "forbid_path":
        paths = params.get("paths")
        if not isinstance(paths, list) or not paths or not all(isinstance(x, str) and x.strip() for x in paths):
            return "forbid_path requires non-empty string list params.paths"
        ops = params.get("operations")
        if ops is not None:
            if not isinstance(ops, list) or not ops or not all(x in ("write", "delete") for x in ops):
                return "forbid_path params.operations must be a non-empty subset of ['write', 'delete']"
        return None
    if kind == "forbid_command_pattern":
        pats = params.get("patterns")
        if not isinstance(pats, list) or not pats or not all(isinstance(x, str) and x.strip() for x in pats):
            return "forbid_command_pattern requires non-empty string list params.patterns"
        import re

        for p in pats:
            try:
                re.compile(p, re.IGNORECASE)
            except re.error as exc:
                return f"forbid_command_pattern invalid regex {p!r}: {exc}"
        return None
    if kind == "require_file_exists":
        paths = params.get("paths")
        if not isinstance(paths, list) or not paths or not all(isinstance(x, str) and x.strip() for x in paths):
            return "require_file_exists requires non-empty string list params.paths"
        return None
    if kind == "max_file_bytes":
        mb = params.get("max_bytes")
        if isinstance(mb, bool) or not isinstance(mb, int) or mb < 1:
            return "max_file_bytes requires integer params.max_bytes >= 1"
        paths = params.get("paths", [])
        if not isinstance(paths, list) or not all(isinstance(x, str) and x.strip() for x in paths):
            return "max_file_bytes params.paths must be a list of non-empty strings"
        return None
    if kind == "forbid_regex_in_files":
        pats = params.get("patterns")
        if not isinstance(pats, list) or not pats or not all(isinstance(x, str) and x.strip() for x in pats):
            return "forbid_regex_in_files requires non-empty string list params.patterns"
        globs = params.get("include_globs", ["**/*"])
        if not isinstance(globs, list) or not globs or not all(isinstance(x, str) and x.strip() for x in globs):
            return "forbid_regex_in_files params.include_globs must be a non-empty string list"
        import re

        for p in pats:
            try:
                re.compile(p)
            except re.error as exc:
                return f"forbid_regex_in_files invalid regex {p!r}: {exc}"
        return None
    if kind == "require_json_keys":
        req_keys = params.get("required_keys")
        if not isinstance(req_keys, list) or not req_keys or not all(isinstance(x, str) and x.strip() for x in req_keys):
            return "require_json_keys requires non-empty string list params.required_keys"
        raw_file = params.get("file", "config.json")
        if not isinstance(raw_file, str) or not raw_file.strip():
            return "require_json_keys params.file must be a non-empty string"
        return None
    return f"unknown IR kind {kind!r}"


def _read_ledger_nofollow(ledger_path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Open ledger once via O_NOFOLLOW, verify regular file, read exact bytes, parse JSON."""
    try:
        lst = os.lstat(ledger_path)
    except FileNotFoundError:
        return None, f"rule ledger missing: {ledger_path}"
    except OSError as exc:
        return None, f"rule ledger unreadable ({exc}): {ledger_path}"
    if stat.S_ISLNK(lst.st_mode):
        return None, f"rule ledger must not be a symlink: {ledger_path}"
    if not stat.S_ISREG(lst.st_mode):
        return None, f"rule ledger must be a regular file: {ledger_path}"
    if lst.st_size > _MAX_LEDGER_BYTES:
        return None, f"rule ledger exceeds {_MAX_LEDGER_BYTES} bytes: {ledger_path}"

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(ledger_path, open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, f"rule ledger must be a regular file: {ledger_path}"
            if fst.st_size > _MAX_LEDGER_BYTES:
                return None, f"rule ledger exceeds {_MAX_LEDGER_BYTES} bytes: {ledger_path}"
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_LEDGER_BYTES:
                    return None, f"rule ledger exceeds {_MAX_LEDGER_BYTES} bytes: {ledger_path}"
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        finally:
            os.close(fd)
        data = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        return None, f"corrupt rule ledger JSON ({exc}): {ledger_path}"

    if not isinstance(data, dict):
        return None, f"rule ledger root must be a JSON object: {ledger_path}"
    if data.get("schema_version") != "1.0" or not isinstance(data.get("rules"), list):
        return None, f"rule ledger invalid schema (requires schema_version='1.0' and rules list): {ledger_path}"
    return data, None


def _read_activation_ledger_fallback() -> Optional[str]:
    """Read optional `rule_ledger_path` from active activation state without failing if absent."""
    candidates: List[str] = []
    env_state = os.environ.get("VESPER_ACTIVATION_STATE_FILE", "").strip()
    if env_state:
        candidates.append(os.path.expanduser(env_state))
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    state_dir = (
        os.path.join(os.path.expanduser(xdg), "vesper")
        if xdg
        else os.path.join(os.path.expanduser("~"), ".local", "state", "vesper")
    )
    ptr_file = os.path.join(state_dir, "activation.pointer.json")
    if os.path.isfile(ptr_file) and not os.path.islink(ptr_file):
        try:
            with open(ptr_file, "r", encoding="utf-8") as fh:
                ptr_doc = json.load(fh)
            if isinstance(ptr_doc, dict) and isinstance(ptr_doc.get("redirect"), str) and ptr_doc["redirect"].strip():
                candidates.append(os.path.expanduser(ptr_doc["redirect"].strip()))
        except (OSError, json.JSONDecodeError):
            pass
    candidates.append(os.path.join(state_dir, "activation.json"))

    for state_p in candidates:
        if not state_p or os.path.islink(state_p) or not os.path.isfile(state_p):
            continue
        try:
            with open(state_p, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict):
            rlp = doc.get("rule_ledger_path")
            if isinstance(rlp, str) and rlp.strip():
                return os.path.normpath(os.path.expanduser(rlp.strip()))
            break
    return None


def resolve_rule_ledger_path(
    custom_policy: Optional[Mapping[str, Any]],
    cwd: Optional[str],
) -> Tuple[Optional[str], bool]:
    """Resolve active `rule_ledger_path` and whether it was explicitly configured.

    Order: policy `rule_ledger_path` > `VESPER_RULE_LEDGER_PATH` > activation state fallback
    > auto-present `<cwd>/.vesper/rule_ledger.json`.
    """
    if custom_policy is not None:
        raw_pol = custom_policy.get("rule_ledger_path")
        if isinstance(raw_pol, str) and raw_pol.strip():
            exp = os.path.expanduser(raw_pol.strip())
            if not os.path.isabs(exp) and cwd:
                return os.path.normpath(os.path.join(cwd, exp)), True
            return os.path.normpath(exp), True

    env_path = os.environ.get("VESPER_RULE_LEDGER_PATH", "").strip()
    if env_path:
        exp = os.path.expanduser(env_path)
        if not os.path.isabs(exp) and cwd:
            return os.path.normpath(os.path.join(cwd, exp)), True
        return os.path.normpath(exp), True

    act_fallback = _read_activation_ledger_fallback()
    if act_fallback:
        if not os.path.isabs(act_fallback) and cwd:
            return os.path.normpath(os.path.join(cwd, act_fallback)), True
        return os.path.normpath(act_fallback), True

    if cwd:
        auto_cand = os.path.join(cwd, ".vesper", "rule_ledger.json")
        if os.path.lexists(auto_cand):
            return os.path.normpath(auto_cand), False

    return None, False


def load_verified_ir_rules(
    ledger_path: str,
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """Load and cryptographically verify all `status == 'verified'` rules in `ledger_path`.

    Returns `(verified_rules, integrity_error)`. When `integrity_error` is not None, callers
    MUST fail closed on mutating operations with `[G8:INTEGRITY_DRIFT]`.
    """
    data, err = _read_ledger_nofollow(ledger_path)
    if err is not None or data is None:
        return None, f"[G8:INTEGRITY_DRIFT] rule=<ledger> detail={err} fix=vesper rules verify"

    verified_rules: List[Dict[str, Any]] = []
    for idx, entry in enumerate(data.get("rules", ())):
        if not isinstance(entry, dict):
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule=<index:{idx}> detail=rule entry must be a JSON object "
                "fix=vesper rules verify"
            )
        if entry.get("codifiable") is not True:
            continue
        if entry.get("status") != "verified":
            continue

        rule_id = str(entry.get("rule_id") or f"<index:{idx}>")
        ir_obj = entry.get("ir")
        ir_sha = entry.get("ir_sha256")
        if not isinstance(ir_obj, dict):
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule={rule_id} detail=verified rule missing canonical IR object "
                "fix=vesper rules verify"
            )
        if ir_obj.get("schema_version") != IR_SCHEMA_VERSION:
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule={rule_id} detail=unsupported IR schema_version "
                f"{ir_obj.get('schema_version')!r} fix=vesper rules verify"
            )
        kind = ir_obj.get("kind")
        if not isinstance(kind, str) or kind not in KNOWN_IR_KINDS:
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule={rule_id} detail=unknown IR kind {kind!r} "
                "fix=vesper rules verify"
            )
        if not _is_hex64(ir_sha):
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule={rule_id} detail=missing or invalid ir_sha256 "
                "fix=vesper rules verify"
            )
        expected_sha = _safe_ir_sha256(ir_obj)
        if ir_sha != expected_sha:
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule={rule_id} detail=ir_sha256 mismatch "
                f"(recorded={ir_sha[:8]}, actual={expected_sha[:8]}) fix=vesper rules verify"
            )
        param_err = _validate_ir_params(kind, ir_obj.get("params"))
        if param_err is not None:
            return None, (
                f"[G8:INTEGRITY_DRIFT] rule={rule_id} detail={param_err} fix=vesper rules verify"
            )

        origin_raw = entry.get("origin") or entry.get("source_mode")
        origin = "pure_spec" if origin_raw == "pure_spec" or entry.get("source_file") is None else "clause"
        verified_rules.append(
            {
                "rule_id": rule_id,
                "kind": kind,
                "params": ir_obj["params"],
                "ir_sha256": ir_sha,
                "origin": origin,
            }
        )

    return verified_rules, None


def _match_forbid_path_pattern(
    raw_target: str,
    patterns: Sequence[str],
    cwd: Optional[str],
) -> bool:
    rel_low, abs_norm_low, abs_real_low, base_low = _normalize_target_variants(raw_target, cwd)
    if not rel_low:
        return False
    import fnmatch

    cands = [rel_low]
    if abs_norm_low and abs_norm_low not in cands:
        cands.append(abs_norm_low)
    if abs_real_low and abs_real_low not in cands:
        cands.append(abs_real_low)

    for raw_pat in patterns:
        pat = _strip_dot_slash(raw_pat).lower()
        clean_pat = pat.rstrip("/")
        if not clean_pat:
            continue
        if "/" in clean_pat:
            # Home/absolute patterns are never cwd-relative; relative ones also expand against cwd
            pat_variants = [pat]
            clean_variants = [clean_pat]
            if pat.startswith(("~", "/")):
                exp = os.path.normpath(os.path.expanduser(raw_pat.strip().replace("\\", "/")))
                for form in (exp, os.path.realpath(exp)):
                    form_low = form.replace("\\", "/").lower()
                    pat_variants.append(form_low)
                    clean_variants.append(form_low.rstrip("/"))
            elif cwd:
                cwd_norm = os.path.normpath(os.path.abspath(cwd)).replace("\\", "/").lower()
                cwd_real = os.path.realpath(cwd).replace("\\", "/").lower()
                pat_variants.append(f"{cwd_norm}/{pat}")
                clean_variants.append(f"{cwd_norm}/{clean_pat}")
                if cwd_real != cwd_norm:
                    pat_variants.append(f"{cwd_real}/{pat}")
                    clean_variants.append(f"{cwd_real}/{clean_pat}")

            for cand in cands:
                for pv, cv in zip(pat_variants, clean_variants):
                    if fnmatch.fnmatchcase(cand, pv) or cand == cv or cand.startswith(cv + "/"):
                        return True
                    if pv.endswith("/**"):
                        pref = pv[:-3].rstrip("/")
                        if cand == pref or cand.startswith(pref + "/"):
                            return True
        else:
            segs = [s for s in rel_low.split("/") if s]
            bases = {base_low}
            if abs_real_low:
                bases.add(abs_real_low.rsplit("/", 1)[-1])
                cwd_real_low = os.path.realpath(cwd).replace("\\", "/").lower() if cwd else ""
                if cwd_real_low and abs_real_low.startswith(cwd_real_low + "/"):
                    segs.extend(abs_real_low[len(cwd_real_low) + 1 :].split("/"))
            if any(fnmatch.fnmatchcase(b, clean_pat) for b in bases) or clean_pat in segs:
                return True
    return False


def _removes_forbidden_ancestor(raw_target: str, patterns: Sequence[str], cwd: Optional[str]) -> bool:
    """True iff deleting/moving `raw_target` would take a forbidden path below it along."""
    t_rel, t_abs, t_real, _ = _normalize_target_variants(raw_target, cwd)
    prefixes = [t.rstrip("/") for t in (t_rel, t_abs, t_real) if t and t.rstrip("/")]
    for raw_pat in patterns:
        static = raw_pat
        for ch in "*?[":
            static = static.split(ch, 1)[0]
        if "/" not in static.rstrip("/"):
            continue
        p_forms = [p for p in _normalize_target_variants(static, cwd)[:3] if p]
        if any(p.startswith(t + "/") for p in p_forms for t in prefixes):
            return True
    return False


def _match_include_globs(rel_low: str, globs: Sequence[str]) -> bool:
    import fnmatch

    for raw_g in globs:
        g = _strip_dot_slash(raw_g).lower()
        if not g:
            continue
        if fnmatch.fnmatchcase(rel_low, g):
            return True
        if g.startswith("**/") and fnmatch.fnmatchcase(rel_low, g[3:]):
            return True
    return False


def _project_write_buffer(
    tool_lower: str,
    args: Mapping[str, Any],
    raw_target: str,
    cwd: Optional[str],
) -> Optional[str]:
    """Compute single-step projected text buffer for write/edit tools (never modifies disk)."""
    if tool_lower == "delete_file":
        return None
    if tool_lower in ("write_file", "create_file"):
        for k in ("Content", "content", "new_content"):
            if isinstance(args.get(k), str):
                return args[k]
        return None

    # Edit tools: load current file if present and apply single or multi replacement in memory
    cand = os.path.expanduser(raw_target.strip().strip("'\""))
    if not os.path.isabs(cand) and cwd:
        cand = os.path.join(cwd, cand)
    current_text: Optional[str] = None
    if os.path.isfile(cand):
        try:
            with open(cand, "rb") as fh:
                current_text = fh.read(_MAX_PROJECTION_BYTES).decode("utf-8", errors="replace")
        except OSError:
            current_text = None

    for k in ("Edits", "edits", "ReplacementChunks"):
        edits = args.get(k)
        if isinstance(edits, list) and current_text is not None:
            proj = current_text
            for item in edits:
                if not isinstance(item, Mapping):
                    continue
                tgt = next((item[tk] for tk in ("Target", "old_string", "TargetContent") if isinstance(item.get(tk), str)), None)
                rep = next((item[rk] for rk in ("Replacement", "new_string", "ReplacementContent") if isinstance(item.get(rk), str)), None)
                if tgt and rep is not None and tgt in proj:
                    if item.get("replace_all") is False:
                        proj = proj.replace(tgt, rep, 1)
                    else:
                        proj = proj.replace(tgt, rep)
            return proj

    if isinstance(args.get("Target"), str) and isinstance(args.get("Replacement"), str) and current_text is not None:
        if args.get("replace_all", True):
            return current_text.replace(args["Target"], args["Replacement"])
        return current_text.replace(args["Target"], args["Replacement"], 1)
    if isinstance(args.get("old_string"), str) and isinstance(args.get("new_string"), str) and current_text is not None:
        if args.get("replace_all", False):
            return current_text.replace(args["old_string"], args["new_string"])
        return current_text.replace(args["old_string"], args["new_string"], 1)
    if isinstance(args.get("TargetContent"), str) and isinstance(args.get("ReplacementContent"), str) and current_text is not None:
        if args.get("AllowMultiple", False):
            return current_text.replace(args["TargetContent"], args["ReplacementContent"])
        return current_text.replace(args["TargetContent"], args["ReplacementContent"], 1)

    for k in ("Content", "content", "new_content", "Replacement", "new_string"):
        if isinstance(args.get(k), str):
            return args[k]
    return None


def _format_violation(rule: Mapping[str, Any], target: str) -> Dict[str, str]:
    clean_target = str(target).replace("\n", " ").replace("\r", " ").strip() or "<command>"
    rid = str(rule["rule_id"])
    kind = str(rule["kind"])
    sha8 = str(rule["ir_sha256"])[:8]
    origin = str(rule.get("origin", "clause"))
    return {
        "decision": "deny",
        "reason": (
            f"[G8:CRYSTALLIZED_RULE_VIOLATION] rule={rid} kind={kind} "
            f"target={clean_target} ir={sha8} origin={origin} hint=vesper rules show {rid}"
        ),
    }


def collect_verified_forbid_paths(
    custom_policy: Optional[Mapping[str, Any]],
    cwd: Optional[str],
) -> List[str]:
    """Return normalized `forbid_path` targets from verified G8 rules (for archive/dir-prefix checks)."""
    ledger_path, _ = resolve_rule_ledger_path(custom_policy, cwd)
    if not ledger_path:
        return []
    rules, err = load_verified_ir_rules(ledger_path)
    if err is not None or not rules:
        return []
    paths: List[str] = []
    for r in rules:
        if r["kind"] == "forbid_path":
            for p in r["params"].get("paths", ()):
                if isinstance(p, str) and p.strip():
                    paths.append(_strip_dot_slash(p))
    return paths


_READONLY_BINS: frozenset[str] = frozenset(
    {
        "ls", "cat", "head", "tail", "wc", "pwd", "stat", "which", "uname", "date", "whoami", "id", "true",
        "false", "grep", "egrep", "fgrep", "rg", "cut", "tr", "nl", "diff", "cmp", "basename",
        "dirname", "realpath", "readlink", "du", "df", "cd", "test", "[", "sort", "find", "sed", "tar", "unzip",
        "git", "vesper",
    }
)
_READONLY_GIT_SUBCMDS: frozenset[str] = frozenset(
    {"status", "diff", "log", "show", "rev-parse", "ls-files", "describe", "blame", "shortlog"}
)
_FIND_MUTATING_PRIMARIES: Tuple[str, ...] = ("-delete", "-exec", "-ok", "-fprint", "-fls")


def _is_readonly_simple_command(argv: Sequence[str]) -> bool:
    import re

    if not argv or argv[0] not in _READONLY_BINS:
        return False
    exe, rest = argv[0], list(argv[1:])
    opts = [t for t in rest if t.startswith("-")]
    if exe == "git":
        return bool(rest) and rest[0] in _READONLY_GIT_SUBCMDS and not any(
            t.startswith(("-o", "--output", "--ext-diff")) for t in rest[1:]
        )
    if exe == "vesper":
        return rest[:1] in (["doctor"], ["audit"]) or rest[:2] in (["rules", "verify"], ["rules", "show"])
    if exe == "find":
        return not any(t.startswith(_FIND_MUTATING_PRIMARIES) for t in rest)
    if exe == "rg":
        return not any(t.startswith(("--pre", "--hostname-bin")) for t in opts)
    if exe == "sort":
        return all(re.fullmatch(r"-[bdfgiMhnRrVsuz]+|-k[0-9.,A-Za-z]*|-t.?", t) for t in opts)
    if exe == "sed":
        return len(rest) >= 2 and rest[0] == "-n" and bool(re.fullmatch(r"[0-9,$]+p", rest[1])) and opts == ["-n"]
    if exe == "tar":
        return bool(rest) and bool(re.fullmatch(r"-?t[vzjJ]*f?|--list", rest[0])) and all(
            re.fullmatch(r"-t[vzjJ]*f?|-[vzjJ]*f?|--list", t) for t in opts
        )
    if exe == "unzip":
        return rest[:1] in (["-l"], ["-t"], ["-v"]) and len(opts) == 1
    if exe == "date":
        return not any(t.startswith(("-s", "--set")) for t in opts)
    return True


def is_readonly_shell_command(cmd_text: str) -> bool:
    """Conservatively recognize pipelines/lists made only of known read-only commands."""
    import re
    import shlex

    if not cmd_text.strip() or re.search(r"[`\n\r]|\$[('\"{]", cmd_text):
        return False
    try:
        lexer = shlex.shlex(cmd_text, posix=True, punctuation_chars="();<>|&")
        lexer.whitespace_split = True
        lexer.commenters = ""
        toks = list(lexer)
    except ValueError:
        return False
    segments: List[List[str]] = [[]]
    i = 0
    while i < len(toks):
        tok = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if tok in ("|", "||", "&&", ";"):
            segments.append([])
        elif tok in (">", ">>", "&>") and nxt == "/dev/null":
            i += 1
        elif tok == ">&" and nxt in ("1", "2"):
            i += 1
        elif tok == "<" and nxt:
            i += 1
        elif tok and all(ch in "();<>|&" for ch in tok):
            return False
        else:
            segments[-1].append(tok)
        i += 1
    if len(segments) > 1 and not segments[-1]:
        segments.pop()
    return all(_is_readonly_simple_command(seg) for seg in segments)


def evaluate_g8_gate(
    *,
    tool_lower: str,
    args: Mapping[str, Any],
    path_values: Sequence[str],
    is_shell: bool,
    cmd_text: str,
    cwd: Optional[str],
    custom_policy: Optional[Mapping[str, Any]],
    write_targets: Sequence[str] = (),
    delete_targets: Sequence[str] = (),
    dir_prefix_targets: Sequence[str] = (),
) -> Optional[Dict[str, Any]]:
    """Evaluate verified G8 pure-data IR rules on a single mutating tool invocation."""
    ledger_path, is_explicit = resolve_rule_ledger_path(custom_policy, cwd)
    if ledger_path is None:
        return None

    verified_rules, integrity_err = load_verified_ir_rules(ledger_path)
    if integrity_err is not None:
        touched = [t for t in (*write_targets, *delete_targets, *dir_prefix_targets) if t != "/dev/null"]
        if is_shell and not touched and is_readonly_shell_command(cmd_text):
            return None
        return {"decision": "deny", "reason": integrity_err}
    if not verified_rules:
        return None

    is_write_tool = tool_lower in (
        "write_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "create_file",
    )
    is_delete_tool = tool_lower == "delete_file"

    all_write_targets: List[str] = []
    all_delete_targets: List[str] = []
    if is_write_tool:
        all_write_targets.extend(path_values)
    elif is_delete_tool:
        all_delete_targets.extend(path_values)
    all_write_targets.extend(write_targets)
    all_delete_targets.extend(delete_targets)

    projected_cache: Dict[str, Optional[str]] = {}

    def _get_projected(target_p: str) -> Optional[str]:
        if target_p not in projected_cache:
            projected_cache[target_p] = _project_write_buffer(tool_lower, args, target_p, cwd)
        return projected_cache[target_p]

    for rule in verified_rules:
        kind = rule["kind"]
        params = rule["params"]

        if kind in OFFLINE_ONLY_KINDS:
            continue

        if kind == "forbid_path":
            pats = params["paths"]
            ops = params.get("operations")
            check_write = ops is None or "write" in ops
            check_delete = ops is None or "delete" in ops

            if check_delete:
                for tgt in all_delete_targets:
                    if _match_forbid_path_pattern(tgt, pats, cwd) or _removes_forbidden_ancestor(tgt, pats, cwd):
                        return _format_violation(rule, tgt)
            if check_write:
                for tgt in all_write_targets:
                    if _match_forbid_path_pattern(tgt, pats, cwd):
                        return _format_violation(rule, tgt)
            if (check_write or check_delete) and dir_prefix_targets:
                for d_tgt in dir_prefix_targets:
                    d_rel, d_abs, d_real, _ = _normalize_target_variants(d_tgt, cwd)
                    d_prefixes = [x.rstrip("/") for x in (d_rel, d_abs, d_real) if x]
                    for raw_pat in pats:
                        p_rel, p_abs, p_real, _ = _normalize_target_variants(raw_pat, cwd)
                        p_norms = [x.rstrip("/") for x in (p_rel, p_abs, p_real) if x]
                        for dp in d_prefixes:
                            for pn in p_norms:
                                if dp == "." or pn == dp or pn.startswith(dp + "/") or dp.startswith(pn + "/"):
                                    return _format_violation(rule, raw_pat)

        elif kind == "forbid_command_pattern":
            if is_shell and cmd_text:
                import re

                for pat in params["patterns"]:
                    if re.search(pat, cmd_text, re.IGNORECASE):
                        return _format_violation(rule, cmd_text[:80])

        elif kind == "max_file_bytes":
            if is_write_tool and path_values:
                max_b = int(params["max_bytes"])
                target_pats = params.get("paths") or ["AGENTS.md"]
                for pv in path_values:
                    if _match_forbid_path_pattern(pv, target_pats, cwd):
                        proj = _get_projected(pv)
                        if proj is not None and len(proj.encode("utf-8")) > max_b:
                            return _format_violation(rule, pv)

        elif kind == "forbid_regex_in_files":
            if is_write_tool and path_values:
                globs = params.get("include_globs") or ["**/*"]
                pats = params["patterns"]
                import re

                for pv in path_values:
                    rel_low, _, _, _ = _normalize_target_variants(pv, cwd)
                    if _match_include_globs(rel_low, globs):
                        proj = _get_projected(pv)
                        if proj is not None:
                            for pat in pats:
                                if re.search(pat, proj):
                                    return _format_violation(rule, pv)

        elif kind == "require_json_keys":
            if is_write_tool and path_values:
                req_file = str(params.get("file", "config.json"))
                req_keys = params["required_keys"]
                for pv in path_values:
                    if _match_forbid_path_pattern(pv, [req_file], cwd):
                        proj = _get_projected(pv)
                        if proj is not None:
                            try:
                                parsed = json.loads(proj)
                            except json.JSONDecodeError:
                                return _format_violation(rule, pv)
                            if not isinstance(parsed, dict) or any(k not in parsed for k in req_keys):
                                return _format_violation(rule, pv)

    return None


def inspect_ledger_g8_health(
    ledger_path: Optional[str],
    *,
    explicit: bool = False,
) -> Dict[str, Any]:
    """Inspect G8 ledger integrity and pending unenforced rules for `doctor` and `audit`."""
    if not ledger_path:
        return {
            "configured": False,
            "ok": True,
            "ledger_path": None,
            "verified_count": 0,
            "pending_unenforced_rules": [],
            "pending_count": 0,
            "integrity_errors": [],
            "warning": None,
        }

    data, err = _read_ledger_nofollow(ledger_path)
    if err is not None or data is None:
        return {
            "configured": True,
            "ok": False,
            "ledger_path": ledger_path,
            "verified_count": 0,
            "pending_unenforced_rules": [],
            "pending_count": 0,
            "integrity_errors": [err or "unreadable ledger"],
            "warning": f"WARN: G8 rule ledger integrity error ({err})",
        }

    verified_count = 0
    pending_list: List[Dict[str, Any]] = []
    integrity_errors: List[str] = []

    for idx, entry in enumerate(data.get("rules", ())):
        if not isinstance(entry, dict):
            integrity_errors.append(f"rule index {idx} is not a JSON object")
            continue
        if entry.get("codifiable") is not True:
            continue
        rid = str(entry.get("rule_id") or f"<index:{idx}>")
        status = str(entry.get("status", "pending"))
        ir_obj = entry.get("ir")
        ir_sha = entry.get("ir_sha256")
        origin = "pure_spec" if entry.get("origin") == "pure_spec" or entry.get("source_file") is None else "clause"
        kind = ir_obj.get("kind") if isinstance(ir_obj, dict) else (
            entry.get("rule_spec", {}).get("kind") if isinstance(entry.get("rule_spec"), dict) else None
        )

        if status == "pending":
            pending_list.append(
                {
                    "rule_id": rid,
                    "kind": kind,
                    "origin": origin,
                    "status": status,
                    "promote_cmd": f"vesper rules promote --ledger {ledger_path} --rule-id {rid} --gate-receipt <receipt.json>",
                }
            )
            continue

        if status == "verified":
            if not isinstance(ir_obj, dict):
                integrity_errors.append(f"{rid}: missing canonical IR")
                continue
            if ir_obj.get("schema_version") != IR_SCHEMA_VERSION:
                integrity_errors.append(f"{rid}: unsupported IR schema_version")
                continue
            if not isinstance(kind, str) or kind not in KNOWN_IR_KINDS:
                integrity_errors.append(f"{rid}: unknown IR kind {kind!r}")
                continue
            if not _is_hex64(ir_sha):
                integrity_errors.append(f"{rid}: missing or invalid ir_sha256")
                continue
            expected_sha = _safe_ir_sha256(ir_obj)
            if ir_sha != expected_sha:
                integrity_errors.append(f"{rid}: ir_sha256 mismatch")
                continue
            p_err = _validate_ir_params(kind, ir_obj.get("params"))
            if p_err is not None:
                integrity_errors.append(f"{rid}: {p_err}")
                continue
            verified_count += 1

    warning: Optional[str] = None
    if integrity_errors:
        warning = f"WARN: G8 integrity drift detected ({'; '.join(integrity_errors)})"
    elif pending_list:
        ids = ", ".join(item["rule_id"] for item in pending_list[:5])
        warning = (
            f"WARN: {len(pending_list)} pending crystallized rule(s) are NOT enforced at runtime ({ids}) "
            "-- run 'vesper rules promote' after review"
        )

    return {
        "configured": True,
        "ok": len(integrity_errors) == 0,
        "ledger_path": ledger_path,
        "verified_count": verified_count,
        "pending_unenforced_rules": pending_list,
        "pending_count": len(pending_list),
        "integrity_errors": integrity_errors,
        "warning": warning,
    }
