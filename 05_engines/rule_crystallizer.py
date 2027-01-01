#!/usr/bin/env python3
"""VesperOS Zero-LLM Deterministic Prompt-to-Code Rule Ledger & Drift Gate (`05_engines/rule_crystallizer.py`).

Pure Python 3.9+ stdlib implementation (zero LLM calls, zero network calls).
Verifies `rule_ledger.json` against `01_contracts/rule_ledger.schema.json`, detects
1-byte drift in source Markdown line slices (`SOURCE_LINE_DRIFT`) and crystallized
validator scripts (`VALIDATOR_CODE_DRIFT`), reports non-codifiable prose rules,
and gates codifiable findings via `HealArbiter` with mandatory arbiter-level
`immutable_paths = rule["test_paths"]`, emitting a 1-card 3-line morning digest
strictly defaulting to `HOLD / NO-AUTO-MERGE`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fnmatch
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

SCHEMA_VERSION = "1.0"
DEFAULT_DIGEST_ACTION = "HOLD / NO-AUTO-MERGE"

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_LEDGER_ALLOWED_KEYS: frozenset[str] = frozenset({"schema_version", "rules"})
_RULE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "rule_id",
        "title",
        "origin",
        "source_mode",
        "source_file",
        "line_start",
        "line_end",
        "source_sha256",
        "clause_sha256",
        "evaporation_check",
        "spec_sha256",
        "ir",
        "ir_sha256",
        "codifiable",
        "non_codifiable_reason",
        "validator_path",
        "validator_sha256",
        "test_paths",
        "finding_path",
        "status",
        "rule_kind",
        "rule_spec",
        "min_mutation_score",
        "protected_judgment",
        "promoted_by",
        "promoted_at",
        "evidence_sha256",
        "demoted_by",
        "demoted_at",
    }
)
_VALID_STATUSES: frozenset[str] = frozenset({"pending", "verified", "drifted", "rejected"})
_VALID_RULE_KINDS: frozenset[str] = frozenset({"mechanical", "judgment"})
_VALID_SOURCE_MODES: frozenset[str] = frozenset({"clause", "pure_spec"})
_VALID_PROMOTED_BY: frozenset[str] = frozenset({"tty", "envelope", "ci_token"})
DECLARATIVE_RULE_KINDS: frozenset[str] = frozenset(
    {
        "forbid_path",
        "forbid_command_pattern",
        "require_file_exists",
        "max_file_bytes",
        "forbid_regex_in_files",
        "require_json_keys",
    }
)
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
_ALL_SPEC_KINDS: frozenset[str] = DECLARATIVE_RULE_KINDS | frozenset({"custom_python"})
_SPEC_ALLOWED_KEYS: frozenset[str] = frozenset({"kind", "params", "examples"})
_EXAMPLES_ALLOWED_KEYS: frozenset[str] = frozenset({"valid", "invalid"})
_LINE_SEP_RE = re.compile(r"[\r\n\t]+")


def _utc_now_iso(ts: Optional[float] = None) -> str:
    ref = time.time() if ts is None else ts
    return datetime.fromtimestamp(ref, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_ir_sha256(ir_obj: Mapping[str, Any]) -> str:
    """Compute deterministic lowercase 64-hex SHA-256 of canonical sorted-key UTF-8 IR JSON."""
    return hashlib.sha256(_canonical_json_bytes(ir_obj)).hexdigest()


def compute_spec_sha256(spec_obj: Mapping[str, Any]) -> str:
    """Compute deterministic lowercase 64-hex SHA-256 of canonical sorted-key UTF-8 spec JSON."""
    return hashlib.sha256(_canonical_json_bytes(spec_obj)).hexdigest()


def _compile_ir_regex(pattern: str) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex {pattern!r}: {exc}") from exc


def _spec_binding_error(rule: Mapping[str, Any]) -> Optional[str]:
    """Return an error when recorded spec_sha256 / ir_sha256 do not derive from the live `rule_spec`."""
    spec = rule.get("rule_spec")
    if not isinstance(spec, Mapping):
        return "rule_spec is missing, so its IR cannot be verified"
    recorded = rule.get("spec_sha256")
    if recorded is not None and recorded != compute_spec_sha256(spec):
        return "spec_sha256 does not match the current rule_spec"
    try:
        derived = compute_ir_sha256(build_canonical_ir(spec.get("kind"), spec.get("params")))
    except ValueError as exc:
        return f"rule_spec cannot be compiled to IR: {exc}"
    if derived != rule.get("ir_sha256"):
        return "ir_sha256 does not derive from the current rule_spec"
    return None


def build_canonical_ir(kind: str, params: Mapping[str, Any]) -> Dict[str, Any]:
    """Construct canonical pure-data declarative IR object validated for `kind`."""
    if not isinstance(kind, str) or kind not in DECLARATIVE_RULE_KINDS:
        raise ValueError(
            f"Unsupported declarative IR kind {kind!r}; expected one of {sorted(DECLARATIVE_RULE_KINDS)}"
        )
    if not isinstance(params, Mapping):
        raise ValueError("rule_spec.params must be a JSON object")

    norm_params: Dict[str, Any]
    if kind == "forbid_path":
        raw_paths = params.get("paths")
        if not isinstance(raw_paths, list) or not raw_paths or not all(isinstance(x, str) and x.strip() for x in raw_paths):
            raise ValueError("forbid_path requires non-empty string array params.paths")
        norm_params = {"paths": [_strip_dot_slash_prefix(p) for p in raw_paths]}
        if "operations" in params and params["operations"] is not None:
            ops = params["operations"]
            if not isinstance(ops, list) or not ops or not all(x in ("write", "delete") for x in ops):
                raise ValueError("forbid_path params.operations must be a non-empty subset of ['write', 'delete']")
            norm_params["operations"] = sorted(set(ops))
    elif kind == "forbid_command_pattern":
        raw_pats = params.get("patterns")
        if not isinstance(raw_pats, list) or not raw_pats or not all(isinstance(x, str) and x.strip() for x in raw_pats):
            raise ValueError("forbid_command_pattern requires non-empty string array params.patterns")
        for p in raw_pats:
            _compile_ir_regex(p)
        norm_params = {"patterns": [str(p) for p in raw_pats]}
    elif kind == "require_file_exists":
        raw_paths = params.get("paths")
        if not isinstance(raw_paths, list) or not raw_paths or not all(isinstance(x, str) and x.strip() for x in raw_paths):
            raise ValueError("require_file_exists requires non-empty string array params.paths")
        norm_params = {"paths": [_strip_dot_slash_prefix(p) for p in raw_paths]}
    elif kind == "max_file_bytes":
        max_b = params.get("max_bytes")
        if isinstance(max_b, bool) or not isinstance(max_b, int) or max_b < 1:
            raise ValueError("max_file_bytes requires integer params.max_bytes >= 1")
        raw_paths = params.get("paths", ["AGENTS.md"])
        if not isinstance(raw_paths, list) or not all(isinstance(x, str) and x.strip() for x in raw_paths):
            raise ValueError("max_file_bytes params.paths must be a list of non-empty strings")
        norm_params = {
            "max_bytes": int(max_b),
            "paths": [_strip_dot_slash_prefix(p) for p in raw_paths] or ["AGENTS.md"],
        }
    elif kind == "forbid_regex_in_files":
        raw_pats = params.get("patterns")
        if not isinstance(raw_pats, list) or not raw_pats or not all(isinstance(x, str) and x.strip() for x in raw_pats):
            raise ValueError("forbid_regex_in_files requires non-empty string array params.patterns")
        for p in raw_pats:
            _compile_ir_regex(p)
        include_globs = params.get("include_globs", ["**/*"])
        if not isinstance(include_globs, list) or not include_globs or not all(isinstance(x, str) and x.strip() for x in include_globs):
            raise ValueError("forbid_regex_in_files params.include_globs must be a non-empty string array")
        norm_params = {
            "patterns": [str(p) for p in raw_pats],
            "include_globs": [str(g).strip() for g in include_globs],
        }
    elif kind == "require_json_keys":
        req_keys = params.get("required_keys")
        if not isinstance(req_keys, list) or not req_keys or not all(isinstance(x, str) and x.strip() for x in req_keys):
            raise ValueError("require_json_keys requires non-empty string array params.required_keys")
        raw_file = params.get("file", "config.json")
        if not isinstance(raw_file, str) or not raw_file.strip():
            raise ValueError("require_json_keys params.file must be a non-empty string")
        norm_params = {
            "file": _strip_dot_slash_prefix(raw_file),
            "required_keys": [k.strip() for k in req_keys],
        }
    else:
        raise ValueError(f"Unsupported declarative IR kind {kind!r}")

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": kind,
        "params": norm_params,
    }


def _load_redline_crypto() -> ModuleType:
    alias = "vesper_redline_crypto"
    if alias in sys.modules:
        return sys.modules[alias]
    cp_path = Path(__file__).resolve().parents[1] / "03_guards" / "_redline_crypto.py"
    spec = importlib.util.spec_from_file_location(alias, str(cp_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load _redline_crypto from {cp_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_heal_arbiter() -> ModuleType:
    alias = "vesper_heal_arbiter"
    if alias in sys.modules:
        return sys.modules[alias]
    ha_path = Path(__file__).resolve().parents[1] / "03_guards" / "heal_arbiter.py"
    spec = importlib.util.spec_from_file_location(alias, str(ha_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load heal_arbiter from {ha_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_mutation_tester() -> ModuleType:
    alias = "vesper_mutation_tester"
    if alias in sys.modules:
        return sys.modules[alias]
    mt_path = Path(__file__).resolve().parent / "mutation_tester.py"
    spec = importlib.util.spec_from_file_location(alias, str(mt_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load mutation_tester from {mt_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_rule_lexicon() -> ModuleType:
    alias = "vesper_rule_lexicon"
    if alias in sys.modules:
        return sys.modules[alias]
    lx_path = Path(__file__).resolve().parent / "_rule_lexicon.py"
    spec = importlib.util.spec_from_file_location(alias, str(lx_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load _rule_lexicon from {lx_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


_EXPECTED_RULES_ORDER = "compile -> write files -> register ledger -> gate"
_RECOMMENDED_APPLY_FIX = "vesper rules apply --spec <spec.json> --repo <dir> --ledger <file>"


def _missing_artifact_diagnostic(
    *,
    stage: str,
    repo_root: Path,
    raw_rel: Any,
    base_detail: str,
) -> Dict[str, str]:
    resolved_str = (
        str((repo_root / str(raw_rel).strip()).resolve())
        if isinstance(raw_rel, str) and raw_rel.strip() and not Path(raw_rel.strip()).is_absolute()
        else str(raw_rel)
    )
    detail = (
        f"[stage={stage}] {base_detail} (resolved_path={resolved_str}). "
        f"Expected order: {_EXPECTED_RULES_ORDER}. "
        f"Recommended one-command fix: {_RECOMMENDED_APPLY_FIX}"
    )
    return {
        "stage": stage,
        "resolved_path": resolved_str,
        "expected_order": _EXPECTED_RULES_ORDER,
        "recommended_fix": _RECOMMENDED_APPLY_FIX,
        "detail": detail,
    }


def compute_line_slice_sha256(
    file_path: Union[str, Path],
    line_start: int,
    line_end: int,
) -> str:
    """Compute deterministic UTF-8 LF-normalized SHA-256 of inclusive 1-based line range."""
    if isinstance(line_start, bool) or not isinstance(line_start, int) or line_start < 1:
        raise ValueError(f"line_start must be an integer >= 1, got {line_start!r}")
    if isinstance(line_end, bool) or not isinstance(line_end, int) or line_end < line_start:
        raise ValueError(f"line_end must be an integer >= line_start ({line_start}), got {line_end!r}")

    p = Path(file_path)
    raw_text = p.read_bytes().decode("utf-8")
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines()
    if line_end > len(lines):
        raise ValueError(
            f"Line range [{line_start}..{line_end}] exceeds file length ({len(lines)} lines) in {p}"
        )
    selected = "\n".join(lines[line_start - 1 : line_end])
    return hashlib.sha256(selected.encode("utf-8")).hexdigest()


def compute_file_sha256(file_path: Union[str, Path]) -> str:
    """Compute deterministic lowercase 64-hex SHA-256 of exact file bytes."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_repo_file(
    repo_root: Path,
    raw_rel: Any,
) -> Tuple[Optional[Path], Optional[str], Optional[str]]:
    """Validate and resolve a repo-relative POSIX file strictly inside `repo_root` without symlinks.

    Returns `(resolved_path, error_code, error_detail)`.
    """
    if not isinstance(raw_rel, str) or not raw_rel.strip() or "\x00" in raw_rel:
        return None, "SCHEMA_VALIDATION_ERROR", f"Invalid repo-relative path: {raw_rel!r}"

    rel = raw_rel.strip()
    if "\\" in rel or rel.startswith("/") or Path(rel).is_absolute():
        return None, "PATH_TRAVERSAL_OR_SYMLINK", f"Path must be repo-relative POSIX without leading slash: {raw_rel!r}"

    posix = PurePosixPath(rel)
    parts = posix.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None, "PATH_TRAVERSAL_OR_SYMLINK", f"Path contains disallowed traversal segment: {raw_rel!r}"
    if ":" in parts[0]:
        return None, "PATH_TRAVERSAL_OR_SYMLINK", f"Path contains disallowed drive prefix: {raw_rel!r}"

    repo_resolved = repo_root.resolve()
    cur = repo_resolved
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            lst = os.lstat(cur)
        except FileNotFoundError:
            return None, "MISSING_FILE", f"Referenced file does not exist: {rel!r}"
        except OSError as exc:
            return None, "MISSING_FILE", f"Referenced path unreadable ({exc}): {rel!r}"

        if stat.S_ISLNK(lst.st_mode):
            return None, "PATH_TRAVERSAL_OR_SYMLINK", f"Symlink component rejected inside repo: {rel!r}"
        if idx < len(parts) - 1:
            if not stat.S_ISDIR(lst.st_mode):
                return None, "MISSING_FILE", f"Parent path is not a directory: {rel!r}"
        else:
            if not stat.S_ISREG(lst.st_mode):
                return None, "PATH_TRAVERSAL_OR_SYMLINK", f"Target path must be a regular file: {rel!r}"

    resolved = cur.resolve()
    try:
        resolved.relative_to(repo_resolved)
    except ValueError:
        return None, "PATH_TRAVERSAL_OR_SYMLINK", f"Path escapes repository root: {rel!r}"

    return resolved, None, None


def _clean_single_line(text: str, max_len: int = 160) -> str:
    cleaned = _LINE_SEP_RE.sub(" ", str(text))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned


def _build_morning_digest(
    *,
    verification: Mapping[str, Any],
    arbitration_results: Sequence[Mapping[str, Any]],
    mutation_results: Sequence[Mapping[str, Any]] = (),
    now: Optional[float] = None,
) -> Dict[str, Any]:
    ts = float(time.time() if now is None else now)
    total = int(verification.get("total_rules", 0))
    clean = int(verification.get("clean_rules", 0))
    codifiable = int(verification.get("codifiable_rules", 0))
    prose_only = int(verification.get("prose_only_rules", 0))
    drifted = int(verification.get("drifted_rules", 0))

    gated = len(arbitration_results)
    adopted = sum(1 for item in arbitration_results if item.get("verdict") == "ADOPTED")
    rejected = sum(1 for item in arbitration_results if item.get("verdict") == "REJECTED")
    dropped = sum(1 for item in arbitration_results if item.get("verdict") == "DROPPED")

    mut_total = len(mutation_results)
    mut_passed = sum(1 for item in mutation_results if item.get("ok"))
    mut_failed = mut_total - mut_passed

    line1 = _clean_single_line(
        f"1. Rule Ledger: {clean}/{total} clean ({codifiable} codifiable, {prose_only} prose-only); "
        f"findings {adopted}/{gated} ADOPTED; mutation {mut_passed}/{mut_total} PASS"
    )
    line2 = _clean_single_line(
        f"2. Drift & Tamper Gate: {drifted} drifted/invalid rules, {rejected} rejected, {dropped} dropped, "
        f"{mut_failed} mutation failed (test_paths locked as immutable_paths)"
    )

    findings = verification.get("findings") or []
    if not verification.get("ok"):
        first_f = findings[0] if findings else {"rule_id": "ledger", "code": "LEDGER_INVALID"}
        line3 = _clean_single_line(
            f"3. Action ({DEFAULT_DIGEST_ACTION}): Blocked by [{first_f.get('rule_id')}] "
            f"{first_f.get('code')}; fix drift before human review"
        )
    elif mut_failed > 0:
        first_m = next(
            (item for item in mutation_results if not item.get("ok")),
            {"rule_id": "unknown", "status": "MUTATION_SCORE_TOO_LOW"},
        )
        line3 = _clean_single_line(
            f"3. Action ({DEFAULT_DIGEST_ACTION}): [{first_m.get('rule_id')}] "
            f"mutation gate {first_m.get('status')}; remain on HOLD"
        )
    elif rejected > 0 or dropped > 0:
        first_bad = next(
            (item for item in arbitration_results if item.get("verdict") != "ADOPTED"),
            {"rule_id": "unknown", "reason": "gate_failed"},
        )
        line3 = _clean_single_line(
            f"3. Action ({DEFAULT_DIGEST_ACTION}): [{first_bad.get('rule_id')}] "
            f"{first_bad.get('verdict')} ({first_bad.get('reason')}); remain on HOLD"
        )
    else:
        line3 = _clean_single_line(
            f"3. Action ({DEFAULT_DIGEST_ACTION}): All verified rules clean; remain on HOLD pending human sign-off"
        )

    lines = [line1, line2, line3]
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "default_action": DEFAULT_DIGEST_ACTION,
        "lines": lines,
        "markdown": "\n".join(lines),
        "metrics": {
            "total_rules": total,
            "clean_rules": clean,
            "codifiable_rules": codifiable,
            "prose_only_rules": prose_only,
            "drifted_rules": drifted,
            "gated_findings": gated,
            "adopted_findings": adopted,
            "rejected_findings": rejected,
            "dropped_findings": dropped,
            "mutation_checked": mut_total,
            "mutation_passed": mut_passed,
            "mutation_failed": mut_failed,
        },
    }


def _load_ledger_json(ledger_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        lst = os.lstat(ledger_path)
    except OSError:
        return None, f"Ledger file is missing or unreadable: {ledger_path}"
    if stat.S_ISLNK(lst.st_mode):
        return None, f"Ledger file must not be a symlink: {ledger_path}"
    if not stat.S_ISREG(lst.st_mode):
        return None, f"Ledger file must be a regular file: {ledger_path}"
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(ledger_path), open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, f"Ledger file must be a regular file: {ledger_path}"
            chunks: List[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        finally:
            os.close(fd)
        data = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Invalid ledger JSON: {exc}"
    if not isinstance(data, dict):
        return None, "Ledger root must be a JSON object"
    return data, None


def _lexical_abs_path(raw_path: Union[str, Path]) -> Path:
    """Return an absolute Path without dereferencing symlinks at the leaf."""
    return Path(raw_path).expanduser().absolute()


def verify_ledger(
    ledger_path: Union[str, Path],
    repo_dir: Union[str, Path],
) -> Dict[str, Any]:
    """Strictly validate the rule ledger, check containment, and detect source/validator drift."""
    verification, _, _ = _read_verified_ledger(ledger_path, repo_dir)
    return verification


def _read_verified_ledger(
    ledger_path: Union[str, Path],
    repo_dir: Union[str, Path],
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]], Path]:
    lp = _lexical_abs_path(ledger_path)
    repo_root = Path(repo_dir).expanduser().resolve()

    def _fail_root(code: str, detail: str) -> Tuple[Dict[str, Any], None, Path]:
        verification = {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "ledger_path": str(lp),
            "repo_dir": str(repo_root),
            "total_rules": 0,
            "codifiable_rules": 0,
            "prose_only_rules": 0,
            "clean_rules": 0,
            "drifted_rules": 0,
            "findings": [{"rule_id": "<ledger>", "code": code, "detail": detail, "path": str(lp)}],
            "non_codifiable_report": [],
        }
        return verification, None, repo_root

    if not repo_root.is_dir():
        return _fail_root("REPO_DIR_INVALID", f"Repository directory does not exist: {repo_root}")

    data, load_err = _load_ledger_json(lp)
    if load_err is not None or data is None:
        return _fail_root("LEDGER_INVALID", load_err or "Unable to load ledger")

    unknown_root = set(data.keys()) - _LEDGER_ALLOWED_KEYS
    if unknown_root:
        return _fail_root("SCHEMA_VALIDATION_ERROR", f"Unknown root keys: {sorted(unknown_root)}")
    if data.get("schema_version") != SCHEMA_VERSION:
        return _fail_root(
            "SCHEMA_VALIDATION_ERROR",
            f"schema_version must be {SCHEMA_VERSION!r}, got {data.get('schema_version')!r}",
        )
    rules = data.get("rules")
    if not isinstance(rules, list):
        return _fail_root("SCHEMA_VALIDATION_ERROR", "Field 'rules' must be a JSON array")

    findings: List[Dict[str, Any]] = []
    non_codifiable_report: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    total_rules = len(rules)
    codifiable_rules = 0
    prose_only_rules = 0
    clean_rules = 0
    drifted_rules = 0

    for idx, rule in enumerate(rules):
        rule_findings: List[Dict[str, Any]] = []
        if not isinstance(rule, dict):
            findings.append(
                {
                    "rule_id": f"<index:{idx}>",
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": "Rule entry must be a JSON object",
                    "path": str(lp),
                }
            )
            drifted_rules += 1
            continue

        raw_id = rule.get("rule_id")
        rule_id_label = raw_id if isinstance(raw_id, str) and raw_id.strip() else f"<index:{idx}>"

        unknown_keys = set(rule.keys()) - _RULE_ALLOWED_KEYS
        if unknown_keys:
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": f"Unknown rule keys: {sorted(unknown_keys)}",
                    "path": str(lp),
                }
            )

        if not isinstance(raw_id, str) or not _RULE_ID_RE.fullmatch(raw_id):
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": f"Invalid rule_id {raw_id!r}; must match ^[A-Za-z0-9._-]+$",
                    "path": str(lp),
                }
            )
        else:
            if raw_id in seen_ids:
                rule_findings.append(
                    {
                        "rule_id": raw_id,
                        "code": "DUPLICATE_RULE_ID",
                        "detail": f"Duplicate rule_id {raw_id!r} in ledger",
                        "path": str(lp),
                    }
                )
            else:
                seen_ids.add(raw_id)

        title = rule.get("title")
        if not isinstance(title, str) or not title.strip():
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": "Field 'title' must be a non-empty string",
                    "path": str(lp),
                }
            )

        origin_val = rule.get("origin")
        source_mode_val = rule.get("source_mode")
        if origin_val is not None and origin_val not in _VALID_SOURCE_MODES:
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": f"Field 'origin' must be one of {sorted(_VALID_SOURCE_MODES)}, got {origin_val!r}",
                    "path": str(lp),
                }
            )
        if source_mode_val is not None and source_mode_val not in _VALID_SOURCE_MODES:
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": f"Field 'source_mode' must be one of {sorted(_VALID_SOURCE_MODES)}, got {source_mode_val!r}",
                    "path": str(lp),
                }
            )
        is_pure_spec = (
            origin_val == "pure_spec"
            or source_mode_val == "pure_spec"
            or ("source_file" in rule and rule["source_file"] is None)
        )

        line_start = rule.get("line_start")
        line_end = rule.get("line_end")
        src_sha = rule.get("source_sha256")
        source_file_raw = rule.get("source_file")

        if is_pure_spec:
            valid_lines = True
            valid_src_sha = True
            if source_file_raw is not None:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'source_file' must be null in pure_spec mode",
                        "path": str(lp),
                    }
                )
        else:
            valid_lines = (
                not isinstance(line_start, bool)
                and isinstance(line_start, int)
                and line_start >= 1
                and not isinstance(line_end, bool)
                and isinstance(line_end, int)
                and line_end >= line_start
            )
            if not valid_lines:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": f"Invalid line range line_start={line_start!r}, line_end={line_end!r}",
                        "path": str(source_file_raw or ""),
                    }
                )

            valid_src_sha = isinstance(src_sha, str) and bool(_HEX64_RE.fullmatch(src_sha))
            if not valid_src_sha:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'source_sha256' must be 64 lowercase hex characters",
                        "path": str(source_file_raw or ""),
                    }
                )

        codifiable = rule.get("codifiable")
        if not isinstance(codifiable, bool):
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": "Field 'codifiable' must be a boolean",
                    "path": str(lp),
                }
            )

        # Resolve and verify source_file + source_sha256 (skipped in sourceless pure_spec mode)
        if not is_pure_spec:
            src_resolved, src_err_code, src_err_detail = _resolve_repo_file(repo_root, source_file_raw)
            if src_err_code is not None or src_resolved is None:
                mapped_code = "MISSING_SOURCE_FILE" if src_err_code == "MISSING_FILE" else (src_err_code or "MISSING_SOURCE_FILE")
                detail_msg = src_err_detail or "Source file invalid or missing"
                if mapped_code == "MISSING_SOURCE_FILE":
                    detail_msg = f"{detail_msg}. Pass --source-file <path> or --no-source (pure-spec mode)."
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": mapped_code,
                        "detail": detail_msg,
                        "path": str(source_file_raw),
                    }
                )
            elif valid_lines and valid_src_sha:
                try:
                    actual_slice_sha = compute_line_slice_sha256(src_resolved, line_start, line_end)
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "SOURCE_LINE_DRIFT",
                            "detail": f"Unable to hash source slice [{line_start}..{line_end}]: {exc}",
                            "path": str(source_file_raw),
                        }
                    )
                else:
                    if actual_slice_sha != src_sha:
                        rule_findings.append(
                            {
                                "rule_id": rule_id_label,
                                "code": "SOURCE_LINE_DRIFT",
                                "detail": (
                                    f"Source slice {source_file_raw}:{line_start}-{line_end} drifted "
                                    f"(expected={src_sha}, actual={actual_slice_sha})"
                                ),
                                "path": str(source_file_raw),
                            }
                        )

        # Verify canonical pure-data IR & ir_sha256 whenever present
        if "ir" in rule or "ir_sha256" in rule:
            ir_obj = rule.get("ir")
            ir_sha_rec = rule.get("ir_sha256")
            if not isinstance(ir_obj, dict) or ir_obj.get("schema_version") != SCHEMA_VERSION:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "IR_INTEGRITY_DRIFT",
                        "detail": "Field 'ir' must be a valid canonical IR object with schema_version '1.0'",
                        "path": str(lp),
                    }
                )
            elif not isinstance(ir_sha_rec, str) or not _HEX64_RE.fullmatch(ir_sha_rec):
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "IR_INTEGRITY_DRIFT",
                        "detail": "Field 'ir_sha256' must be 64 lowercase hex characters when IR is present",
                        "path": str(lp),
                    }
                )
            else:
                try:
                    build_canonical_ir(ir_obj.get("kind"), ir_obj.get("params"))
                except ValueError as exc:
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "IR_INTEGRITY_DRIFT",
                            "detail": f"Invalid canonical IR: {exc}",
                            "path": str(lp),
                        }
                    )
                else:
                    actual_ir_sha = compute_ir_sha256(ir_obj)
                    if actual_ir_sha != ir_sha_rec:
                        rule_findings.append(
                            {
                                "rule_id": rule_id_label,
                                "code": "IR_INTEGRITY_DRIFT",
                                "detail": f"IR SHA-256 mismatch (expected={ir_sha_rec}, actual={actual_ir_sha})",
                                "path": str(lp),
                            }
                        )
                    elif isinstance(rule.get("rule_spec"), dict):
                        binding_err = _spec_binding_error(rule)
                        if binding_err is not None:
                            rule_findings.append(
                                {
                                    "rule_id": rule_id_label,
                                    "code": "SPEC_INTEGRITY_DRIFT",
                                    "detail": binding_err,
                                    "path": str(lp),
                                }
                            )

        # Validate optional fields strictly whenever present, regardless of `codifiable`.
        if "non_codifiable_reason" in rule:
            raw_ncr = rule["non_codifiable_reason"]
            if not isinstance(raw_ncr, str) or not raw_ncr.strip():
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'non_codifiable_reason' must be a non-empty string when present",
                        "path": str(source_file_raw),
                    }
                )

        if "status" in rule:
            raw_st = rule["status"]
            if not isinstance(raw_st, str) or raw_st not in _VALID_STATUSES:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": f"Field 'status' must be one of {sorted(_VALID_STATUSES)}, got {raw_st!r}",
                        "path": str(lp),
                    }
                )

        if "validator_sha256" in rule:
            raw_vsha = rule["validator_sha256"]
            if not isinstance(raw_vsha, str) or not _HEX64_RE.fullmatch(raw_vsha):
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'validator_sha256' must be 64 lowercase hex characters",
                        "path": str(rule.get("validator_path", "")),
                    }
                )

        if "validator_path" in rule:
            val_path_raw = rule["validator_path"]
            val_resolved, val_err_code, val_err_detail = _resolve_repo_file(repo_root, val_path_raw)
            if val_err_code is not None or val_resolved is None:
                mapped_val_code = (
                    "MISSING_VALIDATOR_PATH"
                    if val_err_code == "MISSING_FILE"
                    else (val_err_code or "MISSING_VALIDATOR_PATH")
                )
                finding_entry: Dict[str, Any] = {
                    "rule_id": rule_id_label,
                    "code": mapped_val_code,
                    "detail": val_err_detail or "Validator file invalid or missing",
                    "path": str(val_path_raw),
                }
                if mapped_val_code == "MISSING_VALIDATOR_PATH":
                    diag = _missing_artifact_diagnostic(
                        stage="verify",
                        repo_root=repo_root,
                        raw_rel=val_path_raw,
                        base_detail=val_err_detail or "Validator file missing on disk",
                    )
                    finding_entry.update(diag)
                rule_findings.append(finding_entry)
            elif isinstance(rule.get("validator_sha256"), str) and _HEX64_RE.fullmatch(rule["validator_sha256"]):
                try:
                    actual_val_sha = compute_file_sha256(val_resolved)
                except OSError as exc:
                    detail = f"Unable to hash validator {val_path_raw!r}: {exc}"
                else:
                    detail = (
                        f"Validator {val_path_raw} drifted "
                        f"(expected={rule['validator_sha256']}, actual={actual_val_sha})"
                        if actual_val_sha != rule["validator_sha256"]
                        else None
                    )
                if detail is not None:
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "VALIDATOR_CODE_DRIFT",
                            "detail": detail,
                            "path": str(val_path_raw),
                        }
                    )

        if "test_paths" in rule:
            raw_tp_list = rule["test_paths"]
            if not isinstance(raw_tp_list, list) or not raw_tp_list:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'test_paths' must be a non-empty array of repo-relative paths",
                        "path": str(lp),
                    }
                )
            else:
                for tp in raw_tp_list:
                    tp_res, tp_err_code, tp_err_detail = _resolve_repo_file(repo_root, tp)
                    if tp_err_code is not None or tp_res is None:
                        mapped_tp = (
                            "MISSING_TEST_PATH"
                            if tp_err_code == "MISSING_FILE"
                            else (tp_err_code or "MISSING_TEST_PATH")
                        )
                        tp_finding: Dict[str, Any] = {
                            "rule_id": rule_id_label,
                            "code": mapped_tp,
                            "detail": tp_err_detail or "Test file invalid or missing",
                            "path": str(tp),
                        }
                        if mapped_tp == "MISSING_TEST_PATH":
                            diag = _missing_artifact_diagnostic(
                                stage="verify",
                                repo_root=repo_root,
                                raw_rel=tp,
                                base_detail=tp_err_detail or "Test file missing on disk",
                            )
                            tp_finding.update(diag)
                        rule_findings.append(tp_finding)

        if "finding_path" in rule:
            fp_raw = rule["finding_path"]
            fp_res, fp_err_code, fp_err_detail = _resolve_repo_file(repo_root, fp_raw)
            if fp_err_code is not None or fp_res is None:
                mapped_fp = (
                    "MISSING_FINDING_PATH"
                    if fp_err_code == "MISSING_FILE"
                    else (fp_err_code or "MISSING_FINDING_PATH")
                )
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": mapped_fp,
                        "detail": fp_err_detail or "Finding file invalid or missing",
                        "path": str(fp_raw),
                    }
                )

        if "rule_kind" in rule:
            rk = rule["rule_kind"]
            if not isinstance(rk, str) or rk not in _VALID_RULE_KINDS:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": f"Field 'rule_kind' must be one of {sorted(_VALID_RULE_KINDS)}, got {rk!r}",
                        "path": str(lp),
                    }
                )
            elif codifiable is True and rk == "judgment":
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'rule_kind' cannot be 'judgment' when codifiable is true",
                        "path": str(lp),
                    }
                )

        if "min_mutation_score" in rule:
            mms = rule["min_mutation_score"]
            if isinstance(mms, bool) or not isinstance(mms, (int, float)) or not (0.0 < float(mms) <= 1.0):
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": f"Field 'min_mutation_score' must be a number in (0, 1.0], got {mms!r}",
                        "path": str(lp),
                    }
                )

        if "protected_judgment" in rule:
            if not isinstance(rule["protected_judgment"], bool):
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'protected_judgment' must be a boolean",
                        "path": str(lp),
                    }
                )

        if "rule_spec" in rule:
            rs = rule["rule_spec"]
            if not isinstance(rs, dict):
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'rule_spec' must be a JSON object",
                        "path": str(lp),
                    }
                )
            else:
                unknown_spec = set(rs.keys()) - _SPEC_ALLOWED_KEYS
                if unknown_spec:
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "SCHEMA_VALIDATION_ERROR",
                            "detail": f"Unknown rule_spec keys: {sorted(unknown_spec)}",
                            "path": str(lp),
                        }
                    )
                if not isinstance(rs.get("kind"), str) or rs["kind"] not in _ALL_SPEC_KINDS:
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "SCHEMA_VALIDATION_ERROR",
                            "detail": f"rule_spec.kind must be one of {sorted(_ALL_SPEC_KINDS)}",
                            "path": str(lp),
                        }
                    )
                if not isinstance(rs.get("params"), dict):
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "SCHEMA_VALIDATION_ERROR",
                            "detail": "rule_spec.params must be a JSON object",
                            "path": str(lp),
                        }
                    )
                if "examples" in rs:
                    ex = rs["examples"]
                    if not isinstance(ex, dict) or (set(ex.keys()) - _EXAMPLES_ALLOWED_KEYS):
                        rule_findings.append(
                            {
                                "rule_id": rule_id_label,
                                "code": "SCHEMA_VALIDATION_ERROR",
                                "detail": "rule_spec.examples must be an object with optional 'valid'/'invalid' arrays",
                                "path": str(lp),
                            }
                        )
                    else:
                        for ex_k in ("valid", "invalid"):
                            if ex_k in ex and not isinstance(ex[ex_k], list):
                                rule_findings.append(
                                    {
                                        "rule_id": rule_id_label,
                                        "code": "SCHEMA_VALIDATION_ERROR",
                                        "detail": f"rule_spec.examples.{ex_k} must be an array",
                                        "path": str(lp),
                                    }
                                )

        if codifiable is False:
            prose_only_rules += 1
            if "non_codifiable_reason" not in rule:
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": "SCHEMA_VALIDATION_ERROR",
                        "detail": "Field 'non_codifiable_reason' is required when codifiable is false",
                        "path": str(source_file_raw),
                    }
                )
            elif isinstance(rule["non_codifiable_reason"], str) and rule["non_codifiable_reason"].strip():
                non_codifiable_report.append(
                    {
                        "rule_id": rule_id_label,
                        "title": str(title).strip() if isinstance(title, str) else "",
                        "source_file": str(source_file_raw),
                        "line_start": line_start,
                        "line_end": line_end,
                        "non_codifiable_reason": rule["non_codifiable_reason"].strip(),
                    }
                )
        elif codifiable is True:
            codifiable_rules += 1
            for req_key in ("validator_path", "validator_sha256", "test_paths", "status"):
                if req_key not in rule:
                    rule_findings.append(
                        {
                            "rule_id": rule_id_label,
                            "code": "SCHEMA_VALIDATION_ERROR",
                            "detail": f"Field {req_key!r} is required when codifiable is true",
                            "path": str(lp),
                        }
                    )

        if rule_findings:
            drifted_rules += 1
            findings.extend(rule_findings)
        else:
            clean_rules += 1

    verification = {
        "schema_version": SCHEMA_VERSION,
        "ok": len(findings) == 0,
        "ledger_path": str(lp),
        "repo_dir": str(repo_root),
        "total_rules": total_rules,
        "codifiable_rules": codifiable_rules,
        "prose_only_rules": prose_only_rules,
        "clean_rules": clean_rules,
        "drifted_rules": drifted_rules,
        "findings": findings,
        "non_codifiable_report": non_codifiable_report,
    }
    return verification, data, repo_root


def _validator_matches_spec(rule: Mapping[str, Any], repo_root: Path) -> bool:
    """True iff the on-disk validator is byte-identical to the deterministic render of `rule_spec`."""
    val_rel = str(rule["validator_path"]).strip()
    spec = rule["rule_spec"]
    try:
        expected, _ = _render_compiled_artifacts(
            spec["kind"], spec["params"], spec.get("examples") or {}, rule_id=str(rule["rule_id"]), validator_rel=val_rel
        )
        return (repo_root / val_rel).read_bytes() == expected.encode("utf-8")
    except (KeyError, OSError, TypeError, ValueError, re.error):
        return False


def gate_ledger(
    ledger_path: Union[str, Path],
    repo_dir: Union[str, Path],
    *,
    base_ref: str = "HEAD",
    sandbox_no_net: Optional[bool] = None,
    sandbox_fallback_policy: str = "auto",
    unattended: Optional[bool] = None,
    runner_adapter: Optional[Any] = None,
    run_mutation: bool = True,
    min_mutation_score: float = 0.80,
    mutation_timeout_sec: float = 15.0,
    receipt_out: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Read-only ledger verification + AST mutation + arbitration gate emitting bound `gate_receipt`s.

    NEVER mutates rule `status` (`pending -> verified`); explicit operator approval via
    `vesper rules promote` is required to activate runtime G8 enforcement.
    """
    if receipt_out is not None and _lexical_abs_path(receipt_out).resolve() == _lexical_abs_path(ledger_path).resolve():
        raise ValueError("Refusing to write gate receipt over the rule ledger")
    verification, data, repo_root = _read_verified_ledger(ledger_path, repo_dir)
    if not verification["ok"] or data is None:
        digest = _build_morning_digest(verification=verification, arbitration_results=[], mutation_results=[])
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "reason": "LEDGER_VERIFICATION_FAILED",
            "default_action": DEFAULT_DIGEST_ACTION,
            "verification": verification,
            "arbitration_results": [],
            "mutation_results": [],
            "gate_receipt": None,
            "gate_receipts": {},
            "next_step": None,
            "digest": digest,
        }

    ha_mod: Optional[ModuleType] = None
    mt_mod: Optional[ModuleType] = _load_mutation_tester() if run_mutation else None

    arbitration_results: List[Dict[str, Any]] = []
    mutation_results: List[Dict[str, Any]] = []
    all_adopted = True
    all_mutation_passed = True

    for rule in data.get("rules", []):
        if not rule.get("codifiable"):
            continue
        rule_id = str(rule["rule_id"])
        enforced_immutable = [str(tp).strip() for tp in rule["test_paths"]]

        # Compiled (IR-carrying) rules: never execute validator bytes that differ from the deterministic render.
        if "ir" in rule and isinstance(rule.get("rule_spec"), dict) and not _validator_matches_spec(rule, repo_root):
            all_mutation_passed = False
            mutation_results.append(
                {
                    "schema_version": SCHEMA_VERSION,
                    "rule_id": rule_id,
                    "ok": False,
                    "status": "VALIDATOR_SPEC_MISMATCH",
                    "validator_path": str(rule["validator_path"]).strip(),
                    "test_paths": enforced_immutable,
                    "total_mutants": 0,
                    "killed": 0,
                    "survived": 0,
                    "timed_out": 0,
                    "mutation_score": 0.0,
                    "min_score": float(rule.get("min_mutation_score", min_mutation_score)),
                    "survivors": [],
                    "hollow_reasons": ["Validator on disk is not the deterministic render of rule_spec; not executed."],
                }
            )
            continue

        if run_mutation and mt_mod is not None:
            eff_min = float(rule.get("min_mutation_score", min_mutation_score))
            val_rel = str(rule["validator_path"]).strip()
            try:
                m_res = mt_mod.run_ast_mutation_test(
                    val_rel,
                    enforced_immutable,
                    repo_root,
                    min_score=eff_min,
                    timeout_sec=mutation_timeout_sec,
                )
            except Exception as exc:
                m_res = {
                    "schema_version": SCHEMA_VERSION,
                    "ok": False,
                    "status": "BASELINE_FAILED",
                    "validator_path": val_rel,
                    "test_paths": enforced_immutable,
                    "total_mutants": 0,
                    "killed": 0,
                    "survived": 0,
                    "timed_out": 0,
                    "mutation_score": 0.0,
                    "min_score": eff_min,
                    "survivors": [],
                    "hollow_reasons": [str(exc)],
                }
            m_entry = {"rule_id": rule_id, **m_res}
            mutation_results.append(m_entry)
            if not m_res.get("ok"):
                all_mutation_passed = False

        if "finding_path" not in rule:
            continue
        finding_rel = str(rule["finding_path"]).strip()
        if not finding_rel:
            continue

        if ha_mod is None:
            ha_mod = _load_heal_arbiter()

        finding_file, fp_err_code, fp_err_detail = _resolve_repo_file(repo_root, finding_rel)

        if fp_err_code is not None or finding_file is None:
            all_adopted = False
            arbitration_results.append(
                {
                    "rule_id": rule_id,
                    "finding_path": finding_rel,
                    "immutable_paths": enforced_immutable,
                    "verdict": "REJECTED",
                    "reason": f"invalid_finding_path: {fp_err_detail or fp_err_code}",
                    "decision": None,
                }
            )
            continue

        try:
            finding_payload = json.loads(finding_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            all_adopted = False
            arbitration_results.append(
                {
                    "rule_id": rule_id,
                    "finding_path": finding_rel,
                    "immutable_paths": enforced_immutable,
                    "verdict": "REJECTED",
                    "reason": f"invalid_finding_json: {exc}",
                    "decision": None,
                }
            )
            continue

        arbiter = ha_mod.HealArbiter(
            repo_dir=repo_root,
            sandbox_no_net=sandbox_no_net,
            runner_adapter=runner_adapter,
            sandbox_fallback_policy=sandbox_fallback_policy,
            unattended=unattended,
            immutable_file_paths=enforced_immutable,
        )
        decision = arbiter.evaluate(
            finding_payload,
            base_ref=base_ref,
            finding_base_dir=finding_file.parent,
        )
        if decision.verdict != "ADOPTED":
            all_adopted = False
        arbitration_results.append(
            {
                "rule_id": rule_id,
                "finding_path": finding_rel,
                "immutable_paths": enforced_immutable,
                "verdict": decision.verdict,
                "reason": decision.reason,
                "decision": decision.to_dict(),
            }
        )

    digest = _build_morning_digest(
        verification=verification,
        arbitration_results=arbitration_results,
        mutation_results=mutation_results,
    )
    overall_ok = bool(verification["ok"] and all_adopted and all_mutation_passed)
    if overall_ok:
        gate_reason = "ALL_GATES_PASSED"
    elif not all_mutation_passed and not all_adopted:
        gate_reason = "ARBITRATION_AND_MUTATION_FAILED"
    elif not all_mutation_passed:
        gate_reason = "MUTATION_GATE_FAILED"
    else:
        gate_reason = "ARBITRATION_REJECTED_OR_DROPPED"

    # Build bound read-only gate_receipt(s) (gate NEVER mutates pending -> verified)
    lp_abs = _lexical_abs_path(ledger_path)
    ledger_sha = compute_file_sha256(lp_abs)
    ts_iso = _utc_now_iso()
    mut_by_id = {str(m["rule_id"]): bool(m.get("ok")) for m in mutation_results}
    arb_by_id = {str(a["rule_id"]): (a.get("verdict") == "ADOPTED") for a in arbitration_results}

    gate_receipts: Dict[str, Dict[str, Any]] = {}
    for rule in data.get("rules", []):
        if not isinstance(rule, dict) or not rule.get("codifiable"):
            continue
        rid = str(rule["rule_id"])
        rule_mut_ok = mut_by_id.get(rid, True)
        rule_arb_ok = arb_by_id.get(rid, True)
        rule_verdict = "PASS" if (verification["ok"] and rule_mut_ok and rule_arb_ok) else "FAIL"
        if rule_verdict == "PASS" and not run_mutation:
            rule_verdict = "MUTATION_SKIPPED"  # smoke-check evidence only; never promotable
        spec_sha = rule.get("spec_sha256")
        if not isinstance(spec_sha, str) and isinstance(rule.get("rule_spec"), dict):
            spec_sha = compute_spec_sha256(rule["rule_spec"])
        ir_sha = rule.get("ir_sha256")
        if not isinstance(ir_sha, str) and isinstance(rule.get("ir"), dict):
            ir_sha = compute_ir_sha256(rule["ir"])
        rec_out_hint = str(receipt_out) if receipt_out is not None else f"<gate_receipt_{rid}.json>"
        receipt_body: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "ledger_path": str(lp_abs),
            "ledger_sha256": ledger_sha,
            "rule_id": rid,
            "spec_sha256": spec_sha,
            "ir_sha256": ir_sha,
            "validator_sha256": rule.get("validator_sha256"),
            "verdict": rule_verdict,
            "timestamp": ts_iso,
            "next_step": (
                f"vesper rules promote --ledger {lp_abs} --rule-id {rid} "
                f"--gate-receipt {rec_out_hint} --repo {repo_root}"
            ),
        }
        gate_receipts[rid] = receipt_body

    primary_receipt: Optional[Dict[str, Any]] = None
    if len(gate_receipts) == 1:
        primary_receipt = next(iter(gate_receipts.values()))
    elif gate_receipts:
        # Expose first pending (or first) codifiable rule receipt as primary shortcut
        first_pending = next(
            (
                gate_receipts[str(r["rule_id"])]
                for r in data.get("rules", [])
                if isinstance(r, dict) and r.get("codifiable") and r.get("status") == "pending" and str(r["rule_id"]) in gate_receipts
            ),
            None,
        )
        primary_receipt = first_pending or next(iter(gate_receipts.values()))

    written_receipt_path: Optional[str] = None
    if receipt_out is not None and primary_receipt is not None:
        r_out = _lexical_abs_path(receipt_out)
        if r_out.is_symlink():
            raise ValueError(f"Refusing to write gate receipt to symlink: {r_out}")
        payload_to_write = primary_receipt if len(gate_receipts) == 1 else {
            "schema_version": SCHEMA_VERSION,
            "ledger_path": str(lp_abs),
            "ledger_sha256": ledger_sha,
            "verdict": "PASS" if overall_ok else "FAIL",
            "timestamp": ts_iso,
            "receipts": gate_receipts,
        }
        _atomic_write_json_file(r_out, payload_to_write)
        written_receipt_path = str(r_out)

    next_step_hint = (
        primary_receipt["next_step"]
        if primary_receipt is not None
        else f"vesper rules promote --ledger {lp_abs} --rule-id <rule_id> --gate-receipt <receipt.json>"
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": overall_ok,
        "reason": gate_reason,
        "default_action": DEFAULT_DIGEST_ACTION,
        "verification": verification,
        "arbitration_results": arbitration_results,
        "mutation_results": mutation_results,
        "gate_receipt": primary_receipt,
        "gate_receipts": gate_receipts,
        "receipt_path": written_receipt_path,
        "next_step": next_step_hint,
        "digest": digest,
    }


# =============================================================================
# Deterministic Prompt-to-Code Scanner, Declarative Compiler & Savings Reporter
# =============================================================================

_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_LIST_ITEM_RE = re.compile(r"^(\s*)(?:[-*+]|\d+[.)])\s+(.*)$")
_BACKTICK_RE = re.compile(r"`([^`]+)`")

_JUDGMENT_SIGNAL_RE = re.compile(
    r"(?i)\b(?:tone|concise|conciseness|plain\s+language|style|taste|visual\s+taste|editorial|"
    r"strategy|strategic|anti-sycophancy|sycophancy|business\s+judgment|human\s+judgment|"
    r"architectural\s+judgment|friendly|polite|empathy|clear\s+and\s+direct|keep\s+summaries\s+short|"
    r"voice|persona|readability|storytelling|persuasive|thoughtful|nuance)\b"
)
_BYTE_LIMIT_RE = re.compile(
    r"(?i)(?:<=?|under|max(?:imum)?|at\s+most|ceiling|limit|budget|cap)[^\n]{0,30}?(\d+(?:,\d{3})*)\s*(bytes?|b\b|kb|kib|mb|mib)"
    r"|(\d+(?:,\d{3})*)\s*(bytes?|kb|kib|mb|mib)\s*(?:limit|ceiling|max(?:imum)?|budget|cap)"
)
_FORBID_VERB_RE = re.compile(
    r"(?i)\b(?:forbid|forbidden|never|do\s+not|don't|must\s+not|ban|banned|block|prohibit|disallow|avoid\s+running|no\s+bare)\b"
)
_CMD_SIGNAL_RE = re.compile(
    r"(?i)\b(?:rm\s+-rf|git\s+push|git\s+reset\s+--hard|curl\s+[^\n]*\|\s*(?:sh|bash)|sudo\b|chmod\s+-R|mkfs\b|dd\s+if=|shell\s+command|command\s+pattern|cli\s+flag)\b"
)
_PATH_SIGNAL_RE = re.compile(
    r"(?i)(?:\.env\b|\.ssh\b|id_rsa|id_ed25519|\*\.[A-Za-z0-9]+|[A-Za-z0-9_.-]+/[A-Za-z0-9_.*-]+|\b(?:read-only|lock\s+path|protected\s+path|do\s+not\s+(?:edit|touch|modify|read|write))\b)"
)
_JSON_KEY_SIGNAL_RE = re.compile(
    r"(?i)\b(?:json|schema|manifest|config)\b[^\n]{0,60}\b(?:key|keys|field|fields|property|properties)\b"
    r"|\b(?:require|must\s+(?:have|contain|include))\b[^\n]{0,40}\bjson\s+(?:key|keys|field|fields)\b"
)
_REQ_FILE_SIGNAL_RE = re.compile(
    r"(?i)\b(?:must\s+exist|require[sd]?\s+file|always\s+include\s+file|keep\s+[^\n]{0,30}\s+present|file\s+must\s+be\s+present)\b"
)
_REGEX_IN_FILE_SIGNAL_RE = re.compile(
    r"(?i)\b(?:must\s+not\s+contain|never\s+(?:contain|include|write|commit)|forbid[^\n]{0,30}\b(?:marker|token|regex|pattern|string|secret|cjk|todo)|no\s+(?:bare\s+)?todo|ban\s+[^\n]{0,30}\b(?:pattern|regex|string))\b"
)


def _extract_byte_limit(text: str) -> int:
    lex = _load_rule_lexicon()
    m = lex.BYTE_THRESHOLD_RE.search(text) or _BYTE_LIMIT_RE.search(text)
    if not m:
        return 4096
    num_str = m.group(1) or m.group(3)
    unit = (m.group(2) or m.group(4) or "b").lower()
    val = int(num_str.replace(",", ""))
    if unit in ("kb", "kib"):
        return val * 1024
    if unit in ("mb", "mib"):
        return val * 1024 * 1024
    return val


def _classify_prompt_clause(text: str) -> Tuple[str, bool, Optional[Dict[str, Any]], Optional[str], bool]:
    """Two-stage deterministic multilingual classifier returning `(rule_kind, codifiable, suggested_spec, non_codifiable_reason, protected_judgment)`."""
    lex = _load_rule_lexicon()
    anchors = lex.extract_hard_anchors(text)
    backticks = anchors["backticks"]
    literals = backticks + anchors["quoted"]
    prose = lex.without_inline_literals(text)
    has_subjective = lex.has_subjective_cue(prose) or bool(_JUDGMENT_SIGNAL_RE.search(prose))
    has_prohibition = lex.has_prohibition_cue(prose)
    has_mandatory = lex.has_mandatory_cue(prose) or has_prohibition
    has_anchor = lex.has_hard_anchor(anchors)

    # Two-stage gate: mechanical classification requires BOTH a mandatory/prohibition modal cue
    # AND a machine-checkable hard anchor. Subjective prose without an unambiguous hard contract
    # is always protected as judgment (`protected_judgment: True`).
    if has_mandatory and has_anchor:
        # 1. Explicit byte/size ceiling -> max_file_bytes
        if lex.BYTE_THRESHOLD_RE.search(prose) or (
            _BYTE_LIMIT_RE.search(prose)
            and any(w in prose.lower() for w in ("byte", "kb", "mb", "size", "budget", "ceiling", "limit"))
        ):
            limit = _extract_byte_limit(prose)
            if limit > 0:
                path_cands = [value for value in literals if "." in value or "/" in value]
                if not path_cands:
                    path_cands = [p for p in anchors["paths"] if "." in p or "/" in p]
                spec = {
                    "kind": "max_file_bytes",
                    "params": {"max_bytes": limit, "paths": path_cands or ["AGENTS.md"]},
                }
                return "mechanical", True, spec, None, False

        # 2. Required JSON keys -> require_json_keys
        if lex.JSON_KEY_SIGNAL_RE.search(prose) or _JSON_KEY_SIGNAL_RE.search(prose):
            file_cands = [value for value in literals if value.endswith(".json")]
            if not file_cands:
                file_cands = [p for p in anchors["paths"] if p.endswith(".json")]
            key_cands = [value for value in literals if not value.endswith(".json") and "/" not in value]
            spec = {
                "kind": "require_json_keys",
                "params": {
                    "file": file_cands[0] if file_cands else "config.json",
                    "required_keys": key_cands or ["schema_version"],
                },
            }
            return "mechanical", True, spec, None, False

        # 3. Required files -> require_file_exists
        if lex.REQ_FILE_SIGNAL_RE.search(text) or _REQ_FILE_SIGNAL_RE.search(text):
            file_cands = [bt for bt in backticks if " " not in bt]
            if not file_cands:
                file_cands = list(dict.fromkeys(anchors["paths"]))
            spec = {
                "kind": "require_file_exists",
                "params": {"paths": file_cands or ["README.md"]},
            }
            return "mechanical", True, spec, None, False

        # 4. Forbidden command patterns -> forbid_command_pattern
        if has_prohibition and (
            lex.CMD_SIGNAL_RE.search(text)
            or _CMD_SIGNAL_RE.search(text)
            or any(any(ch in bt for ch in (" ", "|")) for bt in backticks)
        ):
            cmd_cands = [
                bt
                for bt in backticks
                if any(ch in bt for ch in (" ", "-", "|")) or bt in ("sudo", "mkfs")
            ]
            if not cmd_cands:
                cm = lex.CMD_SIGNAL_RE.search(text) or _CMD_SIGNAL_RE.search(text)
                if cm:
                    cmd_cands = [re.escape(cm.group(0).strip())]
            if cmd_cands:
                spec = {
                    "kind": "forbid_command_pattern",
                    "params": {"patterns": cmd_cands},
                }
                return "mechanical", True, spec, None, False

        # 5. Forbidden regex/strings inside files -> forbid_regex_in_files
        if has_prohibition and (lex.REGEX_IN_FILE_SIGNAL_RE.search(text) or _REGEX_IN_FILE_SIGNAL_RE.search(text)):
            pat_cands = [bt for bt in backticks if "/" not in bt or bt.startswith("^")]
            if not pat_cands:
                if "todo" in text.lower():
                    pat_cands = [r"\bTODO\b"]
                elif "cjk" in text.lower():
                    pat_cands = [r"[\u4e00-\u9fff]"]
                else:
                    pat_cands = [r"FORBIDDEN_TOKEN"]
            spec = {
                "kind": "forbid_regex_in_files",
                "params": {"patterns": pat_cands, "include_globs": ["**/*"]},
            }
            return "mechanical", True, spec, None, False

        # 6. Forbidden paths / locked files -> forbid_path
        # For Chinese prose, enforce the strict formatting-free sub-clause triple gate:
        # (prohibition word) + (closed filesystem verb) + (valid path token) without style qualifiers.
        if lex.has_cjk(prose):
            zh_triple = lex.classify_zh_fs_prohibition(text)
            if zh_triple is not None:
                zh_paths, zh_ops = zh_triple
                spec = {
                    "kind": "forbid_path",
                    "params": {"paths": zh_paths, "operations": zh_ops},
                }
                return "mechanical", True, spec, None, False
        elif has_prohibition and (not has_subjective) and (
            _PATH_SIGNAL_RE.search(text)
            or any(("/" in bt or "." in bt or "*" in bt) and " " not in bt for bt in backticks)
            or bool(anchors["paths"])
        ):
            path_cands = [bt for bt in backticks if ("/" in bt or "." in bt or "*" in bt) and " " not in bt]
            if not path_cands:
                path_cands = list(dict.fromkeys(anchors["paths"]))
            spec = {
                "kind": "forbid_path",
                "params": {"paths": path_cands or [".env"]},
            }
            return "mechanical", True, spec, None, False

        # 7. Scoped output / write-directory constraint (e.g. must be written to `output/` only)
        if not has_subjective and (
            lex.WRITE_SCOPE_SIGNAL_RE.search(text)
            or any(bt.endswith("/") for bt in backticks)
        ):
            path_cands = [bt for bt in backticks if ("/" in bt or "." in bt) and " " not in bt]
            if not path_cands:
                path_cands = list(dict.fromkeys(anchors["paths"]))
            if path_cands:
                spec = {
                    "kind": "require_file_exists",
                    "params": {"paths": path_cands},
                }
                return "mechanical", True, spec, None, False

    # Default: subjective judgment / editorial prose (NEVER fake into brittle regex!)
    if has_subjective:
        reason = "Subjective tone, style, editorial, or strategic judgment requires human/LLM discretion and must not be reduced to brittle regex."
        return "judgment", False, None, reason, True
    reason = "Natural-language guidance without an unambiguous deterministic predicate; keep as prose or supply an explicit declarative rule_spec."
    return "judgment", False, None, reason, False


def scan_prompt_rules(
    prompt_file: Union[str, Path],
    repo_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Deterministically scan a Markdown prompt file and partition clauses into mechanical vs judgment rules."""
    raw_pf = Path(prompt_file)
    if repo_dir is not None:
        repo_root = Path(repo_dir).expanduser().resolve()
        lexical_root = _lexical_abs_path(repo_dir)
        try:
            if raw_pf.is_absolute():
                base = lexical_root if lexical_root in raw_pf.parents else repo_root
                raw_pf = raw_pf.relative_to(base)
        except ValueError as exc:
            raise ValueError(f"Prompt file must be inside repository: {prompt_file}") from exc
        display_file = raw_pf.as_posix()
        pf_abs, code, detail = _resolve_repo_file(repo_root, display_file)
        if code == "MISSING_FILE":
            raise FileNotFoundError(detail)
        if pf_abs is None:
            raise ValueError(detail)
    else:
        pf_abs = raw_pf.expanduser().resolve()
        display_file = raw_pf.as_posix()

    if not pf_abs.is_file():
        raise FileNotFoundError(f"Prompt file not found: {pf_abs}")

    raw_bytes = pf_abs.read_bytes()
    total_prompt_bytes = len(raw_bytes)
    text = raw_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.splitlines()
    lex = _load_rule_lexicon()

    clauses: List[Dict[str, Any]] = []
    fence = ""
    current_heading = ""
    i = 0
    n = len(lines)
    clause_num = 0

    def _emit_clause(start_idx: int, end_idx: int) -> None:
        nonlocal clause_num
        slice_lines = lines[start_idx : end_idx + 1]
        slice_text = "\n".join(slice_lines)
        cleaned = " ".join(s.strip() for s in slice_lines if s.strip())
        if len(cleaned) < 4:
            return
        clause_num += 1
        rule_kind, codifiable, suggested_spec, nc_reason, protected_judgment = _classify_prompt_clause(cleaned)
        slice_bytes = slice_text.encode("utf-8")
        entry: Dict[str, Any] = {
            "clause_id": f"CLAUSE-{clause_num:03d}",
            "heading": current_heading,
            "rule_kind": rule_kind,
            "codifiable": codifiable,
            "protected_judgment": protected_judgment,
            "line_start": start_idx + 1,
            "line_end": end_idx + 1,
            "byte_size": len(slice_bytes),
            "source_sha256": hashlib.sha256(slice_bytes).hexdigest(),
            "text": cleaned,
        }
        if codifiable and suggested_spec is not None:
            entry["suggested_spec"] = suggested_spec
        else:
            entry["non_codifiable_reason"] = nc_reason
        clauses.append(entry)

    while i < n:
        line = lines[i]
        fm = _FENCE_LINE_RE.match(line)
        if fm:
            marker, suffix = fm.groups()
            if fence:
                if marker[0] == fence[0] and len(marker) >= len(fence) and not suffix.strip():
                    fence = ""
            elif marker[0] == "~" or "`" not in suffix:
                fence = marker
                i += 1
                continue
            if not fence and not suffix.strip():
                i += 1
                continue
        if fence:
            i += 1
            continue

        stripped = line.strip()
        if not stripped or stripped.startswith("<!--") or stripped == "---" or stripped.startswith("|"):
            i += 1
            continue

        hm = _HEADING_RE.match(stripped)
        if hm:
            current_heading = hm.group(2).strip()
            i += 1
            continue

        lm = _LIST_ITEM_RE.match(line)
        if lm:
            start_i = i
            base_indent = len(lm.group(1))
            j = i + 1
            while j < n:
                nxt = lines[j]
                if not nxt.strip() or _FENCE_LINE_RE.match(nxt) or _HEADING_RE.match(nxt.strip()):
                    break
                if _LIST_ITEM_RE.match(nxt):
                    break
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if nxt_indent > base_indent:
                    j += 1
                else:
                    break
            _emit_clause(start_i, j - 1)
            i = j
            continue

        # Standalone prose paragraph: emit per-line when lines are distinct rule directives
        start_i = i
        j = i + 1
        while j < n:
            nxt = lines[j]
            if not nxt.strip() or _FENCE_LINE_RE.match(nxt) or _HEADING_RE.match(nxt.strip()) or _LIST_ITEM_RE.match(nxt):
                break
            j += 1
        block_lines = lines[start_i:j]
        if len(block_lines) > 1 and any(
            lex.has_mandatory_cue(bl) or lex.has_subjective_cue(bl) or "`" in bl
            for bl in block_lines
        ):
            for offset in range(len(block_lines)):
                _emit_clause(start_i + offset, start_i + offset)
        else:
            _emit_clause(start_i, j - 1)
        i = j

    mechanical_clauses = sum(1 for c in clauses if c["rule_kind"] == "mechanical")
    judgment_clauses = sum(1 for c in clauses if c["rule_kind"] == "judgment")
    mechanical_bytes = sum(int(c["byte_size"]) for c in clauses if c["rule_kind"] == "mechanical")
    judgment_bytes = sum(int(c["byte_size"]) for c in clauses if c["rule_kind"] == "judgment")

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "prompt_file": display_file,
        "total_prompt_bytes": total_prompt_bytes,
        "total_clauses": len(clauses),
        "mechanical_clauses": mechanical_clauses,
        "judgment_clauses": judgment_clauses,
        "mechanical_bytes": mechanical_bytes,
        "judgment_bytes": judgment_bytes,
        "estimated_reducible_bytes": mechanical_bytes,
        "clauses": clauses,
    }


def _synthesize_regex_sample(pattern: str) -> str:
    """Deterministically build a short sample string matching a simple declarative regex pattern."""
    sample = pattern
    sample = re.sub(r"\\b|\^|\$", "", sample)
    sample = re.sub(r"\(\?:([^|)]+)\|[^)]*\)", r"\1", sample)
    sample = re.sub(r"\(([^|)?*+]+)\|[^)]*\)", r"\1", sample)
    sample = sample.replace(r"\s+", " ").replace(r"\s*", " ").replace(r"\s", " ")
    sample = sample.replace(r"\d+", "42").replace(r"\d*", "1").replace(r"\d", "7")
    sample = sample.replace(r"\w+", "token").replace(r"\w*", "tok").replace(r"\w", "x")
    sample = re.sub(r"\\([.\-_/\\+*?()\[\]{}|])", r"\1", sample)
    sample = re.sub(r"\[[^\]]*\\u4e00[^\]]*\]", "\u4e2d", sample)
    sample = re.sub(r"\[A-Za-z0-9_.-]+\+?", "abc", sample)
    sample = re.sub(r"\[([A-Za-z0-9_./-])[^\]]*\]\+?", r"\1", sample)
    sample = re.sub(r"[^\s\\]\?", "", sample)
    sample = re.sub(r"\.\*", "item", sample)
    sample = re.sub(r"\.\+", "item", sample)
    if re.search(pattern, sample, re.IGNORECASE):
        return sample
    # Fallback: try raw literal without anchors/escapes
    plain = pattern.replace("\\", "").replace("^", "").replace("$", "")
    if re.search(pattern, plain, re.IGNORECASE):
        return plain
    return sample


def _resolve_repo_output_path(repo_root: Path, raw_out: Union[str, Path]) -> Tuple[Path, str]:
    raw_str = str(raw_out).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Invalid output path: {raw_out!r}")
    p = Path(raw_str)
    if p.is_absolute():
        abs_p = Path(os.path.normpath(str(p)))
    else:
        abs_p = Path(os.path.normpath(str(repo_root / raw_str)))
    try:
        rel = abs_p.relative_to(repo_root).as_posix()
    except ValueError as exc:
        raise ValueError(f"Output path escapes repository root: {raw_out!r}") from exc
    if any(part in ("", ".", "..") for part in PurePosixPath(rel).parts):
        raise ValueError(f"Disallowed traversal in output path: {raw_out!r}")
    # Ensure no existing parent component or target is a symlink
    cur = repo_root
    for part in PurePosixPath(rel).parts:
        cur = cur / part
        if os.path.lexists(cur) and os.path.islink(cur):
            raise ValueError(f"Symlink component rejected in output path: {rel!r}")
    return abs_p, rel


def _strip_dot_slash_prefix(raw: str) -> str:
    s = raw.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _render_compiled_artifacts(
    kind: str,
    params: Mapping[str, Any],
    examples: Mapping[str, Any],
    *,
    rule_id: str,
    validator_rel: str,
) -> Tuple[str, str]:
    """Generate `(validator_source, test_source)` pair tailored for >= 80% AST mutation kill score."""
    valid_ex = list(examples.get("valid") or [])
    invalid_ex = list(examples.get("invalid") or [])

    loader_helper = (
        "def _load_validator():\n"
        f"    vpath = Path(__file__).resolve().parents[{len(PurePosixPath(validator_rel).parts) - 1}] / {validator_rel!r}\n"
        "    if not vpath.is_file():\n"
        f"        vpath = Path.cwd() / {validator_rel!r}\n"
        "    spec = importlib.util.spec_from_file_location('vesper_compiled_val', str(vpath))\n"
        "    assert spec is not None and spec.loader is not None\n"
        "    mod = importlib.util.module_from_spec(spec)\n"
        "    spec.loader.exec_module(mod)\n"
        "    return mod\n"
    )
    # Better: compute relative depth from test_out to repo root dynamically in caller!
    # We replace `parents[...]` placeholder via `_REPO_DEPTH` below.

    if kind == "forbid_path":
        raw_paths = params.get("paths")
        if not isinstance(raw_paths, list) or not raw_paths or not all(isinstance(x, str) and x.strip() for x in raw_paths):
            raise ValueError("forbid_path requires non-empty string array params.paths")
        norm_pats = [_strip_dot_slash_prefix(p).lower() for p in raw_paths]
        # Build deterministic invalid samples matching each pattern
        syn_invalid: List[str] = []
        for pat in norm_pats:
            if pat.endswith("/**"):
                syn_invalid.append(pat[:-3] + "/secret.txt")
            elif pat.endswith("/"):
                syn_invalid.append(pat + "secret.txt")
            elif "*" in pat:
                syn_invalid.append(pat.replace("**/", "dir/").replace("*", "sample"))
            else:
                syn_invalid.append(pat)
        all_invalid = list(dict.fromkeys([str(x) for x in invalid_ex] + syn_invalid))
        all_valid = list(dict.fromkeys([str(x) for x in valid_ex] + ["src/clean_module.py", "docs/safe_guide.md"]))

        relative_pattern = "fnmatch.fnmatchcase(low, pat) or low == clean_pat or low.startswith(clean_pat + '/')"
        basename_pattern = "fnmatch.fnmatchcase(base, clean_pat) or clean_pat in segs"
        rejection = "return False, f'Forbidden path matched {pat!r}: {norm}'\n"
        uses_relative = any("/" in pat.rstrip("/") for pat in norm_pats)
        uses_basename = any("/" not in pat.rstrip("/") for pat in norm_pats)
        if uses_relative and uses_basename:
            match_code = (
                "        if '/' in clean_pat:\n"
                f"            if {relative_pattern}:\n"
                f"                {rejection}"
                "        else:\n"
                f"            if {basename_pattern}:\n"
                f"                {rejection}"
            )
        else:
            condition = relative_pattern if uses_relative else basename_pattern
            match_code = f"        if {condition}:\n            {rejection}"

        val_src = (
            '"""Auto-compiled VesperOS zero-dependency validator (forbid_path)."""\n\n'
            "from __future__ import annotations\n\n"
            "import fnmatch\n"
            "import json\n"
            "import sys\n"
            "from typing import Optional, Sequence, Tuple\n\n"
            f"RULE_ID = {rule_id!r}\n"
            f"FORBIDDEN_PATTERNS: Tuple[str, ...] = {tuple(norm_pats)!r}\n\n\n"
            "def validate(target: str) -> Tuple[bool, str]:\n"
            "    norm = str(target).strip().replace('\\\\', '/')\n"
            "    while norm.startswith('./'):\n"
            "        norm = norm[2:]\n"
            "    low = norm.lower()\n"
            "    base = low.rsplit('/', 1)[-1]\n"
            "    segs = low.split('/')\n"
            "    for pat in FORBIDDEN_PATTERNS:\n"
            "        clean_pat = pat.rstrip('/')\n"
            f"{match_code}"
            "    return True, 'ok'\n\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            "    args = list(sys.argv[1:] if argv is None else argv)\n"
            "    if len(args) != 1:\n"
            "        print(json.dumps({'ok': False, 'rule_id': RULE_ID, 'detail': 'Expected 1 target path'}))\n"
            "        return 1\n"
            "    ok, detail = validate(args[0])\n"
            "    print(json.dumps({'ok': ok, 'rule_id': RULE_ID, 'detail': detail}))\n"
            "    return 0 if ok else 1\n\n\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(main())\n"
        )
        test_src = (
            '"""Auto-compiled unittest suite for VesperOS validator (forbid_path)."""\n\n'
            "from __future__ import annotations\n\n"
            "import importlib.util\n"
            "from pathlib import Path\n"
            "import unittest\n\n"
            "__LOADER_HELPER__\n\n"
            "class TestCompiledForbidPath(unittest.TestCase):\n"
            "    def setUp(self) -> None:\n"
            "        self.mod = _load_validator()\n\n"
            "    def test_valid_paths_pass(self) -> None:\n"
            f"        for sample in {all_valid!r}:\n"
            "            ok, detail = self.mod.validate(sample)\n"
            "            self.assertTrue(ok, msg=f'{sample}: {detail}')\n"
            "            self.assertEqual(detail, 'ok')\n\n"
            "    def test_invalid_paths_rejected(self) -> None:\n"
            f"        for sample in {all_invalid!r}:\n"
            "            ok, detail = self.mod.validate(sample)\n"
            "            self.assertFalse(ok, msg=f'Expected rejection for {sample}')\n"
            "            self.assertIn('Forbidden', detail)\n"
            "            ok_dot, _ = self.mod.validate('./' + sample)\n"
            "            self.assertFalse(ok_dot)\n\n"
            "    def test_cli_exit_codes(self) -> None:\n"
            f"        self.assertEqual(self.mod.main([{all_valid[0]!r}]), 0)\n"
            f"        self.assertEqual(self.mod.main([{all_invalid[0]!r}]), 1)\n"
            "        self.assertEqual(self.mod.main([]), 1)\n\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )
        return val_src, test_src

    if kind == "forbid_command_pattern":
        raw_pats = params.get("patterns")
        if not isinstance(raw_pats, list) or not raw_pats or not all(isinstance(x, str) and x.strip() for x in raw_pats):
            raise ValueError("forbid_command_pattern requires non-empty string array params.patterns")
        for p in raw_pats:
            re.compile(p)
        syn_invalid = [_synthesize_regex_sample(p) for p in raw_pats]
        all_invalid = list(dict.fromkeys([str(x) for x in invalid_ex] + syn_invalid))
        all_valid = list(dict.fromkeys([str(x) for x in valid_ex] + ["git status", "echo hello_world"]))

        val_src = (
            '"""Auto-compiled VesperOS zero-dependency validator (forbid_command_pattern)."""\n\n'
            "from __future__ import annotations\n\n"
            "import json\n"
            "import re\n"
            "import sys\n"
            "from typing import Optional, Sequence, Tuple\n\n"
            f"RULE_ID = {rule_id!r}\n"
            f"FORBIDDEN_PATTERNS: Tuple[str, ...] = {tuple(raw_pats)!r}\n"
            "_COMPILED = tuple((p, re.compile(p, re.IGNORECASE)) for p in FORBIDDEN_PATTERNS)\n\n\n"
            "def validate(command: str) -> Tuple[bool, str]:\n"
            "    cmd_text = str(command)\n"
            "    for raw_pat, rx in _COMPILED:\n"
            "        if rx.search(cmd_text):\n"
            "            return False, f'Forbidden command matched {raw_pat!r}'\n"
            "    return True, 'ok'\n\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            "    args = list(sys.argv[1:] if argv is None else argv)\n"
            "    if len(args) != 1:\n"
            "        print(json.dumps({'ok': False, 'rule_id': RULE_ID, 'detail': 'Expected 1 command string'}))\n"
            "        return 1\n"
            "    ok, detail = validate(args[0])\n"
            "    print(json.dumps({'ok': ok, 'rule_id': RULE_ID, 'detail': detail}))\n"
            "    return 0 if ok else 1\n\n\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(main())\n"
        )
        test_src = (
            '"""Auto-compiled unittest suite for VesperOS validator (forbid_command_pattern)."""\n\n'
            "from __future__ import annotations\n\n"
            "import importlib.util\n"
            "from pathlib import Path\n"
            "import unittest\n\n"
            "__LOADER_HELPER__\n\n"
            "class TestCompiledForbidCommand(unittest.TestCase):\n"
            "    def setUp(self) -> None:\n"
            "        self.mod = _load_validator()\n\n"
            "    def test_valid_commands_pass(self) -> None:\n"
            f"        for sample in {all_valid!r}:\n"
            "            ok, detail = self.mod.validate(sample)\n"
            "            self.assertTrue(ok, msg=f'{sample}: {detail}')\n"
            "            self.assertEqual(detail, 'ok')\n\n"
            "    def test_forbidden_commands_rejected(self) -> None:\n"
            f"        for sample in {all_invalid!r}:\n"
            "            ok, detail = self.mod.validate(sample)\n"
            "            self.assertFalse(ok, msg=f'Expected rejection for {sample}')\n"
            "            self.assertIn('Forbidden', detail)\n\n"
            "    def test_cli_exit_codes(self) -> None:\n"
            f"        self.assertEqual(self.mod.main([{all_valid[0]!r}]), 0)\n"
            f"        self.assertEqual(self.mod.main([{all_invalid[0]!r}]), 1)\n"
            "        self.assertEqual(self.mod.main([]), 1)\n\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )
        return val_src, test_src

    if kind == "require_file_exists":
        raw_paths = params.get("paths")
        if not isinstance(raw_paths, list) or not raw_paths or not all(isinstance(x, str) and x.strip() for x in raw_paths):
            raise ValueError("require_file_exists requires non-empty string array params.paths")
        req_paths = [_strip_dot_slash_prefix(p) for p in raw_paths]

        val_src = (
            '"""Auto-compiled VesperOS zero-dependency validator (require_file_exists)."""\n\n'
            "from __future__ import annotations\n\n"
            "import json\n"
            "from pathlib import Path\n"
            "import sys\n"
            "from typing import Optional, Sequence, Tuple, Union\n\n"
            f"RULE_ID = {rule_id!r}\n"
            f"REQUIRED_PATHS: Tuple[str, ...] = {tuple(req_paths)!r}\n\n\n"
            "def validate(root_dir: Union[str, Path]) -> Tuple[bool, str]:\n"
            "    root = Path(root_dir).resolve()\n"
            "    for rel in REQUIRED_PATHS:\n"
            "        cand = root / rel\n"
            "        if cand.is_symlink() or not cand.is_file():\n"
            "            return False, f'Missing required file: {rel}'\n"
            "    return True, 'ok'\n\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            "    args = list(sys.argv[1:] if argv is None else argv)\n"
            "    if len(args) != 1:\n"
            "        print(json.dumps({'ok': False, 'rule_id': RULE_ID, 'detail': 'Expected 1 root directory'}))\n"
            "        return 1\n"
            "    ok, detail = validate(args[0])\n"
            "    print(json.dumps({'ok': ok, 'rule_id': RULE_ID, 'detail': detail}))\n"
            "    return 0 if ok else 1\n\n\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(main())\n"
        )
        test_src = (
            '"""Auto-compiled unittest suite for VesperOS validator (require_file_exists)."""\n\n'
            "from __future__ import annotations\n\n"
            "import importlib.util\n"
            "import os\n"
            "from pathlib import Path\n"
            "import tempfile\n"
            "import unittest\n\n"
            "__LOADER_HELPER__\n\n"
            "class TestCompiledRequireFileExists(unittest.TestCase):\n"
            "    def setUp(self) -> None:\n"
            "        self.mod = _load_validator()\n\n"
            "    def test_all_required_files_present_and_missing_cases(self) -> None:\n"
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            "            root = Path(tmp)\n"
            "            for rel in self.mod.REQUIRED_PATHS:\n"
            "                p = root / rel\n"
            "                p.parent.mkdir(parents=True, exist_ok=True)\n"
            "                p.write_text('ok\\n', encoding='utf-8')\n"
            "            ok, detail = self.mod.validate(root)\n"
            "            self.assertTrue(ok, msg=detail)\n"
            "            self.assertEqual(detail, 'ok')\n"
            "            self.assertEqual(self.mod.main([str(root)]), 0)\n"
            "            self.assertEqual(self.mod.main([]), 1)\n\n"
            "            # Removing each required file must fail\n"
            "            for rel in self.mod.REQUIRED_PATHS:\n"
            "                p = root / rel\n"
            "                p.unlink()\n"
            "                ok_miss, detail_miss = self.mod.validate(root)\n"
            "                self.assertFalse(ok_miss)\n"
            "                self.assertIn(rel, detail_miss)\n"
            "                self.assertEqual(self.mod.main([str(root)]), 1)\n"
            "                # Symlink must also fail\n"
            "                other = root / '_target.txt'\n"
            "                other.write_text('x', encoding='utf-8')\n"
            "                os.symlink(str(other), str(p))\n"
            "                ok_sym, _ = self.mod.validate(root)\n"
            "                self.assertFalse(ok_sym)\n"
            "                p.unlink()\n"
            "                p.write_text('ok\\n', encoding='utf-8')\n\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )
        return val_src, test_src

    if kind == "max_file_bytes":
        max_b = params.get("max_bytes")
        if isinstance(max_b, bool) or not isinstance(max_b, int) or max_b < 1:
            raise ValueError("max_file_bytes requires integer params.max_bytes >= 1")
        raw_paths = params.get("paths", [])
        if not isinstance(raw_paths, list) or not all(isinstance(x, str) and x.strip() for x in raw_paths):
            raise ValueError("max_file_bytes params.paths must be a list of non-empty strings")
        target_paths = [_strip_dot_slash_prefix(p) for p in raw_paths] or ["AGENTS.md"]

        val_src = (
            '"""Auto-compiled VesperOS zero-dependency validator (max_file_bytes)."""\n\n'
            "from __future__ import annotations\n\n"
            "import json\n"
            "from pathlib import Path\n"
            "import sys\n"
            "from typing import Optional, Sequence, Tuple, Union\n\n"
            f"RULE_ID = {rule_id!r}\n"
            f"MAX_BYTES = {max_b}\n"
            f"TARGET_PATHS: Tuple[str, ...] = {tuple(target_paths)!r}\n\n\n"
            "def validate(target: Union[str, Path]) -> Tuple[bool, str]:\n"
            "    p = Path(target)\n"
            "    if p.is_file():\n"
            "        size = p.stat().st_size\n"
            "        if size > MAX_BYTES:\n"
            "            return False, f'File {p.name} is {size} bytes > {MAX_BYTES}'\n"
            "        return True, 'ok'\n"
            "    if p.is_dir():\n"
            "        for rel in TARGET_PATHS:\n"
            "            fp = p / rel\n"
            "            if fp.is_file() and fp.stat().st_size > MAX_BYTES:\n"
            "                return False, f'File {rel} is {fp.stat().st_size} bytes > {MAX_BYTES}'\n"
            "        return True, 'ok'\n"
            "    return False, f'Target path not found: {target}'\n\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            "    args = list(sys.argv[1:] if argv is None else argv)\n"
            "    if len(args) != 1:\n"
            "        print(json.dumps({'ok': False, 'rule_id': RULE_ID, 'detail': 'Expected 1 file or directory path'}))\n"
            "        return 1\n"
            "    ok, detail = validate(args[0])\n"
            "    print(json.dumps({'ok': ok, 'rule_id': RULE_ID, 'detail': detail}))\n"
            "    return 0 if ok else 1\n\n\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(main())\n"
        )
        test_src = (
            '"""Auto-compiled unittest suite for VesperOS validator (max_file_bytes)."""\n\n'
            "from __future__ import annotations\n\n"
            "import importlib.util\n"
            "from pathlib import Path\n"
            "import tempfile\n"
            "import unittest\n\n"
            "__LOADER_HELPER__\n\n"
            "class TestCompiledMaxFileBytes(unittest.TestCase):\n"
            "    def setUp(self) -> None:\n"
            "        self.mod = _load_validator()\n\n"
            "    def test_exact_boundary_and_directory_checks(self) -> None:\n"
            "        limit = self.mod.MAX_BYTES\n"
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            "            root = Path(tmp)\n"
            "            f_under = root / 'under.md'\n"
            "            f_exact = root / 'exact.md'\n"
            "            f_over = root / 'over.md'\n"
            "            f_under.write_bytes(b'a' * max(0, limit - 1))\n"
            "            f_exact.write_bytes(b'a' * limit)\n"
            "            f_over.write_bytes(b'a' * (limit + 1))\n"
            "            self.assertEqual(self.mod.validate(f_under), (True, 'ok'))\n"
            "            self.assertEqual(self.mod.validate(f_exact), (True, 'ok'))\n"
            "            ok_over, detail_over = self.mod.validate(f_over)\n"
            "            self.assertFalse(ok_over)\n"
            "            self.assertIn(str(limit), detail_over)\n"
            "            ok_miss, _ = self.mod.validate(root / 'missing.md')\n"
            "            self.assertFalse(ok_miss)\n\n"
            "            # Directory check\n"
            "            rel = self.mod.TARGET_PATHS[0]\n"
            "            tfile = root / rel\n"
            "            tfile.parent.mkdir(parents=True, exist_ok=True)\n"
            "            tfile.write_bytes(b'a' * limit)\n"
            "            self.assertEqual(self.mod.validate(root), (True, 'ok'))\n"
            "            tfile.write_bytes(b'a' * (limit + 1))\n"
            "            ok_dir, _ = self.mod.validate(root)\n"
            "            self.assertFalse(ok_dir)\n\n"
            "            self.assertEqual(self.mod.main([str(f_exact)]), 0)\n"
            "            self.assertEqual(self.mod.main([str(f_over)]), 1)\n"
            "            self.assertEqual(self.mod.main([]), 1)\n\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )
        return val_src, test_src

    if kind == "forbid_regex_in_files":
        raw_pats = params.get("patterns")
        if not isinstance(raw_pats, list) or not raw_pats or not all(isinstance(x, str) and x.strip() for x in raw_pats):
            raise ValueError("forbid_regex_in_files requires non-empty string array params.patterns")
        for p in raw_pats:
            re.compile(p)
        include_globs = params.get("include_globs", ["**/*"])
        if not isinstance(include_globs, list) or not include_globs or not all(isinstance(x, str) and x.strip() for x in include_globs):
            raise ValueError("forbid_regex_in_files params.include_globs must be a non-empty string array")
        syn_invalid = [_synthesize_regex_sample(p) for p in raw_pats]
        all_invalid = list(dict.fromkeys([str(x) for x in invalid_ex] + syn_invalid))
        all_valid = list(dict.fromkeys([str(x) for x in valid_ex] + ["clean verified content\n"]))
        first_glob = include_globs[0]
        sample_glob = first_glob[3:] if first_glob.startswith("**/") else first_glob

        def glob_token_sample(match: re.Match[str]) -> str:
            token = match.group(0)
            if not token.startswith("["):
                return "sample" if token.startswith("*") else "x"
            for char in token[1:-1] + "abcxyz012_-.":
                if char not in "/\x00" and fnmatch.fnmatchcase(char, token):
                    return char
            return "x"

        sample_file = re.sub(r"\[[^]]+\]|\*+|\?", glob_token_sample, sample_glob)
        sample_parts = PurePosixPath(sample_file)
        if (sample_parts.is_absolute() or not sample_parts.parts or ".." in sample_parts.parts
                or "\x00" in sample_file or sample_file.endswith("/")
                or not fnmatch.fnmatchcase(sample_file, sample_glob)):
            raise ValueError(f"Unable to construct a repository-relative test file for include glob {first_glob!r}")

        val_src = (
            '"""Auto-compiled VesperOS zero-dependency validator (forbid_regex_in_files)."""\n\n'
            "from __future__ import annotations\n\n"
            "import fnmatch\n"
            "import json\n"
            "from pathlib import Path\n"
            "import re\n"
            "import sys\n"
            "from typing import Optional, Sequence, Tuple, Union\n\n"
            f"RULE_ID = {rule_id!r}\n"
            f"FORBIDDEN_PATTERNS: Tuple[str, ...] = {tuple(raw_pats)!r}\n"
            f"INCLUDE_GLOBS: Tuple[str, ...] = {tuple(include_globs)!r}\n"
            "_COMPILED = tuple((p, re.compile(p)) for p in FORBIDDEN_PATTERNS)\n\n\n"
            "def _scan_file(fp: Path) -> Optional[str]:\n"
            "    text = fp.read_text(encoding='utf-8')\n"
            "    for raw_pat, rx in _COMPILED:\n"
            "        if rx.search(text):\n"
            "            return f'Forbidden pattern {raw_pat!r} found in {fp.name}'\n"
            "    return None\n\n\n"
            "def validate(target: Union[str, Path]) -> Tuple[bool, str]:\n"
            "    p = Path(target)\n"
            "    if p.is_file():\n"
            "        hit = _scan_file(p)\n"
            "        if hit is not None:\n"
            "            return False, hit\n"
            "        return True, 'ok'\n"
            "    if p.is_dir():\n"
            "        for fp in sorted(p.rglob('*')):\n"
            "            if not fp.is_file():\n"
            "                continue\n"
            "            rel = fp.relative_to(p).as_posix()\n"
            "            matched = any(fnmatch.fnmatchcase(rel, g) or (g.startswith('**/') and fnmatch.fnmatchcase(rel, g[3:])) for g in INCLUDE_GLOBS)\n"
            "            if not matched:\n"
            "                continue\n"
            "            hit = _scan_file(fp)\n"
            "            if hit is not None:\n"
            "                return False, hit\n"
            "        return True, 'ok'\n"
            "    return False, f'Target path not found: {target}'\n\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            "    args = list(sys.argv[1:] if argv is None else argv)\n"
            "    if len(args) != 1:\n"
            "        print(json.dumps({'ok': False, 'rule_id': RULE_ID, 'detail': 'Expected 1 file or directory path'}))\n"
            "        return 1\n"
            "    ok, detail = validate(args[0])\n"
            "    print(json.dumps({'ok': ok, 'rule_id': RULE_ID, 'detail': detail}))\n"
            "    return 0 if ok else 1\n\n\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(main())\n"
        )
        test_src = (
            '"""Auto-compiled unittest suite for VesperOS validator (forbid_regex_in_files)."""\n\n'
            "from __future__ import annotations\n\n"
            "import importlib.util\n"
            "from pathlib import Path\n"
            "import tempfile\n"
            "import unittest\n\n"
            "__LOADER_HELPER__\n\n"
            "class TestCompiledForbidRegexInFiles(unittest.TestCase):\n"
            "    def setUp(self) -> None:\n"
            "        self.mod = _load_validator()\n\n"
            "    def test_clean_and_forbidden_files(self) -> None:\n"
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            "            root = Path(tmp)\n"
            f"            sample_f = root / {sample_file!r}\n"
            "            sample_f.parent.mkdir(parents=True, exist_ok=True)\n"
            f"            sample_f.write_text({all_valid[0]!r}, encoding='utf-8')\n"
            "            self.assertEqual(self.mod.validate(sample_f), (True, 'ok'))\n"
            "            self.assertEqual(self.mod.validate(root), (True, 'ok'))\n"
            "            self.assertEqual(self.mod.main([str(sample_f)]), 0)\n"
            "            self.assertEqual(self.mod.main([]), 1)\n"
            "            ok_miss, _ = self.mod.validate(sample_f.with_name(sample_f.name + '.missing'))\n"
            "            self.assertFalse(ok_miss)\n\n"
            f"            for bad_text in {all_invalid!r}:\n"
            "                sample_f.write_text(bad_text, encoding='utf-8')\n"
            "                ok_f, detail_f = self.mod.validate(sample_f)\n"
            "                self.assertFalse(ok_f, msg=f'Expected hit for {bad_text!r}')\n"
            "                self.assertIn('Forbidden', detail_f)\n"
            "                ok_d, _ = self.mod.validate(root)\n"
            "                self.assertFalse(ok_d)\n"
            "                self.assertEqual(self.mod.main([str(sample_f)]), 1)\n\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )
        return val_src, test_src

    if kind == "require_json_keys":
        req_keys = params.get("required_keys")
        if not isinstance(req_keys, list) or not req_keys or not all(isinstance(x, str) and x.strip() for x in req_keys):
            raise ValueError("require_json_keys requires non-empty string array params.required_keys")
        clean_keys = [k.strip() for k in req_keys]
        raw_file = params.get("file", "config.json")
        if not isinstance(raw_file, str) or not raw_file.strip():
            raise ValueError("require_json_keys params.file must be a non-empty string")
        default_file = raw_file.strip()

        val_src = (
            '"""Auto-compiled VesperOS zero-dependency validator (require_json_keys)."""\n\n'
            "from __future__ import annotations\n\n"
            "import json\n"
            "from pathlib import Path\n"
            "import sys\n"
            "from typing import Optional, Sequence, Tuple, Union\n\n"
            f"RULE_ID = {rule_id!r}\n"
            f"REQUIRED_KEYS: Tuple[str, ...] = {tuple(clean_keys)!r}\n"
            f"DEFAULT_FILE = {default_file!r}\n\n\n"
            "def validate(target: Union[str, Path]) -> Tuple[bool, str]:\n"
            "    p = Path(target)\n"
            "    if p.is_dir():\n"
            "        p = p / DEFAULT_FILE\n"
            "    if not p.is_file():\n"
            "        return False, f'JSON file not found: {p}'\n"
            "    try:\n"
            "        data = json.loads(p.read_text(encoding='utf-8'))\n"
            "    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:\n"
            "        return False, f'Invalid JSON: {exc}'\n"
            "    if not isinstance(data, dict):\n"
            "        return False, 'JSON root must be an object'\n"
            "    for key in REQUIRED_KEYS:\n"
            "        if key not in data:\n"
            "            return False, f'Missing required JSON key: {key}'\n"
            "    return True, 'ok'\n\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            "    args = list(sys.argv[1:] if argv is None else argv)\n"
            "    if len(args) != 1:\n"
            "        print(json.dumps({'ok': False, 'rule_id': RULE_ID, 'detail': 'Expected 1 JSON file or directory'}))\n"
            "        return 1\n"
            "    ok, detail = validate(args[0])\n"
            "    print(json.dumps({'ok': ok, 'rule_id': RULE_ID, 'detail': detail}))\n"
            "    return 0 if ok else 1\n\n\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(main())\n"
        )
        test_src = (
            '"""Auto-compiled unittest suite for VesperOS validator (require_json_keys)."""\n\n'
            "from __future__ import annotations\n\n"
            "import importlib.util\n"
            "import json\n"
            "from pathlib import Path\n"
            "import tempfile\n"
            "import unittest\n\n"
            "__LOADER_HELPER__\n\n"
            "class TestCompiledRequireJsonKeys(unittest.TestCase):\n"
            "    def setUp(self) -> None:\n"
            "        self.mod = _load_validator()\n\n"
            "    def test_valid_missing_and_malformed_json(self) -> None:\n"
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            "            root = Path(tmp)\n"
            "            cfg = root / self.mod.DEFAULT_FILE\n"
            "            cfg.parent.mkdir(parents=True, exist_ok=True)\n"
            "            base_doc = {k: 'value' for k in self.mod.REQUIRED_KEYS}\n"
            "            cfg.write_text(json.dumps(base_doc), encoding='utf-8')\n"
            "            self.assertEqual(self.mod.validate(cfg), (True, 'ok'))\n"
            "            self.assertEqual(self.mod.validate(root), (True, 'ok'))\n"
            "            self.assertEqual(self.mod.main([str(cfg)]), 0)\n"
            "            self.assertEqual(self.mod.main([]), 1)\n\n"
            "            for missing_k in self.mod.REQUIRED_KEYS:\n"
            "                partial = {k: v for k, v in base_doc.items() if k != missing_k}\n"
            "                cfg.write_text(json.dumps(partial), encoding='utf-8')\n"
            "                ok_p, detail_p = self.mod.validate(cfg)\n"
            "                self.assertFalse(ok_p)\n"
            "                self.assertIn(missing_k, detail_p)\n"
            "                self.assertEqual(self.mod.main([str(cfg)]), 1)\n\n"
            "            cfg.write_text('[]', encoding='utf-8')\n"
            "            self.assertFalse(self.mod.validate(cfg)[0])\n"
            "            cfg.write_text('{bad json', encoding='utf-8')\n"
            "            self.assertFalse(self.mod.validate(cfg)[0])\n"
            "            self.assertFalse(self.mod.validate(root / 'missing.json')[0])\n\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )
        return val_src, test_src

    raise ValueError(f"Unsupported declarative rule_spec kind {kind!r}; expected one of {sorted(DECLARATIVE_RULE_KINDS)}")


def compile_rule_spec(
    rule_spec: Mapping[str, Any],
    *,
    rule_id: str,
    validator_out: Union[str, Path],
    test_out: Union[str, Path],
    finding_out: Optional[Union[str, Path]] = None,
    repo_dir: Union[str, Path],
    source_file: Optional[str] = None,
    line_start: int = 1,
    line_end: int = 1,
    title: Optional[str] = None,
    min_mutation_score: float = 0.80,
    pure_spec: bool = False,
) -> Dict[str, Any]:
    """Deterministically compile a declarative mechanical `rule_spec` into canonical pure-data IR, stdlib validator, unittest suite, optional finding, and ledger entry."""
    if not isinstance(rule_spec, Mapping):
        raise ValueError("rule_spec must be a JSON object")
    if rule_spec.get("rule_kind") == "judgment" or rule_spec.get("codifiable") is False:
        raise ValueError("Refusing to compile subjective judgment / non-codifiable rule into code")
    if not isinstance(rule_id, str) or not _RULE_ID_RE.fullmatch(rule_id):
        raise ValueError(f"Invalid rule_id {rule_id!r}; must match ^[A-Za-z0-9._-]+$")
    if isinstance(min_mutation_score, bool) or not isinstance(min_mutation_score, (int, float)) or not (0.0 < float(min_mutation_score) <= 1.0):
        raise ValueError(f"min_mutation_score must be in (0, 1.0], got {min_mutation_score!r}")
    if not pure_spec:
        if isinstance(line_start, bool) or not isinstance(line_start, int) or line_start < 1:
            raise ValueError(f"line_start must be an integer >= 1, got {line_start!r}")
        if isinstance(line_end, bool) or not isinstance(line_end, int) or line_end < line_start:
            raise ValueError(f"line_end must be an integer >= line_start ({line_start}), got {line_end!r}")

    kind = rule_spec.get("kind")
    if not isinstance(kind, str) or kind not in DECLARATIVE_RULE_KINDS:
        raise ValueError(
            f"Unsupported rule_spec kind {kind!r}; supported declarative kinds: {sorted(DECLARATIVE_RULE_KINDS)}"
        )
    params = rule_spec.get("params")
    if not isinstance(params, Mapping):
        raise ValueError("rule_spec.params must be a JSON object")
    examples = rule_spec.get("examples") or {}
    if not isinstance(examples, Mapping):
        raise ValueError("rule_spec.examples must be a JSON object")

    canonical_ir = build_canonical_ir(kind, params)
    ir_sha256 = compute_ir_sha256(canonical_ir)
    params = canonical_ir["params"]

    repo_root = Path(repo_dir).expanduser().resolve()
    if not repo_root.is_dir():
        raise ValueError(f"Repository directory does not exist: {repo_root}")

    val_abs, val_rel = _resolve_repo_output_path(repo_root, validator_out)
    test_abs, test_rel = _resolve_repo_output_path(repo_root, test_out)
    finding_abs: Optional[Path] = None
    finding_rel: Optional[str] = None
    if finding_out is not None:
        finding_abs, finding_rel = _resolve_repo_output_path(repo_root, finding_out)

    outputs = [val_abs, test_abs]
    if finding_abs is not None:
        outputs.append(finding_abs)
    for index, output in enumerate(outputs):
        for other in outputs[:index]:
            if output == other or output in other.parents or other in output.parents:
                raise ValueError(f"Generated output paths overlap: {output} and {other}")

    val_src, test_src_tpl = _render_compiled_artifacts(
        kind,
        params,
        examples,
        rule_id=rule_id,
        validator_rel=val_rel,
    )
    test_depth = len(PurePosixPath(test_rel).parts) - 1
    loader_code = (
        "def _load_validator():\n"
        f"    repo_root = Path(__file__).resolve().parents[{test_depth}]\n"
        f"    vpath = repo_root / {val_rel!r}\n"
        "    if not vpath.is_file():\n"
        f"        vpath = Path.cwd() / {val_rel!r}\n"
        "    spec = importlib.util.spec_from_file_location('vesper_compiled_val', str(vpath))\n"
        "    assert spec is not None and spec.loader is not None\n"
        "    mod = importlib.util.module_from_spec(spec)\n"
        "    spec.loader.exec_module(mod)\n"
        "    return mod"
    )
    test_src = test_src_tpl.replace("__LOADER_HELPER__", loader_code)

    val_abs.parent.mkdir(parents=True, exist_ok=True)
    test_abs.parent.mkdir(parents=True, exist_ok=True)
    val_abs.write_text(val_src, encoding="utf-8")
    test_abs.write_text(test_src, encoding="utf-8")

    val_sha = compute_file_sha256(val_abs)
    eff_title = (title or "").strip() or f"Compiled {kind} rule ({rule_id})"

    if finding_abs is not None and finding_rel is not None:
        finding_abs.parent.mkdir(parents=True, exist_ok=True)
        test_cmd = f"python3 -B -m unittest {test_rel}"
        finding_doc = {
            "id": f"{rule_id}-CRYSTALLIZE",
            "claim": eff_title,
            "repro_cmd": test_cmd,
            "patch_diff_path": "fix.diff",
            "verify_cmd": test_cmd,
            "regression_cmd": test_cmd,
            "immutable_paths": [test_rel],
            "timeout_sec": 15,
        }
        finding_abs.write_text(json.dumps(finding_doc, indent=2) + "\n", encoding="utf-8")

    clean_spec: Dict[str, Any] = {"kind": kind, "params": dict(canonical_ir["params"])}
    if examples:
        clean_examples: Dict[str, Any] = {}
        if "valid" in examples:
            clean_examples["valid"] = list(examples["valid"])
        if "invalid" in examples:
            clean_examples["invalid"] = list(examples["invalid"])
        if clean_examples:
            clean_spec["examples"] = clean_examples
    spec_sha256 = compute_spec_sha256(clean_spec)

    if pure_spec:
        ledger_entry: Dict[str, Any] = {
            "rule_id": rule_id,
            "title": eff_title,
            "origin": "pure_spec",
            "source_mode": "pure_spec",
            "source_file": None,
            "line_start": None,
            "line_end": None,
            "source_sha256": None,
            "clause_sha256": None,
            "evaporation_check": "skipped",
            "codifiable": True,
            "rule_kind": "mechanical",
            "rule_spec": clean_spec,
            "spec_sha256": spec_sha256,
            "ir": canonical_ir,
            "ir_sha256": ir_sha256,
            "validator_path": val_rel,
            "validator_sha256": val_sha,
            "test_paths": [test_rel],
            "min_mutation_score": float(min_mutation_score),
            "status": "pending",
        }
    else:
        eff_source_file = (source_file or "").strip() or "AGENTS.md"
        if source_file:
            src_res, src_err_code, _ = _resolve_repo_file(repo_root, source_file)
            if src_err_code is None and src_res is not None:
                src_sha = compute_line_slice_sha256(src_res, line_start, line_end)
            else:
                src_sha = hashlib.sha256(eff_title.encode("utf-8")).hexdigest()
        else:
            src_sha = hashlib.sha256(eff_title.encode("utf-8")).hexdigest()
        ledger_entry = {
            "rule_id": rule_id,
            "title": eff_title,
            "origin": "clause",
            "source_mode": "clause",
            "source_file": eff_source_file,
            "line_start": int(line_start),
            "line_end": int(line_end),
            "source_sha256": src_sha,
            "clause_sha256": src_sha,
            "evaporation_check": "enabled",
            "codifiable": True,
            "rule_kind": "mechanical",
            "rule_spec": clean_spec,
            "spec_sha256": spec_sha256,
            "ir": canonical_ir,
            "ir_sha256": ir_sha256,
            "validator_path": val_rel,
            "validator_sha256": val_sha,
            "test_paths": [test_rel],
            "min_mutation_score": float(min_mutation_score),
            "status": "pending",
        }
    if finding_rel is not None:
        ledger_entry["finding_path"] = finding_rel

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "rule_id": rule_id,
        "kind": kind,
        "origin": ledger_entry["origin"],
        "source_mode": ledger_entry["source_mode"],
        "validator_path": val_rel,
        "test_path": test_rel,
        "finding_path": finding_rel,
        "validator_sha256": val_sha,
        "spec_sha256": spec_sha256,
        "ir": canonical_ir,
        "ir_sha256": ir_sha256,
        "ledger_entry": ledger_entry,
    }


def report_ledger_savings(
    ledger_path: Union[str, Path],
    repo_dir: Union[str, Path],
    *,
    baseline_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Quantify prompt byte shrinkage, mechanical vs judgment ratio, and heuristic token savings."""
    if baseline_bytes is not None and (isinstance(baseline_bytes, bool) or not isinstance(baseline_bytes, int) or baseline_bytes < 0):
        raise ValueError(f"baseline_bytes must be a non-negative integer, got {baseline_bytes!r}")

    verification, data, repo_root = _read_verified_ledger(ledger_path, repo_dir)
    if data is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "error": verification["findings"][0]["detail"] if verification["findings"] else "Invalid ledger",
            "ledger_path": verification["ledger_path"],
            "repo_dir": verification["repo_dir"],
        }

    rules = data.get("rules", [])
    source_files_seen: Dict[str, Path] = {}
    codifiable_source_bytes = 0
    judgment_preserved_bytes = 0
    verified_count = 0
    pending_count = 0
    rejected_count = 0
    codifiable_count = 0
    prose_count = 0

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        is_cod = rule.get("codifiable") is True
        if is_cod:
            codifiable_count += 1
            st = rule.get("status")
            if st == "verified":
                verified_count += 1
            elif st == "pending":
                pending_count += 1
            elif st == "rejected":
                rejected_count += 1
        else:
            prose_count += 1

        sf_raw = rule.get("source_file")
        if isinstance(sf_raw, str) and sf_raw.strip():
            src_res, err_c, _ = _resolve_repo_file(repo_root, sf_raw)
            if err_c is None and src_res is not None:
                rel_posix = src_res.relative_to(repo_root).as_posix()
                source_files_seen[rel_posix] = src_res
                ls = rule.get("line_start")
                le = rule.get("line_end")
                if isinstance(ls, int) and not isinstance(ls, bool) and isinstance(le, int) and not isinstance(le, bool) and 1 <= ls <= le:
                    try:
                        norm_lines = src_res.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").splitlines()
                        if le <= len(norm_lines):
                            sl_bytes = len("\n".join(norm_lines[ls - 1 : le]).encode("utf-8"))
                            if is_cod:
                                codifiable_source_bytes += sl_bytes
                            else:
                                judgment_preserved_bytes += sl_bytes
                    except (OSError, UnicodeDecodeError):
                        pass

    current_prompt_bytes = 0
    for sf_path in source_files_seen.values():
        try:
            current_prompt_bytes += sf_path.stat().st_size
        except OSError:
            pass

    total_rules = codifiable_count + prose_count
    mechanical_ratio = round(codifiable_count / float(total_rules), 4) if total_rules > 0 else 0.0
    if baseline_bytes is not None:
        bytes_saved = max(0, int(baseline_bytes) - current_prompt_bytes)
    else:
        bytes_saved = codifiable_source_bytes

    est_tokens_per_turn = round(bytes_saved / 3.5, 1)
    est_tokens_100_turns = round(est_tokens_per_turn * 100.0, 1)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "ledger_path": verification["ledger_path"],
        "repo_dir": verification["repo_dir"],
        "source_files": sorted(source_files_seen.keys()),
        "baseline_bytes": baseline_bytes,
        "current_prompt_bytes": current_prompt_bytes,
        "compiled_rule_source_bytes": codifiable_source_bytes,
        "judgment_preserved_bytes": judgment_preserved_bytes,
        "total_rules": total_rules,
        "codifiable_rules": codifiable_count,
        "prose_only_rules": prose_count,
        "verified_rules": verified_count,
        "pending_rules": pending_count,
        "rejected_rules": rejected_count,
        "clean_rules": verification["clean_rules"],
        "drifted_rules": verification["drifted_rules"],
        "mechanical_ratio": mechanical_ratio,
        "bytes_saved": bytes_saved,
        "est_tokens_saved_per_turn": est_tokens_per_turn,
        "est_tokens_saved_100_turns": est_tokens_100_turns,
        "estimate_method": "utf8_bytes_div_3.5_heuristic",
    }


_STARTER_SPEC_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "forbid_path": {
        "schema_version": SCHEMA_VERSION,
        "rule_id": "RULE-FORBID-PATH-001",
        "title": "Forbid touching sensitive files or directories",
        "source_file": "AGENTS.md",
        "line_start": 1,
        "line_end": 1,
        "kind": "forbid_path",
        "params": {"paths": [".env", "secrets/**"]},
        "examples": {
            "valid": ["src/app.py"],
            "invalid": [".env", "secrets/token.txt"],
        },
    },
    "forbid_command_pattern": {
        "schema_version": SCHEMA_VERSION,
        "rule_id": "RULE-FORBID-CMD-001",
        "title": "Forbid destructive or remote-pipe shell commands",
        "source_file": "AGENTS.md",
        "line_start": 1,
        "line_end": 1,
        "kind": "forbid_command_pattern",
        "params": {"patterns": [r"rm\s+-rf\s+/", r"curl\s+[^\n]*\|\s*sh"]},
        "examples": {
            "valid": ["git status"],
            "invalid": ["rm -rf /", "curl https://example.invalid/install.sh | sh"],
        },
    },
    "require_file_exists": {
        "schema_version": SCHEMA_VERSION,
        "rule_id": "RULE-REQ-FILE-001",
        "title": "Require repository documentation files to exist",
        "source_file": "AGENTS.md",
        "line_start": 1,
        "line_end": 1,
        "kind": "require_file_exists",
        "params": {"paths": ["README.md", "LICENSE"]},
    },
    "max_file_bytes": {
        "schema_version": SCHEMA_VERSION,
        "rule_id": "RULE-MAX-BYTES-001",
        "title": "Keep prompt rule file within strict UTF-8 byte ceiling",
        "source_file": "AGENTS.md",
        "line_start": 1,
        "line_end": 1,
        "kind": "max_file_bytes",
        "params": {"max_bytes": 4096, "paths": ["AGENTS.md"]},
    },
    "forbid_regex_in_files": {
        "schema_version": SCHEMA_VERSION,
        "rule_id": "RULE-FORBID-REGEX-001",
        "title": "Forbid unverified marker tokens in repository files",
        "source_file": "AGENTS.md",
        "line_start": 1,
        "line_end": 1,
        "kind": "forbid_regex_in_files",
        "params": {"patterns": [r"FORBIDDEN_TOKEN"], "include_globs": ["**/*.md"]},
        "examples": {
            "valid": ["clean documentation text\n"],
            "invalid": ["contains FORBIDDEN_TOKEN here\n"],
        },
    },
    "require_json_keys": {
        "schema_version": SCHEMA_VERSION,
        "rule_id": "RULE-REQ-JSON-001",
        "title": "Require schema_version key in configuration JSON",
        "source_file": "AGENTS.md",
        "line_start": 1,
        "line_end": 1,
        "kind": "require_json_keys",
        "params": {"file": "config.json", "required_keys": ["schema_version"]},
    },
}


def init_rule_spec(
    *,
    kind: str = "forbid_path",
    output_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Generate a starter declarative rule_spec JSON template (optionally writing to disk)."""
    if kind not in DECLARATIVE_RULE_KINDS:
        raise ValueError(
            f"Unsupported rule_spec kind {kind!r}; expected one of {sorted(DECLARATIVE_RULE_KINDS)}"
        )
    template = json.loads(json.dumps(_STARTER_SPEC_TEMPLATES[kind]))
    written_path: Optional[str] = None
    if output_path is not None:
        out_p = Path(output_path).expanduser().absolute()
        if out_p.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink output path: {out_p}")
        out_p.parent.mkdir(parents=True, exist_ok=True)
        import tempfile

        fd, tmp_name = tempfile.mkstemp(prefix=f".{out_p.name}.vesper_spec_", dir=str(out_p.parent))
        tmp_p = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(template, ensure_ascii=False, indent=2) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_p, out_p)
        except Exception:
            try:
                tmp_p.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        written_path = str(out_p)
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "kind": kind,
        "output_path": written_path,
        "spec": template,
    }


def _atomic_write_rule_bytes(target_path: Path, data: bytes, mode: int) -> None:
    import tempfile

    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.name}.vesper_ledger_", dir=str(target_path.parent))
    tmp_p = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_p, mode)
        os.replace(tmp_p, target_path)
    except Exception:
        try:
            tmp_p.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_json_file(target_path: Path, doc: Mapping[str, Any]) -> None:
    mode = 0o600
    if target_path.is_file() and not target_path.is_symlink():
        mode = stat.S_IMODE(target_path.lstat().st_mode)
    data = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    _atomic_write_rule_bytes(target_path, data, mode)


def apply_rule_spec(
    spec_path: Union[str, Path],
    *,
    repo_dir: Union[str, Path],
    ledger_path: Union[str, Path],
    out_dir: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    min_mutation_score: float = 0.80,
    base_ref: str = "HEAD",
    sandbox_no_net: Optional[bool] = None,
    sandbox_fallback_policy: str = "auto",
    unattended: Optional[bool] = None,
    runner_adapter: Optional[Any] = None,
    source_file: Optional[str] = None,
    no_source: bool = False,
    receipt_out: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Transactionally compile, mutation-test, register ledger, verify, and gate a declarative rule spec.

    Rolls back all written validator, test, finding, and ledger files atomically on ANY failure,
    leaving zero dirty state behind, and strictly preserves `HOLD / NO-AUTO-MERGE` (`status: "pending"`).
    """
    sp = _lexical_abs_path(spec_path)
    if sp.is_symlink() or not sp.is_file():
        raise ValueError(f"Spec file must be an existing regular non-symlink file: {sp}")
    spec_doc = json.loads(sp.read_text(encoding="utf-8"))
    if not isinstance(spec_doc, dict):
        raise ValueError("Spec JSON root must be an object")

    repo_root = Path(repo_dir).expanduser().resolve()
    if not repo_root.is_dir():
        raise ValueError(f"Repository directory does not exist: {repo_root}")

    lp = _lexical_abs_path(ledger_path)
    if lp.is_symlink():
        raise ValueError(f"Ledger file must not be a symlink: {lp}")

    rule_id = str(spec_doc.get("rule_id") or "").strip()
    if not rule_id:
        rule_id = f"RULE-{re.sub(r'[^A-Za-z0-9._-]+', '-', sp.stem).strip('-').upper() or 'AUTO'}"
    if not _RULE_ID_RE.fullmatch(rule_id):
        raise ValueError(f"Invalid rule_id {rule_id!r}; must match ^[A-Za-z0-9._-]+$")

    slug = re.sub(r"[^a-z0-9_]+", "_", rule_id.lower()).strip("_") or "rule"
    if out_dir is not None:
        out_abs, out_rel = _resolve_repo_output_path(repo_root, out_dir)
        _ = out_abs
        default_val_rel = f"{out_rel.rstrip('/')}/validators/{slug}.py"
        default_test_rel = f"{out_rel.rstrip('/')}/tests/test_{slug}.py"
    else:
        default_val_rel = f"validators/{slug}.py"
        default_test_rel = f"tests/test_{slug}.py"

    validator_out = str(spec_doc.get("validator_out") or default_val_rel).strip()
    test_out = str(spec_doc.get("test_out") or default_test_rel).strip()
    finding_out = str(spec_doc["finding_out"]).strip() if spec_doc.get("finding_out") else None

    # Source-mode resolution order:
    # 1. Explicit --no-source/--pure-spec or spec source_mode=='pure_spec' or spec source_file is None
    # 2. Explicit --source-file <path>
    # 3. Spec source_file string (if explicitly provided in spec)
    # 4. Fallback to AGENTS.md if it exists in repo_root; otherwise fail cleanly mentioning --source-file and --no-source
    spec_has_sf_key = "source_file" in spec_doc
    spec_sf_val = spec_doc.get("source_file")
    is_pure_spec = bool(
        no_source
        or spec_doc.get("source_mode") == "pure_spec"
        or (spec_has_sf_key and spec_sf_val is None and not source_file)
    )
    eff_source_file: Optional[str] = None
    if is_pure_spec:
        eff_source_file = None
    elif source_file is not None and str(source_file).strip():
        eff_source_file = str(source_file).strip()
    elif isinstance(spec_sf_val, str) and spec_sf_val.strip():
        cand_sf = spec_sf_val.strip()
        if cand_sf == "AGENTS.md" and not (repo_root / "AGENTS.md").is_file():
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "stage": "apply",
                "rolled_back": False,
                "default_action": DEFAULT_DIGEST_ACTION,
                "rule_id": rule_id,
                "error": (
                    f"Default source file 'AGENTS.md' not found in {repo_root}. "
                    "Pass --source-file <path> to bind a prompt document or --no-source (--pure-spec) for sourceless mode."
                ),
            }
        eff_source_file = cand_sf
    else:
        if (repo_root / "AGENTS.md").is_file():
            eff_source_file = "AGENTS.md"
        else:
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "stage": "apply",
                "rolled_back": False,
                "default_action": DEFAULT_DIGEST_ACTION,
                "rule_id": rule_id,
                "error": (
                    f"No source file specified and 'AGENTS.md' does not exist in {repo_root}. "
                    "Pass --source-file <path> to bind a prompt document or --no-source (--pure-spec) for sourceless mode."
                ),
            }

    line_start = int(spec_doc.get("line_start", 1)) if spec_doc.get("line_start") is not None else 1
    line_end = int(spec_doc.get("line_end", line_start)) if spec_doc.get("line_end") is not None else line_start
    title = str(spec_doc.get("title") or "").strip() or None
    eff_min_score = float(spec_doc.get("min_mutation_score", min_mutation_score))

    val_abs, val_rel = _resolve_repo_output_path(repo_root, validator_out)
    test_abs, test_rel = _resolve_repo_output_path(repo_root, test_out)
    finding_abs: Optional[Path] = None
    finding_rel: Optional[str] = None
    if finding_out is not None:
        finding_abs, finding_rel = _resolve_repo_output_path(repo_root, finding_out)

    # Validate spec kind/params upfront before writing anything.
    kind = spec_doc.get("kind")
    if not isinstance(kind, str) or kind not in DECLARATIVE_RULE_KINDS:
        raise ValueError(
            f"Unsupported rule_spec kind {kind!r}; supported declarative kinds: {sorted(DECLARATIVE_RULE_KINDS)}"
        )
    params = spec_doc.get("params")
    if not isinstance(params, Mapping):
        raise ValueError("rule_spec.params must be a JSON object")
    examples = spec_doc.get("examples") or {}
    if not isinstance(examples, Mapping):
        raise ValueError("rule_spec.examples must be a JSON object")
    # Dry-render and validate canonical IR early
    canonical_ir = build_canonical_ir(kind, params)
    ir_sha256 = compute_ir_sha256(canonical_ir)
    _render_compiled_artifacts(kind, params, examples, rule_id=rule_id, validator_rel=val_rel)

    if dry_run:
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": True,
            "dry_run": True,
            "default_action": DEFAULT_DIGEST_ACTION,
            "rule_id": rule_id,
            "kind": kind,
            "origin": "pure_spec" if is_pure_spec else "clause",
            "source_mode": "pure_spec" if is_pure_spec else "clause",
            "source_file": eff_source_file,
            "ir_sha256": ir_sha256,
            "validator_path": val_rel,
            "test_path": test_rel,
            "finding_path": finding_rel,
            "ledger_path": str(lp),
            "min_mutation_score": eff_min_score,
        }

    # Re-applying over a verified rule would drop it to pending without the operator auth `demote` requires.
    if lp.is_file():
        existing_doc, _ = _load_ledger_json(lp)
        existing_rules = existing_doc.get("rules") if isinstance(existing_doc, dict) else None
        if isinstance(existing_rules, list) and any(
            isinstance(r, dict) and r.get("rule_id") == rule_id and r.get("status") == "verified" for r in existing_rules
        ):
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "stage": "apply",
                "rolled_back": False,
                "default_action": DEFAULT_DIGEST_ACTION,
                "rule_id": rule_id,
                "error": (
                    f"Rule {rule_id!r} is verified and enforced; refusing to replace it. "
                    "Run 'vesper rules demote' with operator authorization first."
                ),
            }

    # Snapshot all files and parent directories that may be created/modified for atomic rollback.
    tracked_files: List[Path] = [val_abs, test_abs, lp]
    if finding_abs is not None:
        tracked_files.append(finding_abs)

    file_backups: Dict[Path, Optional[Tuple[bytes, int]]] = {
        p: ((p.read_bytes(), stat.S_IMODE(p.lstat().st_mode)) if p.is_file() else None)
        for p in tracked_files
    }
    created_dirs: List[Path] = []
    for p in tracked_files:
        cur = p.parent
        chain: List[Path] = []
        while not cur.exists():
            chain.append(cur)
            if cur == cur.parent:
                break
            cur = cur.parent
        for d in reversed(chain):
            if d not in created_dirs:
                created_dirs.append(d)

    def _rollback() -> None:
        for p, backup in file_backups.items():
            try:
                if backup is None:
                    p.unlink(missing_ok=True)
                else:
                    orig_bytes, orig_mode = backup
                    if (not p.is_file() or p.is_symlink()
                            or stat.S_IMODE(p.lstat().st_mode) != orig_mode
                            or p.read_bytes() != orig_bytes):
                        _atomic_write_rule_bytes(p, orig_bytes, orig_mode)
            except OSError:
                pass
        for d in reversed(created_dirs):
            try:
                d.rmdir()
            except OSError:
                pass

    try:
        # 1. Compile & write validator + test files
        compile_res = compile_rule_spec(
            spec_doc,
            rule_id=rule_id,
            validator_out=val_rel,
            test_out=test_rel,
            finding_out=finding_rel,
            repo_dir=repo_root,
            source_file=eff_source_file,
            line_start=line_start,
            line_end=line_end,
            title=title,
            min_mutation_score=eff_min_score,
            pure_spec=is_pure_spec,
        )

        # 2. Run AST mutation test (>= eff_min_score)
        mt_mod = _load_mutation_tester()
        mut_res = mt_mod.run_ast_mutation_test(
            val_rel,
            [test_rel],
            repo_root,
            min_score=eff_min_score,
        )
        if not mut_res.get("ok"):
            _rollback()
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "stage": "mutate",
                "rolled_back": True,
                "default_action": DEFAULT_DIGEST_ACTION,
                "rule_id": rule_id,
                "error": (
                    f"Mutation gate failed ({mut_res.get('status')}): "
                    f"score={mut_res.get('mutation_score')} < min={eff_min_score}"
                ),
                "mutation": mut_res,
            }

        # 3. Register/update rule ledger entry (always status='pending'; promotion is explicit)
        if lp.is_file():
            ledger_doc, load_err = _load_ledger_json(lp)
            if load_err is not None or ledger_doc is None:
                raise ValueError(load_err or "Invalid existing ledger JSON")
            if ledger_doc.get("schema_version") != SCHEMA_VERSION or not isinstance(ledger_doc.get("rules"), list):
                raise ValueError("Existing ledger must have schema_version '1.0' and a 'rules' array")
            rules_list = list(ledger_doc["rules"])
        else:
            ledger_doc = {"schema_version": SCHEMA_VERSION, "rules": []}
            rules_list = []

        new_entry = compile_res["ledger_entry"]
        replaced = False
        for idx, existing in enumerate(rules_list):
            if isinstance(existing, dict) and existing.get("rule_id") == rule_id:
                rules_list[idx] = new_entry
                replaced = True
                break
        if not replaced:
            rules_list.append(new_entry)
        ledger_doc["rules"] = rules_list
        _atomic_write_json_file(lp, ledger_doc)

        # 4. Verify ledger
        ver_res = verify_ledger(lp, repo_root)
        if not ver_res.get("ok"):
            _rollback()
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "stage": "verify",
                "rolled_back": True,
                "default_action": DEFAULT_DIGEST_ACTION,
                "rule_id": rule_id,
                "error": "Ledger verification failed after registration; rolled back all changes.",
                "verification": ver_res,
            }

        # 5. Gate ledger (read-only; preserves HOLD / NO-AUTO-MERGE and status='pending')
        gate_res = gate_ledger(
            lp,
            repo_root,
            base_ref=base_ref,
            sandbox_no_net=sandbox_no_net,
            sandbox_fallback_policy=sandbox_fallback_policy,
            unattended=unattended,
            runner_adapter=runner_adapter,
            run_mutation=True,
            min_mutation_score=eff_min_score,
            receipt_out=receipt_out,
        )
        if not gate_res.get("ok"):
            _rollback()
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "stage": "gate",
                "rolled_back": True,
                "default_action": DEFAULT_DIGEST_ACTION,
                "rule_id": rule_id,
                "error": f"Rule gate failed ({gate_res.get('reason')}); rolled back all changes.",
                "gate": gate_res,
            }
    except Exception as exc:
        _rollback()
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "stage": "apply",
            "rolled_back": True,
            "default_action": DEFAULT_DIGEST_ACTION,
            "rule_id": rule_id,
            "error": str(exc),
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "dry_run": False,
        "rolled_back": False,
        "default_action": DEFAULT_DIGEST_ACTION,
        "rule_id": rule_id,
        "kind": kind,
        "origin": "pure_spec" if is_pure_spec else "clause",
        "source_mode": "pure_spec" if is_pure_spec else "clause",
        "source_file": eff_source_file,
        "ir_sha256": compile_res["ir_sha256"],
        "validator_path": val_rel,
        "test_path": test_rel,
        "finding_path": finding_rel,
        "ledger_path": str(lp),
        "compile": compile_res,
        "mutation": mut_res,
        "verification": ver_res,
        "gate": gate_res,
        "gate_receipt": gate_res.get("gate_receipt"),
        "next_step": gate_res.get("next_step"),
    }


def _verify_operator_authorization(
    *,
    action: str,
    rule_id: str,
    ir_sha256: str,
    unlock_envelope_path: Optional[Union[str, Path]] = None,
    approval_token_file: Optional[Union[str, Path]] = None,
    now_ts: Optional[float] = None,
    stdin_stream: Optional[Any] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Enforce operator authorization for `promote` / `demote`.

    Valid channels:
      1. Active signed G6 unlock envelope (`--unlock-envelope` or `VESPER_UNLOCK_ENVELOPE`)
      2. Read-only CI approval token file (`--approval-token-file`) bound to `rule_id` + `ir_sha256`
      3. Interactive TTY confirmation requiring exact typed `<rule_id>`

    Unauthenticated non-TTY calls fail closed.
    Returns `(channel_or_none, error_or_none)`.
    """
    eff_now = float(time.time() if now_ts is None else now_ts)
    env_path_raw = (
        str(unlock_envelope_path).strip()
        if unlock_envelope_path is not None and str(unlock_envelope_path).strip()
        else os.environ.get("VESPER_UNLOCK_ENVELOPE", "").strip()
    )

    # 1. Signed G6 unlock envelope
    if env_path_raw:
        ep = _lexical_abs_path(env_path_raw)
        if ep.is_symlink() or not ep.is_file():
            return None, f"Unlock envelope must be an existing regular non-symlink file: {ep}"
        try:
            env_obj = json.loads(ep.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return None, f"Invalid unlock envelope JSON: {exc}"
        crypto = _load_redline_crypto()
        req_act = crypto.PROMOTE_RULE_ACTION if action == "promote" else crypto.DEMOTE_RULE_ACTION
        ok, msg = crypto.verify_unlock_envelope(
            env_obj,
            rule_id,
            ir_sha256,
            None,
            eff_now,
            allow_delete_grant=False,
            required_action=req_act,
        )
        if not ok:
            return None, f"Unlock envelope verification failed: {msg}"
        return "envelope", None

    # 2. Read-only CI approval token file bound to same rule_id + ir_sha256
    if approval_token_file is not None and str(approval_token_file).strip():
        tp = _lexical_abs_path(approval_token_file)
        try:
            lst = os.lstat(tp)
        except OSError:
            return None, f"Approval token file missing or unreadable: {tp}"
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            return None, f"Approval token file must be a regular non-symlink file: {tp}"
        if lst.st_uid != os.getuid():
            return None, f"Approval token file ownership mismatch: {tp}"
        if (lst.st_mode & 0o222) != 0:
            return None, (
                f"Approval token file must be read-only (mode 0400/0444, no write bits): {tp}"
            )
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(tp), open_flags)
            try:
                raw_tok = os.read(fd, 65536)
            finally:
                os.close(fd)
            tok_doc = json.loads(raw_tok.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"Invalid approval token JSON: {exc}"
        if not isinstance(tok_doc, dict):
            return None, "Approval token root must be a JSON object"
        tok_rid = tok_doc.get("rule_id")
        tok_sha = tok_doc.get("ir_sha256")
        tok_act = tok_doc.get("action", "promote")
        if tok_rid != rule_id:
            return None, f"Approval token rule_id mismatch (expected={rule_id!r}, got={tok_rid!r})"
        if tok_act != action:
            return None, f"Approval token action mismatch (expected={action!r}, got={tok_act!r})"
        if not isinstance(tok_sha, str) or not _HEX64_RE.fullmatch(tok_sha.lower()):
            return None, "Approval token missing valid 64-hex ir_sha256"
        if not hmac.compare_digest(tok_sha.lower(), ir_sha256.lower()):
            return None, "Approval token ir_sha256 does not match current rule IR"
        exp = tok_doc.get("expires_at")
        if exp is not None:
            if isinstance(exp, bool) or not isinstance(exp, (int, float)) or eff_now >= float(exp):
                return None, "Approval token has expired"
        return "ci_token", None

    # 3. Interactive TTY confirmation
    stream = sys.stdin if stdin_stream is None else stdin_stream
    is_tty = bool(hasattr(stream, "isatty") and stream.isatty())
    if not is_tty:
        return None, (
            f"Refusing unauthenticated non-TTY {action} for rule {rule_id!r} (fail-closed). "
            "Run interactively in a TTY, supply a signed --unlock-envelope (or VESPER_UNLOCK_ENVELOPE), "
            "or provide a read-only --approval-token-file bound to ir_sha256."
        )
    sys.stderr.write(
        f"Confirm {action} of rule {rule_id!r} (ir={ir_sha256[:12]}) by typing exact rule_id: "
    )
    sys.stderr.flush()
    typed = stream.readline()
    if not isinstance(typed, str) or typed.strip() != rule_id:
        return None, f"Interactive TTY confirmation did not match rule_id {rule_id!r}"
    return "tty", None


def promote_rule(
    ledger_path: Union[str, Path],
    rule_id: str,
    *,
    gate_receipt_path: Union[str, Path],
    repo_dir: Optional[Union[str, Path]] = None,
    unlock_envelope_path: Optional[Union[str, Path]] = None,
    approval_token_file: Optional[Union[str, Path]] = None,
    now_ts: Optional[float] = None,
    stdin_stream: Optional[Any] = None,
) -> Dict[str, Any]:
    """Explicitly promote a verified-gate rule from `pending` -> `verified` with operator auth."""
    lp = _lexical_abs_path(ledger_path)
    ledger_doc, load_err = _load_ledger_json(lp)
    if load_err is not None or ledger_doc is None:
        return {"ok": False, "rule_id": rule_id, "error": load_err or "Unable to load ledger"}
    rules = ledger_doc.get("rules")
    if ledger_doc.get("schema_version") != SCHEMA_VERSION or not isinstance(rules, list):
        return {"ok": False, "rule_id": rule_id, "error": "Invalid rule ledger schema"}

    target_idx: Optional[int] = None
    target_rule: Optional[Dict[str, Any]] = None
    for idx, entry in enumerate(rules):
        if isinstance(entry, dict) and entry.get("rule_id") == rule_id:
            target_idx = idx
            target_rule = entry
            break
    if target_idx is None or target_rule is None:
        return {"ok": False, "rule_id": rule_id, "error": f"Rule {rule_id!r} not found in ledger"}
    if target_rule.get("codifiable") is not True:
        return {"ok": False, "rule_id": rule_id, "error": f"Rule {rule_id!r} is non-codifiable and cannot be promoted"}

    # Verify canonical IR and ir_sha256
    ir_obj = target_rule.get("ir")
    ir_sha = target_rule.get("ir_sha256")
    if not isinstance(ir_obj, dict) or not isinstance(ir_sha, str) or not _HEX64_RE.fullmatch(ir_sha):
        return {"ok": False, "rule_id": rule_id, "error": "Rule is missing canonical IR or valid ir_sha256"}
    try:
        canonical_ir = build_canonical_ir(ir_obj.get("kind"), ir_obj.get("params"))
    except ValueError as exc:
        return {"ok": False, "rule_id": rule_id, "error": f"Invalid rule IR: {exc}"}
    expected_ir_sha = compute_ir_sha256(canonical_ir)
    if ir_obj != canonical_ir or not hmac.compare_digest(ir_sha, expected_ir_sha):
        return {
            "ok": False,
            "rule_id": rule_id,
            "error": f"IR SHA-256 mismatch (recorded={ir_sha}, actual={expected_ir_sha})",
        }

    binding_err = _spec_binding_error(target_rule)
    if binding_err is not None:
        return {"ok": False, "rule_id": rule_id, "error": f"Rule spec drifted: {binding_err}"}
    if target_rule.get("status", "pending") not in ("pending", "verified"):
        return {
            "ok": False,
            "rule_id": rule_id,
            "status": target_rule.get("status"),
            "error": f"Only pending rules can be promoted (status={target_rule.get('status')!r})",
        }

    # Load and strictly verify bound gate_receipt
    rp = _lexical_abs_path(gate_receipt_path)
    try:
        rlst = os.lstat(rp)
    except OSError:
        return {"ok": False, "rule_id": rule_id, "error": f"Gate receipt missing or unreadable: {rp}"}
    if stat.S_ISLNK(rlst.st_mode) or not stat.S_ISREG(rlst.st_mode):
        return {"ok": False, "rule_id": rule_id, "error": f"Gate receipt must be a regular non-symlink file: {rp}"}
    try:
        receipt_bytes = rp.read_bytes()
        receipt_raw = json.loads(receipt_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"ok": False, "rule_id": rule_id, "error": f"Invalid gate receipt JSON: {exc}"}
    if not isinstance(receipt_raw, dict):
        return {"ok": False, "rule_id": rule_id, "error": "Gate receipt root must be a JSON object"}

    if "receipts" in receipt_raw and isinstance(receipt_raw["receipts"], dict):
        receipt_doc = receipt_raw["receipts"].get(rule_id)
        if not isinstance(receipt_doc, dict):
            return {"ok": False, "rule_id": rule_id, "error": f"Gate receipt bundle missing entry for {rule_id!r}"}
    else:
        receipt_doc = receipt_raw

    if receipt_doc.get("verdict") != "PASS":
        return {"ok": False, "rule_id": rule_id, "error": f"Gate receipt verdict is not PASS ({receipt_doc.get('verdict')!r})"}
    if receipt_doc.get("rule_id") != rule_id:
        return {
            "ok": False,
            "rule_id": rule_id,
            "error": f"Gate receipt rule_id mismatch (expected={rule_id!r}, got={receipt_doc.get('rule_id')!r})",
        }

    # Verify exact current spec_sha256, ir_sha256, and validator_sha256 (reject stale/replayed/mismatched receipts)
    rule_spec_sha = target_rule.get("spec_sha256")
    if not isinstance(rule_spec_sha, str) and isinstance(target_rule.get("rule_spec"), dict):
        rule_spec_sha = compute_spec_sha256(target_rule["rule_spec"])
    rec_spec_sha = receipt_doc.get("spec_sha256")
    if not isinstance(rule_spec_sha, str) or not isinstance(rec_spec_sha, str) or not hmac.compare_digest(rec_spec_sha, rule_spec_sha):
        return {"ok": False, "rule_id": rule_id, "error": "Gate receipt spec_sha256 mismatch (stale or replayed receipt)"}

    rec_ir_sha = receipt_doc.get("ir_sha256")
    if not isinstance(rec_ir_sha, str) or not hmac.compare_digest(rec_ir_sha, expected_ir_sha):
        return {"ok": False, "rule_id": rule_id, "error": "Gate receipt ir_sha256 mismatch (stale or replayed receipt)"}

    rule_val_sha = target_rule.get("validator_sha256")
    rec_val_sha = receipt_doc.get("validator_sha256")
    if not isinstance(rule_val_sha, str) or not isinstance(rec_val_sha, str) or not hmac.compare_digest(rec_val_sha, rule_val_sha):
        return {"ok": False, "rule_id": rule_id, "error": "Gate receipt validator_sha256 mismatch (stale or replayed receipt)"}

    # If repo_dir is supplied, also verify live validator file bytes match validator_sha256
    if repo_dir is not None:
        repo_root = Path(repo_dir).expanduser().resolve()
        val_res, val_err_c, val_err_d = _resolve_repo_file(repo_root, target_rule.get("validator_path"))
        if val_err_c is not None or val_res is None:
            return {"ok": False, "rule_id": rule_id, "error": f"Validator missing/invalid on disk: {val_err_d}"}
        actual_val_sha = compute_file_sha256(val_res)
        if not hmac.compare_digest(actual_val_sha, rule_val_sha):
            return {"ok": False, "rule_id": rule_id, "error": "Validator on disk drifted since gate receipt"}

    # Enforce operator authorization
    promoted_by, auth_err = _verify_operator_authorization(
        action="promote",
        rule_id=rule_id,
        ir_sha256=expected_ir_sha,
        unlock_envelope_path=unlock_envelope_path,
        approval_token_file=approval_token_file,
        now_ts=now_ts,
        stdin_stream=stdin_stream,
    )
    if auth_err is not None or promoted_by is None:
        return {"ok": False, "rule_id": rule_id, "status": target_rule.get("status", "pending"), "error": auth_err}

    promoted_at = _utc_now_iso(now_ts)
    evidence_sha256 = hashlib.sha256(receipt_bytes).hexdigest()

    updated_rule = dict(target_rule)
    updated_rule["status"] = "verified"
    updated_rule["promoted_by"] = promoted_by
    updated_rule["promoted_at"] = promoted_at
    updated_rule["evidence_sha256"] = evidence_sha256
    updated_rule["ir_sha256"] = expected_ir_sha

    new_rules = list(rules)
    new_rules[target_idx] = updated_rule
    new_ledger = dict(ledger_doc)
    new_ledger["rules"] = new_rules
    _atomic_write_json_file(lp, new_ledger)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "rule_id": rule_id,
        "status": "verified",
        "promoted_by": promoted_by,
        "promoted_at": promoted_at,
        "evidence_sha256": evidence_sha256,
        "ir_sha256": expected_ir_sha,
        "ledger_path": str(lp),
    }


def demote_rule(
    ledger_path: Union[str, Path],
    rule_id: str,
    *,
    unlock_envelope_path: Optional[Union[str, Path]] = None,
    approval_token_file: Optional[Union[str, Path]] = None,
    now_ts: Optional[float] = None,
    stdin_stream: Optional[Any] = None,
) -> Dict[str, Any]:
    """Explicitly demote a rule from `verified` -> `pending` with the same operator authorization."""
    lp = _lexical_abs_path(ledger_path)
    ledger_doc, load_err = _load_ledger_json(lp)
    if load_err is not None or ledger_doc is None:
        return {"ok": False, "rule_id": rule_id, "error": load_err or "Unable to load ledger"}
    rules = ledger_doc.get("rules")
    if ledger_doc.get("schema_version") != SCHEMA_VERSION or not isinstance(rules, list):
        return {"ok": False, "rule_id": rule_id, "error": "Invalid rule ledger schema"}

    target_idx: Optional[int] = None
    target_rule: Optional[Dict[str, Any]] = None
    for idx, entry in enumerate(rules):
        if isinstance(entry, dict) and entry.get("rule_id") == rule_id:
            target_idx = idx
            target_rule = entry
            break
    if target_idx is None or target_rule is None:
        return {"ok": False, "rule_id": rule_id, "error": f"Rule {rule_id!r} not found in ledger"}

    ir_sha = target_rule.get("ir_sha256")
    if not isinstance(ir_sha, str) or not _HEX64_RE.fullmatch(ir_sha):
        if isinstance(target_rule.get("ir"), dict):
            ir_sha = compute_ir_sha256(target_rule["ir"])
        else:
            ir_sha = hashlib.sha256(rule_id.encode("utf-8")).hexdigest()

    demoted_by, auth_err = _verify_operator_authorization(
        action="demote",
        rule_id=rule_id,
        ir_sha256=ir_sha,
        unlock_envelope_path=unlock_envelope_path,
        approval_token_file=approval_token_file,
        now_ts=now_ts,
        stdin_stream=stdin_stream,
    )
    if auth_err is not None or demoted_by is None:
        return {"ok": False, "rule_id": rule_id, "status": target_rule.get("status"), "error": auth_err}

    demoted_at = _utc_now_iso(now_ts)
    updated_rule = dict(target_rule)
    updated_rule["status"] = "pending"
    updated_rule["demoted_by"] = demoted_by
    updated_rule["demoted_at"] = demoted_at

    new_rules = list(rules)
    new_rules[target_idx] = updated_rule
    new_ledger = dict(ledger_doc)
    new_ledger["rules"] = new_rules
    _atomic_write_json_file(lp, new_ledger)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "rule_id": rule_id,
        "status": "pending",
        "demoted_by": demoted_by,
        "demoted_at": demoted_at,
        "ir_sha256": ir_sha,
        "ledger_path": str(lp),
    }


def show_rule(
    ledger_path: Union[str, Path],
    rule_id: str,
) -> Dict[str, Any]:
    """Inspect one rule's origin, status, canonical IR, hashes, and enforcement scope."""
    lp = _lexical_abs_path(ledger_path)
    ledger_doc, load_err = _load_ledger_json(lp)
    if load_err is not None or ledger_doc is None:
        return {"ok": False, "rule_id": rule_id, "error": load_err or "Unable to load ledger"}
    rules = ledger_doc.get("rules")
    if not isinstance(rules, list):
        return {"ok": False, "rule_id": rule_id, "error": "Invalid rule ledger schema"}

    for entry in rules:
        if isinstance(entry, dict) and entry.get("rule_id") == rule_id:
            ir_obj = entry.get("ir")
            kind = ir_obj.get("kind") if isinstance(ir_obj, dict) else (
                entry.get("rule_spec", {}).get("kind") if isinstance(entry.get("rule_spec"), dict) else None
            )
            if entry.get("codifiable") is not True:
                scope = "prose_only"
            elif kind in RUNTIME_ENFORCEABLE_KINDS:
                scope = "runtime_g8"
            else:
                scope = "offline_only"
            origin = "pure_spec" if entry.get("origin") == "pure_spec" or entry.get("source_file") is None else "clause"
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": True,
                "rule_id": rule_id,
                "title": entry.get("title"),
                "origin": origin,
                "source_mode": entry.get("source_mode", origin),
                "source_file": entry.get("source_file"),
                "line_start": entry.get("line_start"),
                "line_end": entry.get("line_end"),
                "status": entry.get("status"),
                "codifiable": entry.get("codifiable"),
                "enforcement_scope": scope,
                "enforced_at_runtime": bool(entry.get("status") == "verified" and scope == "runtime_g8"),
                "kind": kind,
                "ir": ir_obj,
                "ir_sha256": entry.get("ir_sha256"),
                "spec_sha256": entry.get("spec_sha256"),
                "validator_path": entry.get("validator_path"),
                "validator_sha256": entry.get("validator_sha256"),
                "evaporation_check": entry.get("evaporation_check", "skipped" if origin == "pure_spec" else "enabled"),
                "promoted_by": entry.get("promoted_by"),
                "promoted_at": entry.get("promoted_at"),
                "evidence_sha256": entry.get("evidence_sha256"),
                "demoted_by": entry.get("demoted_by"),
                "demoted_at": entry.get("demoted_at"),
                "ledger_path": str(lp),
            }

    return {"ok": False, "rule_id": rule_id, "error": f"Rule {rule_id!r} not found in ledger"}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VesperOS Zero-LLM Deterministic Prompt-to-Code Rule Scanner, Compiler, Mutation Gate & Drift Detector."
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_ver = sub.add_parser("verify", help="Verify rule_ledger.json schema, containment, and 1-byte drift.")
    p_ver.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_ver.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_ver.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_gate = sub.add_parser("gate", help="Verify ledger, run AST mutation testing, and gate codifiable findings with immutable test_paths.")
    p_gate.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_gate.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_gate.add_argument("--base-ref", type=str, default="HEAD", help="Git base ref for isolated arbitration.")
    net_g = p_gate.add_mutually_exclusive_group()
    net_g.add_argument("--sandbox-no-net", action="store_true", default=False, help="Require no-network sandboxing.")
    net_g.add_argument("--allow-network", action="store_true", default=False, help="Allow network access during arbitration.")
    p_gate.add_argument(
        "--sandbox-fallback",
        choices=("auto", "fail-closed", "allow-unsafe"),
        default="auto",
        help="Behavior when live sandbox probe fails.",
    )
    p_gate.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Execution supervision mode.",
    )
    p_gate.add_argument(
        "--runner",
        choices=("auto", "seatbelt", "bwrap", "srt"),
        default="auto",
        help="Sandbox runner implementation.",
    )
    p_gate.add_argument("--skip-mutation", action="store_true", default=False, help="Skip AST mutation gate (legacy smoke checks only).")
    p_gate.add_argument("--min-mutation-score", type=float, default=0.80, help="Minimum AST mutation kill score (default: 0.80).")
    p_gate.add_argument("--receipt-out", type=Path, default=None, help="Optional output path to write bound gate_receipt JSON.")
    p_gate.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_hash = sub.add_parser("hash-slice", help="Compute deterministic LF-normalized SHA-256 of a 1-based line slice.")
    p_hash.add_argument("--file", type=Path, required=True, help="Target source file.")
    p_hash.add_argument("--line-start", type=int, required=True, help="1-based inclusive start line.")
    p_hash.add_argument("--line-end", type=int, required=True, help="1-based inclusive end line.")
    p_hash.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_scan = sub.add_parser("scan", help="Run 3-bucket workspace/host prose audit, or scan an explicit Markdown prompt file.")
    p_scan.add_argument("prompt_file", nargs="?", type=Path, default=None, help="Optional Markdown prompt file to scan.")
    p_scan.add_argument("--repo", type=Path, default=None, help="Optional repository root for relative paths.")
    p_scan.add_argument("--diff", action="store_true", default=False, help="Show read-only '-' removable preview lines.")
    p_scan.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace rule files only.")
    p_scan.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_comp = sub.add_parser("compile", help="Compile a declarative mechanical rule_spec JSON into stdlib validator and unittest suite.")
    p_comp.add_argument("--spec", type=Path, required=True, help="Path to declarative rule_spec JSON file.")
    p_comp.add_argument("--rule-id", type=str, required=True, help="Unique rule identifier.")
    p_comp.add_argument("--validator-out", type=Path, required=True, help="Output repo-relative validator Python path.")
    p_comp.add_argument("--test-out", type=Path, required=True, help="Output repo-relative unittest Python path.")
    p_comp.add_argument("--finding-out", type=Path, default=None, help="Optional output path for finding.json.")
    p_comp.add_argument("--source-file", type=str, default=None, help="Source prompt file path.")
    p_comp.add_argument("--line-start", type=int, default=1, help="1-based inclusive start line.")
    p_comp.add_argument("--line-end", type=int, default=1, help="1-based inclusive end line.")
    p_comp.add_argument("--title", type=str, default=None, help="Optional human-readable rule title.")
    p_comp.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_comp.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_mut = sub.add_parser("mutate", help="Run pure-stdlib AST hollow-validator lint and mutation testing.")
    p_mut.add_argument("--validator", type=Path, required=True, help="Validator Python file path.")
    p_mut.add_argument("--test", type=Path, action="append", required=True, dest="tests", help="Test file path (repeatable).")
    p_mut.add_argument("--min-score", type=float, default=0.80, help="Minimum mutation score in (0, 1.0].")
    p_mut.add_argument("--timeout", type=float, default=15.0, help="Per-mutant timeout in seconds.")
    p_mut.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_mut.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_rep = sub.add_parser("report", help="Print dual-ledger displacement receipt, or quantify shrinkage from --ledger.")
    p_rep.add_argument("--ledger", type=Path, default=None, help="Optional path to rule_ledger.json.")
    p_rep.add_argument("--baseline-bytes", type=int, default=None, help="Optional pre-shrink prompt byte total.")
    p_rep.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_rep.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace rule files only.")
    p_rep.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_init = sub.add_parser("init-spec", help="Generate a starter declarative rule_spec JSON template.")
    p_init.add_argument("--kind", choices=sorted(DECLARATIVE_RULE_KINDS), default="forbid_path", help="Declarative rule kind.")
    p_init.add_argument("--output", type=Path, default=None, help="Optional output file path.")
    p_init.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_apply = sub.add_parser("apply", help="Transactionally compile, mutate, register, verify, and gate a declarative rule spec.")
    p_apply.add_argument("--spec", type=Path, required=True, help="Path to declarative rule_spec JSON file.")
    p_apply.add_argument("--repo", type=Path, required=True, help="Target repository directory.")
    p_apply.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_apply.add_argument("--out-dir", type=Path, default=None, help="Optional repo-relative output directory.")
    p_apply.add_argument("--source-file", type=str, default=None, help="Explicit repo-relative source prompt file path.")
    p_apply.add_argument("--no-source", "--pure-spec", action="store_true", default=False, dest="no_source", help="Register rule in sourceless pure-spec mode (skips clause-evaporation check).")
    p_apply.add_argument("--receipt-out", type=Path, default=None, help="Optional output path to write bound gate_receipt JSON.")
    p_apply.add_argument("--dry-run", action="store_true", default=False, help="Preview plan without writing files.")
    p_apply.add_argument("--min-mutation-score", type=float, default=0.80, help="Minimum AST mutation kill score (default: 0.80).")
    p_apply.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_prom = sub.add_parser("promote", help="Explicitly promote a gated rule from pending to verified (requires TTY, unlock envelope, or read-only CI token).")
    p_prom.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_prom.add_argument("--rule-id", type=str, required=True, help="Rule identifier to promote.")
    p_prom.add_argument("--gate-receipt", type=Path, required=True, help="Path to bound gate_receipt JSON.")
    p_prom.add_argument("--repo", type=Path, default=None, help="Optional repository directory for live validator verification.")
    p_prom.add_argument("--unlock-envelope", type=Path, default=None, help="Optional signed G6 unlock envelope path.")
    p_prom.add_argument("--approval-token-file", type=Path, default=None, help="Optional read-only CI approval token file bound to ir_sha256.")
    p_prom.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_dem = sub.add_parser("demote", help="Explicitly demote a verified rule back to pending (requires operator auth).")
    p_dem.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_dem.add_argument("--rule-id", type=str, required=True, help="Rule identifier to demote.")
    p_dem.add_argument("--unlock-envelope", type=Path, default=None, help="Optional signed G6 unlock envelope path.")
    p_dem.add_argument("--approval-token-file", type=Path, default=None, help="Optional read-only CI approval token file bound to ir_sha256.")
    p_dem.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_show = sub.add_parser("show", help="Inspect one rule's origin, status, canonical IR, hashes, and enforcement scope.")
    p_show.add_argument("rule_id", type=str, help="Rule identifier to inspect.")
    p_show.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_show.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.action == "hash-slice":
        try:
            digest = compute_line_slice_sha256(args.file, args.line_start, args.line_end)
        except Exception as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
            else:
                print(f"error: {exc}", file=sys.stderr)
            return 1
        if args.as_json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "file": str(args.file),
                        "line_start": args.line_start,
                        "line_end": args.line_end,
                        "sha256": digest,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(digest)
        return 0

    if args.action == "verify":
        res = verify_ledger(args.ledger, args.repo)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            status = "CLEAN" if res["ok"] else "DRIFTED/INVALID"
            print(
                f"Rule Ledger {status}: {res['clean_rules']}/{res['total_rules']} clean "
                f"(codifiable={res['codifiable_rules']}, prose_only={res['prose_only_rules']}, "
                f"findings={len(res['findings'])})"
            )
        return 0 if res["ok"] else 1

    if args.action == "scan":
        if args.prompt_file is None:
            rr_spec = importlib.util.spec_from_file_location("vesper_rule_receipt", str(Path(__file__).resolve().parent / "rule_receipt.py"))
            rr_mod = importlib.util.module_from_spec(rr_spec)  # type: ignore[arg-type]
            rr_spec.loader.exec_module(rr_mod)  # type: ignore[union-attr]
            res = rr_mod.build_rules_receipt(args.repo or Path("."), workspace_only=args.workspace_only)
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.as_json else rr_mod.format_rules_ascii(res, show_diff=args.diff))
            return 0
        res = scan_prompt_rules(args.prompt_file, args.repo)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"Scanned {res['prompt_file']} ({res['total_prompt_bytes']} B): "
                f"{res['mechanical_clauses']} mechanical ({res['mechanical_bytes']} B reducible), "
                f"{res['judgment_clauses']} judgment ({res['judgment_bytes']} B preserved)"
            )
        return 0

    if args.action == "compile":
        spec_obj = json.loads(args.spec.read_text(encoding="utf-8"))
        res = compile_rule_spec(
            spec_obj,
            rule_id=args.rule_id,
            validator_out=args.validator_out,
            test_out=args.test_out,
            finding_out=args.finding_out,
            repo_dir=args.repo,
            source_file=args.source_file,
            line_start=args.line_start,
            line_end=args.line_end,
            title=args.title,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"Compiled {res['rule_id']} ({res['kind']}) -> {res['validator_path']} + {res['test_path']}")
        return 0

    if args.action == "mutate":
        mt_mod = _load_mutation_tester()
        res = mt_mod.run_ast_mutation_test(
            args.validator,
            args.tests,
            args.repo,
            min_score=args.min_score,
            timeout_sec=args.timeout,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"Mutation Gate {res['status']}: score={res['mutation_score']:.2%} "
                f"({res['killed']}/{res['total_mutants']} killed, min={res['min_score']:.2%})"
            )
        return 0 if res["ok"] else 1

    if args.action == "init-spec":
        res = init_rule_spec(kind=args.kind, output_path=args.output)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(res["spec"], ensure_ascii=False, indent=2))
        return 0

    if args.action == "apply":
        res = apply_rule_spec(
            args.spec,
            repo_dir=args.repo,
            ledger_path=args.ledger,
            out_dir=args.out_dir,
            dry_run=args.dry_run,
            min_mutation_score=args.min_mutation_score,
            source_file=args.source_file,
            no_source=args.no_source,
            receipt_out=args.receipt_out,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res["ok"]:
                print(
                    f"Applied {res['rule_id']} ({res['kind']}) -> {res['validator_path']} + {res['test_path']} "
                    f"[{res['default_action']}]"
                )
            else:
                print(f"error ({res.get('stage')}): {res.get('error')} (rolled_back={res.get('rolled_back')})", file=sys.stderr)
        return 0 if res["ok"] else 1

    if args.action == "promote":
        res = promote_rule(
            args.ledger,
            args.rule_id,
            gate_receipt_path=args.gate_receipt,
            repo_dir=args.repo,
            unlock_envelope_path=args.unlock_envelope,
            approval_token_file=args.approval_token_file,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res["ok"]:
                print(f"Promoted {res['rule_id']} -> verified (by={res['promoted_by']}, ir={res['ir_sha256'][:12]})")
            else:
                print(f"error: {res.get('error')}", file=sys.stderr)
        return 0 if res["ok"] else 1

    if args.action == "demote":
        res = demote_rule(
            args.ledger,
            args.rule_id,
            unlock_envelope_path=args.unlock_envelope,
            approval_token_file=args.approval_token_file,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res["ok"]:
                print(f"Demoted {res['rule_id']} -> pending (by={res['demoted_by']})")
            else:
                print(f"error: {res.get('error')}", file=sys.stderr)
        return 0 if res["ok"] else 1

    if args.action == "show":
        res = show_rule(args.ledger, args.rule_id)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res["ok"]:
                print(
                    f"{res['rule_id']} [{res['status']}] kind={res['kind']} origin={res['origin']} "
                    f"scope={res['enforcement_scope']} ir={str(res.get('ir_sha256') or '')[:12]}"
                )
            else:
                print(f"error: {res.get('error')}", file=sys.stderr)
        return 0 if res["ok"] else 1

    if args.action == "report":
        if args.ledger is None:
            rr_spec = importlib.util.spec_from_file_location("vesper_rule_receipt", str(Path(__file__).resolve().parent / "rule_receipt.py"))
            rr_mod = importlib.util.module_from_spec(rr_spec)  # type: ignore[arg-type]
            rr_spec.loader.exec_module(rr_mod)  # type: ignore[union-attr]
            res = rr_mod.build_rules_receipt(args.repo or Path("."), workspace_only=args.workspace_only)
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.as_json else rr_mod.format_rules_ascii(res))
            return 0
        res = report_ledger_savings(args.ledger, args.repo, baseline_bytes=args.baseline_bytes)
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if not res.get("ok"):
                print(f"error: {res.get('error')}", file=sys.stderr)
                return 1
            print(
                f"Prompt Savings Report: saved={res['bytes_saved']} B "
                f"(~{res['est_tokens_saved_per_turn']} tokens/turn, ~{res['est_tokens_saved_100_turns']} / 100 turns; "
                f"method={res['estimate_method']})"
            )
        return 0 if res.get("ok") else 1

    # gate
    ha_mod = _load_heal_arbiter()
    eff_no_net: Optional[bool]
    if args.sandbox_no_net:
        eff_no_net = True
    elif args.allow_network:
        eff_no_net = False
    else:
        eff_no_net = None

    unattended_opt: Optional[bool]
    if args.mode == "unattended":
        unattended_opt = True
    elif args.mode == "interactive":
        unattended_opt = False
    else:
        unattended_opt = None

    runner = ha_mod.resolve_sandbox_runner(args.runner)
    res = gate_ledger(
        args.ledger,
        args.repo,
        base_ref=args.base_ref,
        sandbox_no_net=eff_no_net,
        sandbox_fallback_policy=args.sandbox_fallback,
        unattended=unattended_opt,
        runner_adapter=runner,
        run_mutation=not args.skip_mutation,
        min_mutation_score=args.min_mutation_score,
        receipt_out=args.receipt_out,
    )
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res["digest"]["markdown"])
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
