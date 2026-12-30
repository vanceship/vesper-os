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
import hashlib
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
        "source_file",
        "line_start",
        "line_end",
        "source_sha256",
        "codifiable",
        "non_codifiable_reason",
        "validator_path",
        "validator_sha256",
        "test_paths",
        "finding_path",
        "status",
    }
)
_VALID_STATUSES: frozenset[str] = frozenset({"pending", "verified", "drifted", "rejected"})
_LINE_SEP_RE = re.compile(r"[\r\n\t]+")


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

    line1 = _clean_single_line(
        f"1. Rule Ledger: {clean}/{total} clean ({codifiable} codifiable, {prose_only} prose-only); "
        f"findings {adopted}/{gated} ADOPTED"
    )
    line2 = _clean_single_line(
        f"2. Drift & Tamper Gate: {drifted} drifted/invalid rules, {rejected} rejected, {dropped} dropped "
        f"(test_paths locked as immutable_paths)"
    )

    findings = verification.get("findings") or []
    if not verification.get("ok"):
        first_f = findings[0] if findings else {"rule_id": "ledger", "code": "LEDGER_INVALID"}
        line3 = _clean_single_line(
            f"3. Action ({DEFAULT_DIGEST_ACTION}): Blocked by [{first_f.get('rule_id')}] "
            f"{first_f.get('code')}; fix drift before human review"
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

        line_start = rule.get("line_start")
        line_end = rule.get("line_end")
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
                    "path": str(rule.get("source_file", "")),
                }
            )

        src_sha = rule.get("source_sha256")
        valid_src_sha = isinstance(src_sha, str) and bool(_HEX64_RE.fullmatch(src_sha))
        if not valid_src_sha:
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": "SCHEMA_VALIDATION_ERROR",
                    "detail": "Field 'source_sha256' must be 64 lowercase hex characters",
                    "path": str(rule.get("source_file", "")),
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

        # Resolve and verify source_file + source_sha256
        source_file_raw = rule.get("source_file")
        src_resolved, src_err_code, src_err_detail = _resolve_repo_file(repo_root, source_file_raw)
        if src_err_code is not None or src_resolved is None:
            mapped_code = "MISSING_SOURCE_FILE" if src_err_code == "MISSING_FILE" else (src_err_code or "MISSING_SOURCE_FILE")
            rule_findings.append(
                {
                    "rule_id": rule_id_label,
                    "code": mapped_code,
                    "detail": src_err_detail or "Source file invalid or missing",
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
                rule_findings.append(
                    {
                        "rule_id": rule_id_label,
                        "code": mapped_val_code,
                        "detail": val_err_detail or "Validator file invalid or missing",
                        "path": str(val_path_raw),
                    }
                )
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
                        rule_findings.append(
                            {
                                "rule_id": rule_id_label,
                                "code": mapped_tp,
                                "detail": tp_err_detail or "Test file invalid or missing",
                                "path": str(tp),
                            }
                        )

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


def gate_ledger(
    ledger_path: Union[str, Path],
    repo_dir: Union[str, Path],
    *,
    base_ref: str = "HEAD",
    sandbox_no_net: Optional[bool] = None,
    sandbox_fallback_policy: str = "auto",
    unattended: Optional[bool] = None,
    runner_adapter: Optional[Any] = None,
) -> Dict[str, Any]:
    """Verify the rule ledger fail-closed, arbitrate codifiable findings with immutable test_paths, and emit a HOLD morning digest."""
    verification, data, repo_root = _read_verified_ledger(ledger_path, repo_dir)
    if not verification["ok"] or data is None:
        digest = _build_morning_digest(verification=verification, arbitration_results=[])
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "reason": "LEDGER_VERIFICATION_FAILED",
            "default_action": DEFAULT_DIGEST_ACTION,
            "verification": verification,
            "arbitration_results": [],
            "digest": digest,
        }

    ha_mod = _load_heal_arbiter()

    arbitration_results: List[Dict[str, Any]] = []
    all_adopted = True

    for rule in data.get("rules", []):
        if not rule.get("codifiable"):
            continue
        if "finding_path" not in rule:
            continue
        finding_rel = str(rule["finding_path"]).strip()
        if not finding_rel:
            continue

        finding_file, fp_err_code, fp_err_detail = _resolve_repo_file(repo_root, finding_rel)
        rule_id = str(rule["rule_id"])
        enforced_immutable = [str(tp).strip() for tp in rule["test_paths"]]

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
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": bool(verification["ok"] and all_adopted),
        "reason": "ALL_GATES_PASSED" if all_adopted else "ARBITRATION_REJECTED_OR_DROPPED",
        "default_action": DEFAULT_DIGEST_ACTION,
        "verification": verification,
        "arbitration_results": arbitration_results,
        "digest": digest,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VesperOS Zero-LLM Deterministic Prompt-to-Code Rule Ledger & Drift Detector."
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_ver = sub.add_parser("verify", help="Verify rule_ledger.json schema, containment, and 1-byte drift.")
    p_ver.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_ver.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_ver.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_gate = sub.add_parser("gate", help="Verify ledger and gate codifiable findings with immutable test_paths.")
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
    p_gate.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

    p_hash = sub.add_parser("hash-slice", help="Compute deterministic LF-normalized SHA-256 of a 1-based line slice.")
    p_hash.add_argument("--file", type=Path, required=True, help="Target source file.")
    p_hash.add_argument("--line-start", type=int, required=True, help="1-based inclusive start line.")
    p_hash.add_argument("--line-end", type=int, required=True, help="1-based inclusive end line.")
    p_hash.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")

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
    )
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res["digest"]["markdown"])
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
