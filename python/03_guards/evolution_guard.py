#!/usr/bin/env python3
"""VesperOS Self-Evolution Guard & Offline Council Verifier (`03_guards/evolution_guard.py`).

Pure-stdlib deterministic verifier implementing 4 hard self-evolution brakes:
  1. Heterogeneous Receipt Gate: verifies host-injected vendor_family metadata
     (normalizing aliases, rejecting self-declared prose or unknown vendors),
     `author_vendor != reviewer_vendor`, `source_sha256` match, `blind_round >= 1`,
     distinct `answer_sha256` digests, and `>= 2` distinct upstream vendor families.
  2. Frozen Hot-Path Lock: locks canonical security-critical paths so even a 1-byte
     change returns `RED_ESCALATE` unless authorized by a valid, unexpired, single-use
     human-signed envelope binding the exact target path and exact new SHA-256 (with
     atomic SQLite WAL nonce consumption preventing replay).
  3. SQLite Anti-Loop Circuit Breaker: tracks consecutive failures keyed by canonical
     target fingerprint `(sorted_normalized_paths, change_class)` — renaming task IDs
     never resets the counter; opens (`CIRCUIT_OPEN`) at `>= 2` failures with cooldown.
  4. 1-Card 3-Line Morning Digest Generator: compact JSON + 3-line Markdown digest
     compatible with `04_cockpit/decision_card.py` constraints, defaulting to
     `HOLD / NO-AUTO-MERGE`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import posixpath
import re
import sqlite3
import stat
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

SCHEMA_VERSION = "1.4.0"

DECISION_ALLOW = "ALLOW"
DECISION_ALLOW_UNLOCKED = "ALLOW_UNLOCKED"
DECISION_DENY = "DENY"
DECISION_RED_ESCALATE = "RED_ESCALATE"
DECISION_CIRCUIT_OPEN = "CIRCUIT_OPEN"

DEFAULT_DIGEST_ACTION = "HOLD / NO-AUTO-MERGE"

FROZEN_HOT_PATHS: frozenset[str] = frozenset(
    {
        "03_guards/redline_guard.py",
        "03_guards/_redline_ast.py",
        "03_guards/_redline_crypto.py",
        "00_constitution/redlines.json",
        "03_guards/evolution_guard.py",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Mirrors `04_cockpit/decision_card.py` half-baked placeholder + multiple-choice constraints exactly.
_HALF_BAKED_RE = re.compile(
    r"(?:\bTODO\b|\bTBD\b|\bFIXME\b|\bWIP\b|<placeholder>|\[待填\]|待补充|待定|未完成|半成品|暂缺|\.{3,}|…{2,})",
    re.IGNORECASE,
)
_CHOICE_LABEL = r"[A-Za-z1-9一二三四五六七八九甲乙丙丁]"
_MULTIPLE_CHOICE_PATTERNS: Tuple["re.Pattern[str]", ...] = (
    re.compile(rf"请(?:选|挑|定)\s*{_CHOICE_LABEL}\s*(?:或|还是|或者|/)\s*{_CHOICE_LABEL}", re.IGNORECASE),
    re.compile(rf"选\s*{_CHOICE_LABEL}\s*(?:还是|或者|或|/)\s*{_CHOICE_LABEL}", re.IGNORECASE),
    re.compile(
        rf"(?:方案|选项|路径|策略)\s*{_CHOICE_LABEL}.*(?:方案|选项|路径|策略)\s*{_CHOICE_LABEL}",
        re.IGNORECASE,
    ),
    re.compile(r"\boption\s*[a1]\b.*\boption\s*[b2]\b", re.IGNORECASE),
    re.compile(
        r"(?:二选一|三选一|多选一|请从以下.*选择|由你决定(?:选|用)?哪个|请决定(?:选|用)?哪个|请问(?:选|用)哪个|请选择方案|自行选择)"
    ),
    re.compile(r"[A-C]\s*/\s*[B-D]\s*选"),
)
_MULTIPLE_CHOICE_RE = _MULTIPLE_CHOICE_PATTERNS[3]
_LINE_SEP_RE = re.compile(r"[\r\n\t\u0085\u2028\u2029]+")

FROZEN_UNLOCK_ACTION = "modify_frozen_path"
# macOS APFS/HFS+ are case-insensitive by default: compare frozen paths case-insensitively.
_FROZEN_BY_CASEFOLD: Dict[str, str] = {p.casefold(): p for p in FROZEN_HOT_PATHS}
_DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent

_VENDOR_PREFIX_RULES: Tuple[Tuple[str, str], ...] = (
    ("openai", "openai"),
    ("gpt", "openai"),
    ("codex", "openai"),
    ("chatgpt", "openai"),
    ("o1", "openai"),
    ("o3", "openai"),
    ("o4", "openai"),
    ("anthropic", "anthropic"),
    ("claude", "anthropic"),
    ("opus", "anthropic"),
    ("sonnet", "anthropic"),
    ("haiku", "anthropic"),
    ("google", "google"),
    ("gemini", "google"),
    ("gemma", "google"),
    ("xai", "xai"),
    ("x-ai", "xai"),
    ("grok", "xai"),
    ("meta", "meta"),
    ("llama", "meta"),
    ("deepseek", "deepseek"),
    ("mistral", "mistral"),
    ("mixtral", "mistral"),
    ("alibaba", "alibaba"),
    ("qwen", "alibaba"),
)

EVOLUTION_LEDGER_SQL = """
CREATE TABLE IF NOT EXISTS consumed_nonces (
    nonce TEXT PRIMARY KEY,
    target_path TEXT NOT NULL,
    new_sha256 TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    consumed_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS circuit_breakers (
    fingerprint TEXT PRIMARY KEY,
    change_class TEXT NOT NULL,
    targets_json TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    cooldown_until REAL NOT NULL DEFAULT 0.0,
    last_reason TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);
"""


class EvolutionGuardError(Exception):
    """Base error for EvolutionGuard."""


def _is_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _assert_not_symlink(path: Path, label: str) -> None:
    if "\x00" in str(path):
        raise EvolutionGuardError(f"{label} contains NUL byte")
    if os.path.lexists(path):
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            raise EvolutionGuardError(f"Refusing symlink for {label}: {path}")


def _open_private_wal_db(db_path: Union[str, Path]) -> Tuple[sqlite3.Connection, Optional[Path]]:
    raw_str = str(db_path)
    if raw_str == ":memory:":
        conn = sqlite3.connect(":memory:", timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.executescript(EVOLUTION_LEDGER_SQL)
        return conn, None

    raw = Path(raw_str).expanduser()
    _assert_not_symlink(raw, "evolution_db")
    resolved = raw.parent.resolve() / raw.name
    for suffix in ("", "-wal", "-shm", "-journal"):
        _assert_not_symlink(Path(str(resolved) + suffix), f"evolution_db{suffix}")

    resolved.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(resolved):
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(resolved), flags, 0o600)
        except FileExistsError:
            _assert_not_symlink(resolved, "evolution_db")
        else:
            os.close(fd)
    try:
        os.chmod(resolved, 0o600)
    except OSError:
        pass

    conn = sqlite3.connect(str(resolved), timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA journal_mode=WAL;").fetchone()
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.executescript(EVOLUTION_LEDGER_SQL)
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(resolved) + suffix)
            if os.path.lexists(p) and not os.path.islink(p):
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
    except Exception:
        conn.close()
        raise
    return conn, resolved


def _verdict(
    decision: str,
    reason_code: str,
    reason: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "decision": decision,
        "allowed": decision in {DECISION_ALLOW, DECISION_ALLOW_UNLOCKED},
        "reason_code": reason_code,
        "reason": reason,
        "details": details or {},
    }


# =============================================================================
# Brake 1: Heterogeneous Receipt Gate
# =============================================================================


def normalize_vendor_family(raw_vendor: object) -> Optional[str]:
    """Normalize host-injected vendor/model string to a canonical upstream family; reject unknowns."""
    if not isinstance(raw_vendor, str):
        return None
    cleaned = raw_vendor.strip().lower()
    if not cleaned or len(cleaned) > 128:
        return None
    # Reject free-form prose / whitespace-containing self-declarations
    if any(ch.isspace() for ch in cleaned):
        return None
    # Handle provider/model format like "openai/gpt-5" or "anthropic:claude-opus"
    head_tokens = re.split(r"[/:\-_.\s]+", cleaned)
    if not head_tokens or not head_tokens[0]:
        return None

    for candidate in (cleaned, head_tokens[0], *head_tokens[:2]):
        for prefix, family in _VENDOR_PREFIX_RULES:
            if candidate == prefix or candidate.startswith(prefix + "-") or candidate.startswith(prefix + ".") or candidate.startswith(prefix + "/"):
                return family
            # Exact compact aliases such as gpt4o, claude3, gemini2, grok3
            if candidate.startswith(prefix) and len(candidate) > len(prefix) and candidate[len(prefix)].isdigit():
                return family
    return None


def verify_council_receipt(
    receipt: Any,
    *,
    expected_source_sha256: Optional[str] = None,
    min_vendor_families: int = 2,
) -> Dict[str, Any]:
    """Deterministically verify an offline heterogeneous multi-vendor council receipt."""
    if not isinstance(receipt, Mapping):
        return _verdict(DECISION_DENY, "MALFORMED_RECEIPT", "Receipt must be a JSON object")

    if receipt.get("metadata_source") != "host_injected":
        return _verdict(
            DECISION_DENY,
            "UNTRUSTED_VENDOR_METADATA",
            "metadata_source must equal 'host_injected'; self-declared prose aliases are rejected",
            {"metadata_source": receipt.get("metadata_source")},
        )

    source_sha = receipt.get("source_sha256")
    if not _is_sha256_hex(source_sha):
        return _verdict(DECISION_DENY, "INVALID_SOURCE_SHA256", "source_sha256 must be 64-hex lowercase")
    if expected_source_sha256 is not None:
        exp = str(expected_source_sha256).strip().lower()
        if not _is_sha256_hex(exp) or source_sha != exp:
            return _verdict(
                DECISION_DENY,
                "SOURCE_SHA256_MISMATCH",
                "Receipt source_sha256 does not match expected source digest",
                {"expected": exp, "actual": source_sha},
            )

    blind_round = receipt.get("blind_round")
    if isinstance(blind_round, bool) or not isinstance(blind_round, int) or blind_round < 1:
        return _verdict(
            DECISION_DENY,
            "BLIND_ROUND_REQUIRED",
            "blind_round must be an integer >= 1",
            {"blind_round": blind_round},
        )

    raw_author = receipt.get("author_vendor")
    raw_reviewer = receipt.get("reviewer_vendor")
    author_family = normalize_vendor_family(raw_author)
    reviewer_family = normalize_vendor_family(raw_reviewer)

    if author_family is None:
        return _verdict(
            DECISION_DENY,
            "UNKNOWN_AUTHOR_VENDOR",
            f"Unrecognized or invalid author_vendor: {raw_author!r}",
        )
    if reviewer_family is None:
        return _verdict(
            DECISION_DENY,
            "UNKNOWN_REVIEWER_VENDOR",
            f"Unrecognized or invalid reviewer_vendor: {raw_reviewer!r}",
        )
    if author_family == reviewer_family:
        return _verdict(
            DECISION_DENY,
            "SAME_VENDOR_FAMILY_DENIED",
            f"Author and reviewer collapsed to the same vendor family: {author_family}",
            {"author_vendor": raw_author, "reviewer_vendor": raw_reviewer, "normalized_family": author_family},
        )

    author_ans = receipt.get("author_answer_sha256")
    reviewer_ans = receipt.get("reviewer_answer_sha256")
    if not _is_sha256_hex(author_ans) or not _is_sha256_hex(reviewer_ans):
        return _verdict(
            DECISION_DENY,
            "INVALID_ANSWER_SHA256",
            "author_answer_sha256 and reviewer_answer_sha256 must be valid 64-hex digests",
        )
    if author_ans == reviewer_ans:
        return _verdict(
            DECISION_DENY,
            "DUPLICATE_ANSWER_HASH",
            "author_answer_sha256 and reviewer_answer_sha256 must be distinct",
        )

    families: Set[str] = {author_family, reviewer_family}
    seen_answers: Set[str] = {str(author_ans), str(reviewer_ans)}

    participants = receipt.get("participants")
    if participants is not None:
        if not isinstance(participants, list):
            return _verdict(DECISION_DENY, "MALFORMED_PARTICIPANTS", "participants must be a list")
        for idx, item in enumerate(participants):
            if not isinstance(item, Mapping):
                return _verdict(DECISION_DENY, "MALFORMED_PARTICIPANTS", f"participant #{idx} must be an object")
            p_fam = normalize_vendor_family(item.get("vendor_family"))
            if p_fam is None:
                return _verdict(
                    DECISION_DENY,
                    "UNKNOWN_PARTICIPANT_VENDOR",
                    f"Participant #{idx} has unrecognized vendor_family: {item.get('vendor_family')!r}",
                )
            p_ans = item.get("answer_sha256")
            if not _is_sha256_hex(p_ans):
                return _verdict(
                    DECISION_DENY,
                    "INVALID_ANSWER_SHA256",
                    f"Participant #{idx} has invalid answer_sha256",
                )
            if p_ans in seen_answers:
                return _verdict(
                    DECISION_DENY,
                    "DUPLICATE_ANSWER_HASH",
                    f"Participant #{idx} duplicates an existing answer_sha256",
                )
            seen_answers.add(str(p_ans))
            families.add(p_fam)

    required_families = max(2, int(min_vendor_families))
    if len(families) < required_families:
        return _verdict(
            DECISION_DENY,
            "INSUFFICIENT_VENDOR_DIVERSITY",
            f"Found {len(families)} distinct vendor families, required >= {required_families}",
            {"families": sorted(families)},
        )

    return _verdict(
        DECISION_ALLOW,
        "COUNCIL_RECEIPT_VERIFIED",
        "Heterogeneous multi-vendor council receipt verified",
        {
            "author_family": author_family,
            "reviewer_family": reviewer_family,
            "distinct_families": sorted(families),
            "blind_round": blind_round,
            "source_sha256": source_sha,
        },
    )


# =============================================================================
# Brake 2: Frozen Hot-Path Lock + Single-Use Signed Unlock Envelope
# =============================================================================


def normalize_repo_rel_path(raw_path: str) -> Optional[str]:
    """Normalize a repository-relative path lexically; reject empty, NUL, absolute, or `..` escapes."""
    if not isinstance(raw_path, str):
        return None
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned:
        return None
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned.startswith("/"):
        return None
    parts = [p for p in cleaned.split("/") if p]
    if ".." in parts:
        return None
    norm = posixpath.normpath("/".join(parts))
    if norm in {".", ".."} or norm.startswith("../"):
        return None
    return norm


def _canonical_frozen_path(norm_rel: Optional[str]) -> Optional[str]:
    """Return the canonical frozen hot path matching `norm_rel` case-insensitively, else `None`."""
    if not norm_rel:
        return None
    cf = norm_rel.casefold()
    hit = _FROZEN_BY_CASEFOLD.get(cf)
    if hit is not None:
        return hit
    if cf.startswith("python/"):
        return _FROZEN_BY_CASEFOLD.get(cf[7:])
    return None


def _resolve_repo_alias(repo_root: Path, norm_rel: str) -> Tuple[Optional[str], Optional[str]]:
    """Resolve symlinked file/parent components of `norm_rel` under `repo_root`.

    Returns `(resolved_rel_posix, error_code)`; a symlink escaping the repository is an error.
    """
    try:
        root_res = repo_root.resolve()
        resolved = (root_res / norm_rel).resolve()
    except (OSError, RuntimeError):
        return None, "UNRESOLVABLE_DIFF_PATH"
    try:
        rel = resolved.relative_to(root_res)
    except ValueError:
        return None, "DIFF_PATH_ESCAPES_REPO"
    return rel.as_posix(), None


def _canonical_envelope_bytes(envelope_obj: Mapping[str, Any]) -> bytes:
    unsigned = {k: v for k, v in envelope_obj.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_redline_crypto_readonly() -> Any:
    alias = "vesper_redline_crypto_ro"
    if alias in sys.modules:
        return sys.modules[alias]
    crypto_path = Path(__file__).resolve().parent / "_redline_crypto.py"
    spec = importlib.util.spec_from_file_location(alias, str(crypto_path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def _verify_unlock_signature(
    envelope_obj: Mapping[str, Any],
    *,
    hmac_key: Optional[str] = None,
) -> Tuple[bool, str]:
    sig_alg = envelope_obj.get("sig_alg")
    signature = envelope_obj.get("signature")
    key_id = envelope_obj.get("key_id")
    nonce = envelope_obj.get("nonce")

    if not isinstance(sig_alg, str) or sig_alg not in {"hmac-sha256", "ssh-ed25519"}:
        return False, "UNSUPPORTED_SIG_ALG"
    if not isinstance(key_id, str) or not key_id.strip():
        return False, "MISSING_KEY_ID"
    if not isinstance(signature, str) or not signature.strip():
        return False, "MISSING_SIGNATURE"
    if not isinstance(nonce, str) or not nonce.strip():
        return False, "MISSING_NONCE"

    if sig_alg == "hmac-sha256":
        secret = hmac_key if hmac_key is not None else os.environ.get("VESPER_ENVELOPE_HMAC_KEY", "")
        if not secret:
            return False, "MISSING_HMAC_KEY"
        canonical = _canonical_envelope_bytes(envelope_obj)
        expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).digest()
        sig_str = signature.strip()
        if _SHA256_RE.match(sig_str.lower()):
            if hmac.compare_digest(sig_str.lower(), expected.hex()):
                return True, "HMAC_VERIFIED"
            return False, "SIGNATURE_MISMATCH"
        expected_b64 = base64.b64encode(expected).decode("ascii")
        if hmac.compare_digest(sig_str, expected_b64):
            return True, "HMAC_VERIFIED"
        return False, "SIGNATURE_MISMATCH"

    # ssh-ed25519 delegates to read-only _redline_crypto helper
    rc_mod = _load_redline_crypto_readonly()
    if rc_mod is None:
        return False, "CRYPTO_HELPER_UNAVAILABLE"
    ok, msg = rc_mod.verify_envelope_signature(envelope_obj)
    return ok, ("SSH_ED25519_VERIFIED" if ok else f"SSH_VERIFY_FAILED: {msg}")


def sign_frozen_unlock_envelope(
    *,
    envelope_id: str,
    target_path: str,
    new_sha256: str,
    hmac_key: str,
    key_id: str = "human-ops",
    nonce: str,
    issued_at: float,
    expires_at: float,
    action: str = "modify_frozen_path",
) -> Dict[str, Any]:
    """Create an offline HMAC-SHA256 signed single-use unlock envelope for a frozen hot path."""
    norm_target = normalize_repo_rel_path(target_path)
    if norm_target is None:
        raise ValueError(f"Invalid target_path: {target_path!r}")
    clean_sha = str(new_sha256).strip().lower()
    if not _is_sha256_hex(clean_sha):
        raise ValueError("new_sha256 must be a valid 64-hex lowercase digest")
    if not hmac_key:
        raise ValueError("hmac_key must be non-empty")
    if not nonce.strip():
        raise ValueError("nonce must be non-empty")

    doc: Dict[str, Any] = {
        "envelope_id": str(envelope_id).strip(),
        "issuer": "human-cockpit",
        "issued_at": float(issued_at),
        "expires_at": float(expires_at),
        "kill_all": False,
        "sig_alg": "hmac-sha256",
        "key_id": str(key_id).strip(),
        "nonce": str(nonce).strip(),
        "grants": [
            {
                "action": action,
                "target": norm_target,
                "content_sha256": clean_sha,
            }
        ],
    }
    canonical = _canonical_envelope_bytes(doc)
    doc["signature"] = hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return doc


def check_diff_paths(
    touched_files: Mapping[str, str],
    *,
    unlock_envelope: Optional[Mapping[str, Any]] = None,
    nonce_db_path: Optional[Union[str, Path]] = None,
    hmac_key: Optional[str] = None,
    now: Optional[float] = None,
    repo_root: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Inspect a mapping of `{rel_path: new_content_sha256}` against frozen hot paths.

    Any touched frozen hot path returns `RED_ESCALATE` unless authorized by a valid,
    unexpired, single-use human-signed unlock envelope binding exact path + exact new SHA-256.
    Paths are matched case-insensitively and symlinked aliases are resolved under `repo_root`
    (defaults to this VesperOS checkout).
    """
    if not isinstance(touched_files, Mapping):
        return _verdict(DECISION_RED_ESCALATE, "MALFORMED_DIFF_MAP", "touched_files must be a mapping")

    alias_root = Path(repo_root).expanduser() if repo_root is not None else _DEFAULT_REPO_ROOT
    frozen_hits: Dict[str, str] = {}
    normalized_all: List[str] = []
    for raw_path, raw_sha in touched_files.items():
        norm = normalize_repo_rel_path(str(raw_path))
        if norm is None:
            return _verdict(
                DECISION_RED_ESCALATE,
                "INVALID_DIFF_PATH",
                f"Rejected unsafe or traversal path in diff: {raw_path!r}",
            )
        normalized_all.append(norm)
        resolved_rel, alias_err = _resolve_repo_alias(alias_root, norm)
        if alias_err is not None:
            return _verdict(
                DECISION_RED_ESCALATE,
                alias_err,
                f"Diff path {norm!r} resolves outside the repository or cannot be resolved",
            )
        canon = _canonical_frozen_path(norm) or _canonical_frozen_path(resolved_rel)
        if canon is not None:
            clean_sha = str(raw_sha).strip().lower()
            if not _is_sha256_hex(clean_sha):
                return _verdict(
                    DECISION_RED_ESCALATE,
                    "INVALID_NEW_SHA256",
                    f"Frozen path {canon!r} missing valid 64-hex new SHA-256",
                )
            if canon in frozen_hits and frozen_hits[canon] != clean_sha:
                return _verdict(
                    DECISION_RED_ESCALATE,
                    "CONFLICTING_FROZEN_DIGESTS",
                    f"Frozen path {canon!r} appears with conflicting new SHA-256 digests",
                )
            frozen_hits[canon] = clean_sha

    if not frozen_hits:
        return _verdict(
            DECISION_ALLOW,
            "NO_FROZEN_PATHS_TOUCHED",
            "No frozen hot-path files were modified",
            {"checked_paths": sorted(normalized_all)},
        )

    if unlock_envelope is None or not isinstance(unlock_envelope, Mapping):
        return _verdict(
            DECISION_RED_ESCALATE,
            "FROZEN_HOT_PATH_LOCKED",
            "Modification touches frozen hot-path file(s) without a human-signed unlock envelope",
            {"frozen_paths": sorted(frozen_hits.keys())},
        )

    if unlock_envelope.get("kill_all") is True:
        return _verdict(DECISION_RED_ESCALATE, "ENVELOPE_KILL_ALL", "Unlock envelope has kill_all=true")

    if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now))):
        return _verdict(DECISION_RED_ESCALATE, "INVALID_NOW", "now must be a finite number")
    ts = float(time.time() if now is None else now)
    issued_at = unlock_envelope.get("issued_at")
    expires_at = unlock_envelope.get("expires_at")
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, (int, float))
        or isinstance(expires_at, bool)
        or not isinstance(expires_at, (int, float))
        or not math.isfinite(float(issued_at))
        or not math.isfinite(float(expires_at))
    ):
        return _verdict(DECISION_RED_ESCALATE, "INVALID_ENVELOPE_TIMESTAMPS", "Invalid issued_at or expires_at")

    if float(expires_at) <= float(issued_at) or ts >= float(expires_at):
        return _verdict(
            DECISION_RED_ESCALATE,
            "UNLOCK_ENVELOPE_EXPIRED",
            f"Unlock envelope expired at {expires_at} (now={ts})",
        )
    if ts < float(issued_at):
        return _verdict(
            DECISION_RED_ESCALATE,
            "UNLOCK_ENVELOPE_NOT_YET_VALID",
            f"Unlock envelope not valid until {issued_at} (now={ts})",
        )

    sig_ok, sig_reason = _verify_unlock_signature(unlock_envelope, hmac_key=hmac_key)
    if not sig_ok:
        return _verdict(
            DECISION_RED_ESCALATE,
            "UNLOCK_SIGNATURE_INVALID",
            f"Unlock envelope signature verification failed: {sig_reason}",
        )

    grants = unlock_envelope.get("grants")
    if not isinstance(grants, list) or not grants:
        return _verdict(DECISION_RED_ESCALATE, "UNLOCK_MISSING_GRANTS", "Unlock envelope contains no grants")

    grant_map: Dict[str, Set[str]] = {}
    for g in grants:
        if not isinstance(g, Mapping):
            continue
        # Bind the grant action: G6 redline envelopes (or any foreign action) never unlock frozen paths.
        if str(g.get("action", "")).strip() != FROZEN_UNLOCK_ACTION:
            continue
        g_norm = normalize_repo_rel_path(str(g.get("target", "")))
        g_target = _canonical_frozen_path(g_norm) or g_norm
        g_sha = str(g.get("content_sha256", "")).strip().lower()
        if g_target and _is_sha256_hex(g_sha):
            grant_map.setdefault(g_target, set()).add(g_sha)

    for fpath, new_sha in sorted(frozen_hits.items()):
        approved_hashes = grant_map.get(fpath)
        if not approved_hashes:
            return _verdict(
                DECISION_RED_ESCALATE,
                "UNLOCK_TARGET_MISMATCH",
                f"Unlock envelope does not grant frozen path {fpath!r}",
                {"missing_path": fpath},
            )
        if new_sha not in approved_hashes:
            return _verdict(
                DECISION_RED_ESCALATE,
                "UNLOCK_SHA256_MISMATCH",
                f"Unlock envelope digest does not match proposed SHA-256 for {fpath!r}",
                {"target_path": fpath, "proposed_sha256": new_sha},
            )

    # Single-use nonce enforcement (fail closed if nonce_db_path missing or nonce already consumed)
    if nonce_db_path is None:
        return _verdict(
            DECISION_RED_ESCALATE,
            "NONCE_LEDGER_REQUIRED",
            "Single-use nonce ledger DB path is required to consume a frozen-path unlock envelope",
        )

    nonce = str(unlock_envelope.get("nonce", "")).strip()
    envelope_id = str(unlock_envelope.get("envelope_id", "unknown")).strip()
    conn, _ = _open_private_wal_db(nonce_db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                INSERT INTO consumed_nonces (nonce, target_path, new_sha256, envelope_id, consumed_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    nonce,
                    ",".join(sorted(frozen_hits.keys())),
                    ",".join(frozen_hits[k] for k in sorted(frozen_hits.keys())),
                    envelope_id,
                    ts,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.IntegrityError:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            return _verdict(
                DECISION_RED_ESCALATE,
                "NONCE_REPLAY_DENIED",
                f"Single-use unlock nonce {nonce!r} was already consumed",
                {"nonce": nonce},
            )
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
    finally:
        conn.close()

    return _verdict(
        DECISION_ALLOW_UNLOCKED,
        "FROZEN_PATH_UNLOCKED_ONCE",
        "Frozen hot-path modification authorized by single-use signed unlock envelope",
        {"unlocked_paths": sorted(frozen_hits.keys()), "nonce": nonce, "envelope_id": envelope_id},
    )


# =============================================================================
# Brake 3: SQLite Anti-Loop Circuit Breaker
# =============================================================================


def compute_target_fingerprint(
    target_paths: Sequence[str],
    change_class: str,
) -> Tuple[str, List[str], str]:
    """Compute canonical target fingerprint independent of task IDs."""
    clean_class = re.sub(r"\s+", "_", str(change_class).strip().lower())
    if not clean_class:
        raise ValueError("change_class must be non-empty")
    norm_paths: List[str] = []
    for raw in target_paths:
        norm = normalize_repo_rel_path(str(raw))
        if norm is None:
            raise ValueError(f"Invalid target path for circuit breaker: {raw!r}")
        # Case-fold so `Demo.py` vs `demo.py` (same file on case-insensitive volumes) never resets the breaker.
        norm_paths.append(norm.casefold())
    unique_sorted = sorted(set(norm_paths))
    if not unique_sorted:
        raise ValueError("target_paths must contain at least one valid path")
    canonical = json.dumps(
        {"change_class": clean_class, "targets": unique_sorted},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return _sha256_bytes(canonical), unique_sorted, clean_class


class EvolutionCircuitBreaker:
    """SQLite WAL anti-loop circuit breaker keyed by canonical target fingerprint."""

    DEFAULT_THRESHOLD = 2
    DEFAULT_COOLDOWN_SEC = 3600.0

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.conn, self.db_path = _open_private_wal_db(db_path)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "EvolutionCircuitBreaker":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def check_status(
        self,
        target_paths: Sequence[str],
        change_class: str,
        *,
        threshold: int = DEFAULT_THRESHOLD,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        fp, norm_paths, clean_class = compute_target_fingerprint(target_paths, change_class)
        ts = float(time.time() if now is None else now)
        row = self.conn.execute(
            "SELECT * FROM circuit_breakers WHERE fingerprint = ?", (fp,)
        ).fetchone()
        if row is None:
            return {
                "schema_version": SCHEMA_VERSION,
                "fingerprint": fp,
                "change_class": clean_class,
                "targets": norm_paths,
                "state": "CLOSED",
                "allowed": True,
                "consecutive_failures": 0,
                "remaining_cooldown_sec": 0.0,
            }

        failures = int(row["consecutive_failures"])
        cooldown_until = float(row["cooldown_until"])
        if failures >= threshold and ts < cooldown_until:
            return {
                "schema_version": SCHEMA_VERSION,
                "fingerprint": fp,
                "change_class": clean_class,
                "targets": norm_paths,
                "state": DECISION_CIRCUIT_OPEN,
                "allowed": False,
                "consecutive_failures": failures,
                "remaining_cooldown_sec": round(cooldown_until - ts, 3),
                "last_reason": str(row["last_reason"]),
            }
        if failures >= threshold and ts >= cooldown_until:
            return {
                "schema_version": SCHEMA_VERSION,
                "fingerprint": fp,
                "change_class": clean_class,
                "targets": norm_paths,
                "state": "HALF_OPEN",
                "allowed": True,
                "consecutive_failures": failures,
                "remaining_cooldown_sec": 0.0,
                "last_reason": str(row["last_reason"]),
            }
        return {
            "schema_version": SCHEMA_VERSION,
            "fingerprint": fp,
            "change_class": clean_class,
            "targets": norm_paths,
            "state": "CLOSED",
            "allowed": True,
            "consecutive_failures": failures,
            "remaining_cooldown_sec": 0.0,
            "last_reason": str(row["last_reason"]),
        }

    def record_failure(
        self,
        target_paths: Sequence[str],
        change_class: str,
        *,
        reason: str = "evolution_attempt_failed",
        threshold: int = DEFAULT_THRESHOLD,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SEC,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        if cooldown_seconds <= 0 or not math.isfinite(cooldown_seconds):
            raise ValueError("cooldown_seconds must be > 0")
        fp, norm_paths, clean_class = compute_target_fingerprint(target_paths, change_class)
        ts = float(time.time() if now is None else now)

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                "SELECT consecutive_failures FROM circuit_breakers WHERE fingerprint = ?", (fp,)
            ).fetchone()
            prev = int(row["consecutive_failures"]) if row is not None else 0
            new_count = prev + 1
            is_open = new_count >= threshold
            state = DECISION_CIRCUIT_OPEN if is_open else "CLOSED"
            cooldown_until = (ts + float(cooldown_seconds)) if is_open else 0.0

            self.conn.execute(
                """
                INSERT INTO circuit_breakers (
                    fingerprint, change_class, targets_json, consecutive_failures,
                    state, cooldown_until, last_reason, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    consecutive_failures = excluded.consecutive_failures,
                    state = excluded.state,
                    cooldown_until = excluded.cooldown_until,
                    last_reason = excluded.last_reason,
                    updated_at = excluded.updated_at
                """,
                (
                    fp,
                    clean_class,
                    json.dumps(norm_paths),
                    new_count,
                    state,
                    cooldown_until,
                    str(reason)[:300],
                    ts,
                ),
            )
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

        return self.check_status(target_paths, change_class, threshold=threshold, now=ts)

    def record_success(
        self,
        target_paths: Sequence[str],
        change_class: str,
        *,
        force_reset: bool = False,
        threshold: int = DEFAULT_THRESHOLD,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        fp, norm_paths, clean_class = compute_target_fingerprint(target_paths, change_class)
        ts = float(time.time() if now is None else now)
        status = self.check_status(target_paths, change_class, threshold=threshold, now=ts)
        if status["state"] == DECISION_CIRCUIT_OPEN and not force_reset:
            return status

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.conn.execute(
                """
                INSERT INTO circuit_breakers (
                    fingerprint, change_class, targets_json, consecutive_failures,
                    state, cooldown_until, last_reason, updated_at
                ) VALUES (?, ?, ?, 0, 'CLOSED', 0.0, 'reset_on_success', ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    consecutive_failures = 0,
                    state = 'CLOSED',
                    cooldown_until = 0.0,
                    last_reason = 'reset_on_success',
                    updated_at = excluded.updated_at
                """,
                (fp, clean_class, json.dumps(norm_paths), ts),
            )
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise
        return self.check_status(target_paths, change_class, threshold=threshold, now=ts)


# =============================================================================
# Brake 4: 1-Card 3-Line Morning Digest Generator
# =============================================================================


def _clean_single_line(text: str, max_len: int = 160) -> str:
    cleaned = _LINE_SEP_RE.sub(" ", str(text))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = _HALF_BAKED_RE.sub("recorded", cleaned)
    if any(pat.search(cleaned) for pat in _MULTIPLE_CHOICE_PATTERNS):
        cleaned = "single prioritized escalation item"
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned


def _safe_priority(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else 0
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def generate_morning_digest(
    *,
    crystallized_count: int = 0,
    tournament_wins: int = 0,
    estimated_tokens_saved: int = 0,
    estimated_seconds_saved: float = 0.0,
    silenced_failures: int = 0,
    circuit_broken_count: int = 0,
    red_escalations: Optional[Sequence[Mapping[str, Any]]] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Generate a compact 1-card 3-line morning digest (default = HOLD / NO-AUTO-MERGE)."""
    ts = float(time.time() if now is None else now)

    top_escalation: Optional[Dict[str, Any]] = None
    if red_escalations:
        ranked = sorted(
            [dict(item) for item in red_escalations if isinstance(item, Mapping)],
            key=lambda item: (-_safe_priority(item.get("priority", 0)), str(item.get("id", ""))),
        )
        if ranked:
            raw_top = ranked[0]
            # Whitelist + sanitize: never echo arbitrary escalation fields (tokens, paths, payloads).
            top_escalation = {
                "id": _clean_single_line(str(raw_top.get("id", "RED-ITEM")), 40),
                "priority": _safe_priority(raw_top.get("priority", 0)),
                "summary": _clean_single_line(str(raw_top.get("summary", "Protected path change")), 96),
            }

    line1 = _clean_single_line(
        f"1. Gains: {int(crystallized_count)} crystallized, {int(tournament_wins)} arena wins; "
        f"delta: {int(estimated_tokens_saved)} tokens, {round(float(estimated_seconds_saved), 1)}s saved"
    )
    line2 = _clean_single_line(
        f"2. Contained: {int(silenced_failures)} silenced failures, "
        f"{int(circuit_broken_count)} circuit-broken loops halted"
    )
    if top_escalation is not None:
        esc_id = _clean_single_line(str(top_escalation.get("id", "RED-ITEM")), 40)
        esc_summary = _clean_single_line(str(top_escalation.get("summary", "Protected path change")), 96)
        line3 = _clean_single_line(
            f"3. Priority RED_ESCALATE ({DEFAULT_DIGEST_ACTION}): [{esc_id}] {esc_summary}"
        )
    else:
        line3 = _clean_single_line(
            f"3. Priority RED_ESCALATE ({DEFAULT_DIGEST_ACTION}): None pending; remain on HOLD"
        )

    lines = [line1, line2, line3]
    compatible = (
        len(lines) == 3
        and all(
            bool(ln)
            and "\n" not in ln
            and not _HALF_BAKED_RE.search(ln)
            and not any(pat.search(ln) for pat in _MULTIPLE_CHOICE_PATTERNS)
            for ln in lines
        )
    )
    markdown = "\n".join(lines)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "default_action": DEFAULT_DIGEST_ACTION,
        "lines": lines,
        "markdown": markdown,
        "metrics": {
            "crystallized_count": int(crystallized_count),
            "tournament_wins": int(tournament_wins),
            "estimated_tokens_saved": int(estimated_tokens_saved),
            "estimated_seconds_saved": round(float(estimated_seconds_saved), 3),
            "silenced_failures": int(silenced_failures),
            "circuit_broken_count": int(circuit_broken_count),
            "red_escalation_count": len(red_escalations) if red_escalations else 0,
        },
        "priority_escalation": top_escalation,
        "decision_card_compatible": compatible,
    }


def run_doctor_check(repo_root: Path) -> Dict[str, Any]:
    """Compact self-check invoked by `vesper doctor`."""
    schema_path = repo_root / "01_contracts" / "council.schema.json"
    passed: List[str] = []
    failures: List[Dict[str, str]] = []

    schema_ok = False
    if not schema_path.is_file():
        failures.append({"case": "council_schema_exists", "expected": "file", "actual": "missing"})
    else:
        try:
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            defs = doc.get("$defs") if isinstance(doc, Mapping) else None
            if isinstance(defs, Mapping) and {"CouncilReceipt", "EvolutionGateVerdict", "MorningDigest"} <= set(defs.keys()):
                schema_ok = True
                passed.append("council_schema_valid")
            else:
                failures.append({"case": "council_schema_valid", "expected": "3 defs", "actual": "missing"})
        except Exception as exc:
            failures.append({"case": "council_schema_valid", "expected": "valid_json", "actual": str(exc)})

    try:
        # 1. Alias collapse must DENY
        same_v = verify_council_receipt(
            {
                "schema_version": SCHEMA_VERSION,
                "receipt_id": "doc-1",
                "metadata_source": "host_injected",
                "upgrade_tier": "minor",
                "source_sha256": "a" * 64,
                "author_vendor": "gpt-5",
                "reviewer_vendor": "codex-cli",
                "author_answer_sha256": "b" * 64,
                "reviewer_answer_sha256": "c" * 64,
                "blind_round": 1,
            }
        )
        if same_v["decision"] == DECISION_DENY and same_v["reason_code"] == "SAME_VENDOR_FAMILY_DENIED":
            passed.append("alias_collapse_denied")
        else:
            failures.append({"case": "alias_collapse_denied", "expected": "DENY", "actual": str(same_v["decision"])})

        # 2. Frozen hot path without unlock must RED_ESCALATE
        diff_v = check_diff_paths({"03_guards/redline_guard.py": "d" * 64})
        if diff_v["decision"] == DECISION_RED_ESCALATE:
            passed.append("frozen_hot_path_locked")
        else:
            failures.append({"case": "frozen_hot_path_locked", "expected": "RED_ESCALATE", "actual": str(diff_v["decision"])})

        # 3. Circuit breaker opens at 2 consecutive failures
        with EvolutionCircuitBreaker(":memory:") as cb:
            cb.record_failure(["05_engines/demo.py"], "refactor", now=1000.0)
            st2 = cb.record_failure(["05_engines/demo.py"], "refactor", now=1001.0)
            if st2["state"] == DECISION_CIRCUIT_OPEN:
                passed.append("circuit_breaker_opens_at_2")
            else:
                failures.append({"case": "circuit_breaker_opens_at_2", "expected": "CIRCUIT_OPEN", "actual": str(st2["state"])})

        # 4. 3-line morning digest defaults to HOLD
        dig = generate_morning_digest(crystallized_count=2, tournament_wins=1, silenced_failures=3)
        if len(dig["lines"]) == 3 and dig["default_action"] == DEFAULT_DIGEST_ACTION and dig["decision_card_compatible"]:
            passed.append("morning_digest_3_lines")
        else:
            failures.append({"case": "morning_digest_3_lines", "expected": "3 lines HOLD", "actual": str(len(dig["lines"]))})
    except Exception as exc:
        failures.append({"case": "evolution_guard_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})

    return {
        "ok": len(failures) == 0 and schema_ok,
        "schema_path": "01_contracts/council.schema.json",
        "schema_ok": schema_ok,
        "total_cases": 5,
        "passed_cases": passed,
        "failures": failures,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VesperOS Self-Evolution Guard CLI.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_vr = sub.add_parser("verify-receipt", help="Verify an offline multi-vendor council receipt JSON.")
    p_vr.add_argument("--receipt", type=Path, required=True)
    p_vr.add_argument("--expected-source-sha256", default=None)
    p_vr.add_argument("--min-vendors", type=int, default=2)

    p_cd = sub.add_parser("check-diff", help="Verify touched paths against frozen hot-path locks.")
    p_cd.add_argument("--diff-json", type=Path, required=True, help="JSON mapping {rel_path: new_sha256}.")
    p_cd.add_argument("--unlock-envelope", type=Path, default=None)
    p_cd.add_argument("--nonce-db", type=Path, default=None)

    p_bs = sub.add_parser("breaker-status", help="Check circuit breaker status for canonical target set.")
    p_bs.add_argument("--db", type=Path, required=True)
    p_bs.add_argument("--target", action="append", required=True)
    p_bs.add_argument("--change-class", required=True)

    p_br = sub.add_parser("breaker-record", help="Record a failure or success on the circuit breaker.")
    p_br.add_argument("--db", type=Path, required=True)
    p_br.add_argument("--target", action="append", required=True)
    p_br.add_argument("--change-class", required=True)
    p_br.add_argument("--outcome", choices=("failure", "success"), required=True)
    p_br.add_argument("--reason", default="cli_recorded")
    p_br.add_argument("--cooldown", type=float, default=EvolutionCircuitBreaker.DEFAULT_COOLDOWN_SEC)

    p_dg = sub.add_parser("digest", help="Generate a 1-card 3-line morning digest.")
    p_dg.add_argument("--input", type=Path, default=None, help="Optional JSON metrics payload.")
    p_dg.add_argument("--crystallized", type=int, default=0)
    p_dg.add_argument("--wins", type=int, default=0)
    p_dg.add_argument("--tokens-saved", type=int, default=0)
    p_dg.add_argument("--seconds-saved", type=float, default=0.0)
    p_dg.add_argument("--silenced", type=int, default=0)
    p_dg.add_argument("--circuit-broken", type=int, default=0)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.action == "verify-receipt":
        data = json.loads(Path(args.receipt).expanduser().read_text(encoding="utf-8"))
        res = verify_council_receipt(
            data,
            expected_source_sha256=args.expected_source_sha256,
            min_vendor_families=args.min_vendors,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["allowed"] else 1

    if args.action == "check-diff":
        diff_map = json.loads(Path(args.diff_json).expanduser().read_text(encoding="utf-8"))
        env_obj = (
            json.loads(Path(args.unlock_envelope).expanduser().read_text(encoding="utf-8"))
            if args.unlock_envelope
            else None
        )
        res = check_diff_paths(diff_map, unlock_envelope=env_obj, nonce_db_path=args.nonce_db)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["allowed"] else 1

    if args.action == "breaker-status":
        with EvolutionCircuitBreaker(args.db) as cb:
            res = cb.check_status(args.target, args.change_class)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["allowed"] else 1

    if args.action == "breaker-record":
        with EvolutionCircuitBreaker(args.db) as cb:
            if args.outcome == "failure":
                res = cb.record_failure(
                    args.target,
                    args.change_class,
                    reason=args.reason,
                    cooldown_seconds=args.cooldown,
                )
            else:
                res = cb.record_success(args.target, args.change_class)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["allowed"] else 1

    # digest
    if args.input is not None:
        raw = json.loads(Path(args.input).expanduser().read_text(encoding="utf-8"))
        res = generate_morning_digest(
            crystallized_count=int(raw.get("crystallized_count", 0)),
            tournament_wins=int(raw.get("tournament_wins", 0)),
            estimated_tokens_saved=int(raw.get("estimated_tokens_saved", 0)),
            estimated_seconds_saved=float(raw.get("estimated_seconds_saved", 0.0)),
            silenced_failures=int(raw.get("silenced_failures", 0)),
            circuit_broken_count=int(raw.get("circuit_broken_count", 0)),
            red_escalations=raw.get("red_escalations"),
        )
    else:
        res = generate_morning_digest(
            crystallized_count=args.crystallized,
            tournament_wins=args.wins,
            estimated_tokens_saved=args.tokens_saved,
            estimated_seconds_saved=args.seconds_saved,
            silenced_failures=args.silenced,
            circuit_broken_count=args.circuit_broken,
        )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
