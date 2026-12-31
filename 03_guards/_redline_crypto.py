#!/usr/bin/env python3
"""Lazy-loaded G6 cryptographic unlock envelope signing & verification (`03_guards/_redline_crypto.py`).

Pure-stdlib module loaded on demand by `03_guards/redline_guard.py` only when a G6
protected-path mutation or `sign-envelope` call occurs. Supports `hmac-sha256` and
cross-platform `ssh-ed25519` (`ssh-keygen -Y sign/verify` on both macOS and Linux).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union


SUPPORTED_SIG_ALGS: frozenset[str] = frozenset({"hmac-sha256", "ssh-ed25519"})
SSH_SIG_NAMESPACE = "vesper-envelope"
RETIRE_PROMPT_RULE_ACTION = "retire_prompt_rule"
PROMOTE_RULE_ACTION = "promote_rule"
DEMOTE_RULE_ACTION = "demote_rule"
ALLOWED_UNLOCK_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "envelope_id",
        "issuer",
        "issued_at",
        "expires_at",
        "kill_all",
        "grants",
        "sig_alg",
        "key_id",
        "signature",
        "nonce",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_KEY_ID_RE = re.compile(r"^[^\s\x00]+$")
_INLINE_UNLOCK_COMMENT_RE = re.compile(r"#\s*vesper-unlock-envelope=([^\s]+)")


def resolve_ssh_keygen_bin() -> Optional[str]:
    """Locate host `ssh-keygen` binary on both Linux and macOS."""
    found = shutil.which("ssh-keygen")
    if found and os.path.isfile(found):
        return found
    fallback = "/usr/bin/ssh-keygen"
    if os.path.isfile(fallback):
        return fallback
    return None


def canonical_envelope_bytes(envelope_obj: Mapping[str, Any]) -> bytes:
    """Serialize envelope payload excluding `signature` to canonical UTF-8 JSON bytes."""
    unsigned = {k: v for k, v in envelope_obj.items() if k != "signature"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _validate_secure_key_file(path: Path) -> Tuple[bool, str]:
    """Ensure a key or allowed_signers file is a regular non-symlink file not writable by group/others."""
    try:
        lst = os.lstat(path)
    except OSError:
        return False, "Key/signers file does not exist or is unreadable"
    if stat.S_ISLNK(lst.st_mode):
        return False, "Key/signers file must not be a symlink"
    if not stat.S_ISREG(lst.st_mode):
        return False, "Key/signers file must be a regular file"
    if (lst.st_mode & 0o022) != 0:
        return False, "Key/signers file permissions too broad (group/other writable)"
    if lst.st_size <= 0:
        return False, "Key/signers file is empty"
    return True, "ok"


def _load_hmac_verify_key() -> Tuple[Optional[bytes], Optional[str]]:
    env_key = os.environ.get("VESPER_ENVELOPE_HMAC_KEY", "")
    if env_key:
        return env_key.encode("utf-8"), None

    key_file_str = os.environ.get("VESPER_ENVELOPE_KEY_FILE", "").strip()
    if not key_file_str:
        return None, "Missing HMAC verification key (set VESPER_ENVELOPE_HMAC_KEY or VESPER_ENVELOPE_KEY_FILE)"

    key_path = Path(key_file_str).expanduser()
    ok, err = _validate_secure_key_file(key_path)
    if not ok:
        return None, f"Invalid VESPER_ENVELOPE_KEY_FILE: {err}"
    try:
        raw = key_path.read_bytes().strip()
    except OSError:
        return None, "Unable to read VESPER_ENVELOPE_KEY_FILE"
    if not raw:
        return None, "VESPER_ENVELOPE_KEY_FILE contains empty key"
    return raw, None


def verify_envelope_signature(envelope_obj: Mapping[str, Any]) -> Tuple[bool, str]:
    """Verify mandatory cryptographic signature (`hmac-sha256` or `ssh-ed25519`) fail-closed."""
    sig_alg = envelope_obj.get("sig_alg")
    key_id = envelope_obj.get("key_id")
    signature = envelope_obj.get("signature")
    nonce = envelope_obj.get("nonce")

    if not isinstance(sig_alg, str) or sig_alg not in SUPPORTED_SIG_ALGS:
        return False, "Missing or unsupported cryptographic sig_alg"
    if not isinstance(key_id, str) or not key_id.strip() or not _SAFE_KEY_ID_RE.match(key_id.strip()):
        return False, "Missing or invalid cryptographic key_id"
    if not isinstance(signature, str) or not signature.strip():
        return False, "Missing cryptographic signature"
    if not isinstance(nonce, str) or not nonce.strip():
        return False, "Missing cryptographic nonce"

    canonical = canonical_envelope_bytes(envelope_obj)
    sig_str = signature.strip()

    if sig_alg == "hmac-sha256":
        key_bytes, key_err = _load_hmac_verify_key()
        if key_bytes is None:
            return False, key_err or "Missing HMAC verification key"
        expected_digest = hmac.new(key_bytes, canonical, hashlib.sha256).digest()
        expected_hex = expected_digest.hex()
        expected_b64 = base64.b64encode(expected_digest).decode("ascii")
        if _HEX64_RE.match(sig_str):
            if hmac.compare_digest(sig_str.lower(), expected_hex):
                return True, "hmac-sha256 verified"
            return False, "hmac-sha256 signature mismatch"
        if hmac.compare_digest(sig_str, expected_b64):
            return True, "hmac-sha256 verified"
        return False, "hmac-sha256 signature mismatch"

    if sig_alg == "ssh-ed25519":
        allowed_signers_str = os.environ.get("VESPER_ENVELOPE_ALLOWED_SIGNERS", "").strip()
        if not allowed_signers_str:
            return False, "Missing VESPER_ENVELOPE_ALLOWED_SIGNERS for ssh-ed25519 verification"
        allowed_signers_path = Path(allowed_signers_str).expanduser()
        ok, err = _validate_secure_key_file(allowed_signers_path)
        if not ok:
            return False, f"Invalid VESPER_ENVELOPE_ALLOWED_SIGNERS: {err}"
        ssh_keygen_bin = resolve_ssh_keygen_bin()
        if not ssh_keygen_bin:
            return False, "ssh-keygen unavailable for ssh-ed25519 verification"

        if sig_str.startswith("-----BEGIN SSH SIGNATURE-----"):
            sig_bytes = sig_str.encode("utf-8")
        else:
            try:
                sig_bytes = base64.b64decode(sig_str, validate=True)
            except Exception:
                return False, "Invalid base64 encoding in ssh-ed25519 signature"

        with tempfile.TemporaryDirectory(prefix="vesper_ssh_verify_") as tmp_dir:
            sig_file = Path(tmp_dir) / "envelope.sig"
            sig_file.write_bytes(sig_bytes)
            try:
                proc = subprocess.run(
                    [
                        ssh_keygen_bin,
                        "-Y",
                        "verify",
                        "-f",
                        str(allowed_signers_path.resolve()),
                        "-I",
                        key_id.strip(),
                        "-n",
                        SSH_SIG_NAMESPACE,
                        "-s",
                        str(sig_file),
                    ],
                    input=canonical,
                    capture_output=True,
                    timeout=10.0,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                return False, "ssh-keygen verification failed to execute"
            if proc.returncode == 0:
                return True, "ssh-ed25519 verified"
            return False, "ssh-ed25519 signature verification failed"

    return False, f"Unsupported sig_alg {sig_alg!r}"


def sign_envelope(
    envelope_obj: Mapping[str, Any],
    *,
    alg: str,
    key_id: str,
    key_file: Optional[Union[str, Path]] = None,
    hmac_key: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """Sign an unlock envelope offline using pure-stdlib `hmac-sha256` or host `ssh-keygen` Ed25519."""
    if not isinstance(envelope_obj, Mapping):
        raise ValueError("Envelope must be a JSON object")
    if alg not in SUPPORTED_SIG_ALGS:
        raise ValueError(f"Unsupported signing algorithm {alg!r}; expected one of {sorted(SUPPORTED_SIG_ALGS)}")
    clean_key_id = str(key_id).strip()
    if not clean_key_id or not _SAFE_KEY_ID_RE.match(clean_key_id):
        raise ValueError("key_id must be a non-empty string without whitespace")

    clean_nonce = (str(nonce).strip() if nonce is not None else "") or secrets.token_hex(16)
    signed_doc: Dict[str, Any] = {k: v for k, v in envelope_obj.items() if k != "signature"}
    signed_doc["sig_alg"] = alg
    signed_doc["key_id"] = clean_key_id
    signed_doc["nonce"] = clean_nonce
    canonical = canonical_envelope_bytes(signed_doc)

    if alg == "hmac-sha256":
        if hmac_key is not None and hmac_key != "":
            key_bytes = hmac_key.encode("utf-8")
        elif key_file is not None:
            kp = Path(key_file).expanduser()
            ok, err = _validate_secure_key_file(kp)
            if not ok:
                raise ValueError(f"Invalid HMAC key file: {err}")
            key_bytes = kp.read_bytes().strip()
        else:
            env_k = os.environ.get("VESPER_ENVELOPE_HMAC_KEY", "")
            if not env_k:
                raise ValueError("Provide --key-file or set VESPER_ENVELOPE_HMAC_KEY for hmac-sha256 signing")
            key_bytes = env_k.encode("utf-8")
        if not key_bytes:
            raise ValueError("HMAC signing key must be non-empty")
        signed_doc["signature"] = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()
        return signed_doc

    # alg == "ssh-ed25519"
    if key_file is None:
        raise ValueError("--key-file (Ed25519 private key) is required for ssh-ed25519 signing")
    kp = Path(key_file).expanduser()
    ok, err = _validate_secure_key_file(kp)
    if not ok:
        raise ValueError(f"Invalid Ed25519 private key file: {err}")
    ssh_keygen_bin = resolve_ssh_keygen_bin()
    if not ssh_keygen_bin:
        raise RuntimeError("ssh-keygen is unavailable on this host")

    with tempfile.TemporaryDirectory(prefix="vesper_ssh_sign_") as tmp_dir:
        payload_file = Path(tmp_dir) / "envelope.canonical.json"
        payload_file.write_bytes(canonical)
        proc = subprocess.run(
            [
                ssh_keygen_bin,
                "-Y",
                "sign",
                "-f",
                str(kp.resolve()),
                "-n",
                SSH_SIG_NAMESPACE,
                str(payload_file),
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        sig_out = Path(f"{payload_file}.sig")
        if proc.returncode != 0 or not sig_out.is_file():
            raise RuntimeError(f"ssh-keygen signing failed (rc={proc.returncode}): {proc.stderr.strip()}")
        sig_b64 = base64.b64encode(sig_out.read_bytes()).decode("ascii")
        signed_doc["signature"] = sig_b64
        return signed_doc


def normalize_compare_target(raw_path: str, cwd: Optional[str]) -> str:
    cleaned = raw_path.strip().strip("'\"")
    p = Path(cleaned)
    if cwd and p.is_absolute():
        try:
            return p.resolve().relative_to(Path(cwd).resolve()).as_posix()
        except (OSError, ValueError):
            pass
    # Lexical normalization only: never strip leading `.`/`/`/`..` characters, otherwise
    # `../X`, `/X` and `.dir/X` would collapse onto the grant for workspace-relative `X`.
    return posixpath.normpath(cleaned.replace("\\", "/"))


def _hash_regular_script_file(target_path: str, cwd: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Hash a regular non-symlink script file on disk fail-closed."""
    cleaned = target_path.strip().strip("'\"")
    if not cleaned or "\x00" in cleaned:
        return None, "Invalid guarded script path"

    candidate = Path(cleaned).expanduser()
    if not candidate.is_absolute() and cwd:
        candidate = Path(cwd) / candidate

    try:
        lst = os.lstat(candidate)
    except OSError:
        return None, f"Guarded script is missing or unreadable: {target_path!r}"
    if stat.S_ISLNK(lst.st_mode):
        return None, f"Guarded script must not be a symlink: {target_path!r}"
    if not stat.S_ISREG(lst.st_mode):
        return None, f"Guarded script must be a regular file: {target_path!r}"

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(candidate), open_flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, f"Guarded script must be a regular file: {target_path!r}"
            digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                digest.update(chunk)
            return digest.hexdigest(), None
        finally:
            os.close(fd)
    except OSError:
        return None, f"Guarded script is unreadable: {target_path!r}"


def verify_unlock_envelope(
    envelope_obj: Any,
    target_path: str,
    content_text: Optional[str],
    cwd: Optional[str],
    now_ts: float,
    allow_delete_grant: bool = True,
    required_action: Optional[str] = None,
) -> Tuple[bool, str]:
    """Validate cryptographically signed, time-bounded, target- and SHA-256-locked G6 unlock envelope."""
    if not isinstance(envelope_obj, Mapping):
        return False, "Unlock envelope is not a JSON object"
    if "_load_error" in envelope_obj:
        return False, f"Unlock envelope could not be loaded ({envelope_obj['_load_error']})"

    unknown_keys = set(envelope_obj.keys()) - ALLOWED_UNLOCK_ENVELOPE_KEYS
    if unknown_keys:
        return False, f"Unlock envelope contains disallowed fields: {sorted(unknown_keys)}"

    # Mandatory cryptographic verification FIRST (eliminates same-process self-signing).
    sig_ok, sig_msg = verify_envelope_signature(envelope_obj)
    if not sig_ok:
        return False, f"Cryptographic signature verification failed: {sig_msg}"

    if envelope_obj.get("kill_all") is True:
        return False, "Unlock envelope emergency kill_all is active"

    env_id = envelope_obj.get("envelope_id")
    if not isinstance(env_id, str) or not env_id.strip():
        return False, "Unlock envelope missing envelope_id"

    issued_at = envelope_obj.get("issued_at")
    expires_at = envelope_obj.get("expires_at")
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, (int, float))
        or isinstance(expires_at, bool)
        or not isinstance(expires_at, (int, float))
    ):
        return False, "Unlock envelope missing numeric issued_at/expires_at"

    if float(expires_at) <= float(issued_at) or now_ts >= float(expires_at):
        return False, f"Unlock envelope {env_id!r} has expired"
    if now_ts < float(issued_at):
        return False, f"Unlock envelope {env_id!r} is not yet valid"

    grants = envelope_obj.get("grants")
    if not isinstance(grants, Sequence) or isinstance(grants, (str, bytes)) or not grants:
        return False, "Unlock envelope contains no grants"

    norm_req_target = normalize_compare_target(target_path, cwd)

    if required_action == "run_guarded_script":
        script_sha, script_err = _hash_regular_script_file(target_path, cwd)
        if script_sha is None:
            return False, script_err or "Guarded script file verification failed"
        for grant in grants:
            if not isinstance(grant, Mapping):
                continue
            g_action = str(grant.get("action", "")).strip()
            g_target = str(grant.get("target", "")).strip()
            g_sha = str(grant.get("content_sha256", "")).strip().lower()
            if g_action != "run_guarded_script" or not g_target:
                continue
            if normalize_compare_target(g_target, cwd) != norm_req_target:
                continue
            if len(g_sha) != 64 or not all(c in "0123456789abcdef" for c in g_sha):
                return False, "Grant missing valid 64-hex content_sha256"
            if not hmac.compare_digest(script_sha, g_sha):
                return False, "Guarded script SHA-256 does not match unlock envelope grant"
            return True, f"Unlocked guarded script by cryptographically verified envelope {env_id!r}"
        return False, f"No matching run_guarded_script unlock grant for target {norm_req_target!r}"

    if required_action == RETIRE_PROMPT_RULE_ACTION:
        if content_text is None:
            return False, "Cannot verify content_sha256 for retire_prompt_rule without projected content"
        actual_retire_sha = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
        for grant in grants:
            if not isinstance(grant, Mapping):
                continue
            g_action = str(grant.get("action", "")).strip()
            g_target = str(grant.get("target", "")).strip()
            g_sha = str(grant.get("content_sha256", "")).strip().lower()
            if g_action != RETIRE_PROMPT_RULE_ACTION or not g_target:
                continue
            if normalize_compare_target(g_target, cwd) != norm_req_target:
                continue
            if len(g_sha) != 64 or not all(c in "0123456789abcdef" for c in g_sha):
                return False, "Grant missing valid 64-hex content_sha256"
            if not hmac.compare_digest(actual_retire_sha, g_sha):
                return False, "Projected prompt SHA-256 does not match retire_prompt_rule grant"
            return True, f"Prompt rule retirement unlocked by cryptographically verified envelope {env_id!r}"
        return False, f"No matching retire_prompt_rule unlock grant for target {norm_req_target!r}"

    if required_action in (PROMOTE_RULE_ACTION, DEMOTE_RULE_ACTION):
        expected_ir_sha = str(content_text or "").strip().lower()
        if len(expected_ir_sha) != 64 or not all(c in "0123456789abcdef" for c in expected_ir_sha):
            return False, f"Cannot verify {required_action} without 64-hex ir_sha256"
        req_rule_id = target_path.strip()
        for grant in grants:
            if not isinstance(grant, Mapping):
                continue
            g_action = str(grant.get("action", "")).strip()
            g_target = str(grant.get("target", "")).strip()
            g_sha = str(grant.get("content_sha256", "")).strip().lower()
            if g_action != required_action or g_target != req_rule_id:
                continue
            if len(g_sha) != 64 or not all(c in "0123456789abcdef" for c in g_sha):
                return False, "Grant missing valid 64-hex content_sha256"
            if not hmac.compare_digest(expected_ir_sha, g_sha):
                return False, f"Rule ir_sha256 does not match {required_action} grant"
            return True, f"Rule {required_action} unlocked by cryptographically verified envelope {env_id!r}"
        return False, f"No matching {required_action} unlock grant for rule {req_rule_id!r}"

    actual_sha: Optional[str] = None
    if content_text is not None:
        actual_sha = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
    empty_sha = hashlib.sha256(b"").hexdigest()

    if required_action is not None:
        allowed_actions = {required_action}
    else:
        allowed_actions = {
            "unlock_protected_write",
            "write_protected_rule",
            "modify_constitution",
            "delete_protected_rule",
        }
    for grant in grants:
        if not isinstance(grant, Mapping):
            continue
        g_action = str(grant.get("action", "")).strip()
        g_target = str(grant.get("target", "")).strip()
        g_sha = str(grant.get("content_sha256", "")).strip().lower()
        if g_action not in allowed_actions or not g_target:
            continue
        if normalize_compare_target(g_target, cwd) != norm_req_target:
            continue
        if actual_sha is not None and g_action == "delete_protected_rule":
            continue
        if actual_sha is None and allow_delete_grant and g_action != "delete_protected_rule":
            continue
        if len(g_sha) != 64 or not all(c in "0123456789abcdef" for c in g_sha):
            return False, "Grant missing valid 64-hex content_sha256"
        if actual_sha is None:
            if not (allow_delete_grant and g_action == "delete_protected_rule" and g_sha == empty_sha):
                return False, "Cannot verify content_sha256 for unhashed/destructive protected mutation"
        elif actual_sha != g_sha:
            return False, "Payload SHA-256 does not match unlock envelope grant"
        return True, f"Unlocked by cryptographically verified envelope {env_id!r}"

    return False, f"No matching unlock grant for protected target {norm_req_target!r}"


def resolve_unlock_envelope(
    payload: Mapping[str, Any],
    tool_args: Mapping[str, Any],
    cmd_text: str,
) -> Optional[Any]:
    if "unlockEnvelope" in payload:
        return payload["unlockEnvelope"]
    if "unlock_envelope" in payload:
        return payload["unlock_envelope"]

    ref_path: Optional[str] = None
    if isinstance(payload.get("unlockEnvelopePath"), str):
        ref_path = str(payload["unlockEnvelopePath"]).strip()
    elif isinstance(payload.get("unlock_envelope_path"), str):
        ref_path = str(payload["unlock_envelope_path"]).strip()
    elif isinstance(tool_args.get("unlockEnvelopeRef"), str):
        ref_path = str(tool_args["unlockEnvelopeRef"]).strip()
    else:
        m = _INLINE_UNLOCK_COMMENT_RE.search(cmd_text)
        if m:
            ref_path = m.group(1).strip()
        elif os.environ.get("VESPER_UNLOCK_ENVELOPE"):
            ref_path = os.environ["VESPER_UNLOCK_ENVELOPE"].strip()

    if not ref_path:
        return None
    p = Path(ref_path)
    if not p.is_file():
        return {"_load_error": "missing_file"}
    return json.loads(p.read_text(encoding="utf-8"))
