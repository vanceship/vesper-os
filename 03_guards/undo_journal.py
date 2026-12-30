#!/usr/bin/env python3
"""VesperOS Instant Undo Journal & Deterministic Mandate Envelope (`03_guards/undo_journal.py`).

Components:
  1. `UndoJournal`:
     - Prioritizes macOS APFS `cp -c` (`clonefile`) for 10-minute TTL instant CoW snapshots,
       falling back cleanly to `shutil.copy2` across volumes/non-APFS filesystems while
       recording the exact `clone_mode`.
     - Atomic `restore(action_id)` via sibling temporary file + `fsync` + `os.replace` +
       read-back SHA-256 verification; refuses expired overwrite unless `force=True`.
     - Hard-asserted `expire()` that ONLY deletes expired clone files inside `journal_dir/clones`
       and NEVER touches any original target path.
  2. `MandateEnvelope`:
     - Hardcodes non-removable Red-Line 5 categories (8 blocked actions + protected target guards).
     - Enforces deterministic gate checks: `kill_all` -> config tamper / schema -> redline action &
       target confinement -> `expires_at` TTL -> exact `(action, target, sha256(content_bytes))`.
"""

from __future__ import annotations

import argparse
import dataclasses
import fnmatch
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union
import uuid


def _load_kernel_adapters() -> ModuleType:
    alias = "vesper_kernel_adapters"
    if alias in sys.modules:
        return sys.modules[alias]
    adapter_path = Path(__file__).resolve().parents[1] / "02_kernel" / "adapters.py"
    spec = importlib.util.spec_from_file_location(alias, str(adapter_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load kernel adapters from {adapter_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


_adapters = _load_kernel_adapters()
VcsUndoAdapter = _adapters.VcsUndoAdapter


# =============================================================================
# Hardcoded, Non-Removable Physical Constitution Red-Line Blacklists
# =============================================================================

IMMUTABLE_REDLINE_ACTIONS: frozenset[str] = frozenset(
    {
        "spend_money",
        "third_party_auth",
        "delete_prod_data",
        "modify_core_infra",
        "modify_constitution",
        "modify_security_guard",
        "unlisted_external_send",
        "high_risk_escalation",
    }
)

IMMUTABLE_PROTECTED_TARGET_PATTERNS: Tuple[str, ...] = (
    "00_constitution",
    "00_constitution/*",
    "03_guards",
    "03_guards/*",
    "billing/*",
    "payments/*",
    "oauth/*",
    "prod/*",
    "infra/*",
    "outbound/*",
    ".git",
    ".git/*",
    ".env",
    ".env.*",
)

FORBIDDEN_REDLINE_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "redlines",
        "redline_blacklist",
        "override_redlines",
        "disable_redlines",
        "allow_redlines",
        "clear_redlines",
        "clear_blacklist",
        "bypass_redlines",
        "protected_targets",
    }
)

ALLOWED_ENVELOPE_TOP_KEYS: frozenset[str] = frozenset(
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

SUPPORTED_SIG_ALGS: frozenset[str] = frozenset({"hmac-sha256", "ssh-ed25519"})

MIN_TOMBSTONE_TTL_DAYS: float = 30.0
DEFAULT_TOMBSTONE_TTL_DAYS: float = 30.0
TOMBSTONE_KEEP_MARKER: str = ".vesper-keep"

SOVEREIGN_DENY_EXTENSIONS: Tuple[str, ...] = (
    ".duckdb",
    ".duckdb.wal",
    ".duckdb.tmp",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".sqlite-wal",
    ".sqlite-shm",
    ".env",
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".kdbx",
)

SOVEREIGN_DENY_DIR_NAMES: frozenset[str] = frozenset(
    {
        "raw",
        "raw_data",
        "raw-data",
        "rawdata",
        "sovereign",
        "sovereign_data",
        "prod",
        "prod_data",
        "production",
        "00_constitution",
        "03_guards",
        ".git",
        "ledger",
        "secrets",
        "credentials",
    }
)

_SHA256_RE_CHARS = frozenset("0123456789abcdef")


def _is_valid_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _SHA256_RE_CHARS for ch in value)
    )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_strictly_inside(child: Path, parent: Path) -> bool:
    child_res = child.resolve()
    parent_res = parent.resolve()
    try:
        child_res.relative_to(parent_res)
        return child_res != parent_res
    except ValueError:
        return False


# =============================================================================
# Exceptions
# =============================================================================


class UndoJournalError(Exception):
    """Base error for UndoJournal operations."""


class UndoNotFoundError(UndoJournalError):
    """Raised when a requested `action_id` is absent from `manifest.json`."""


class UndoExpiredError(UndoJournalError):
    """Raised when attempting to restore an expired snapshot without `force=True`."""


class UndoIntegrityError(UndoJournalError):
    """Raised when SHA-256 verification fails before or after restore/snapshot."""


class UndoSecurityViolationError(UndoJournalError):
    """Raised when path confinement invariants are violated."""


class TombstoneError(UndoJournalError):
    """Deterministic fail-closed error for 30-day same-volume tombstone operations."""

    def __init__(
        self,
        error_code: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(f"{error_code}: {message}")
        self.error_code = error_code
        self.details: Dict[str, Any] = dict(details or {})


class TombstoneCollisionError(TombstoneError):
    """Raised when restoring a tombstone would overwrite a different live file."""

    def __init__(
        self,
        message: str,
        *,
        expected_sha256: str,
        live_sha256: str,
        target_path: str,
    ) -> None:
        super().__init__(
            "RESTORE_COLLISION",
            message,
            details={
                "target_path": target_path,
                "expected_sha256": expected_sha256,
                "live_sha256": live_sha256,
            },
        )
        self.expected_sha256 = expected_sha256
        self.live_sha256 = live_sha256
        self.target_path = target_path


# =============================================================================
# Part 1: UndoJournal (APFS `cp -c` 10-Minute Instant Undo Log)
# =============================================================================


class UndoJournal:
    """Instant copy-on-write file snapshot and atomic SHA-256 verified restore journal."""

    CP_BIN = Path("/bin/cp")

    def __init__(
        self,
        journal_dir: Union[str, Path],
        vcs_adapter: Optional[VcsUndoAdapter] = None,
        repo_dir: Optional[Union[str, Path]] = None,
        ephemeral_roots: Optional[Sequence[Union[str, Path]]] = None,
    ) -> None:
        self.journal_dir = Path(journal_dir).resolve()
        self.clones_dir = self.journal_dir / "clones"
        self.tombstones_dir = self.journal_dir / "tombstones"
        self.tombstone_ledger_path = self.journal_dir / "tombstones_ledger.jsonl"
        self.manifest_path = (self.journal_dir / "manifest.json").resolve()
        self.vcs_adapter = vcs_adapter
        self.repo_dir = Path(repo_dir).resolve() if repo_dir is not None else None
        self.ephemeral_roots: Tuple[Path, ...] = tuple(
            Path(r).expanduser().resolve() for r in (ephemeral_roots or ())
        )

        self._verify_clones_root()
        self.clones_dir.mkdir(parents=True, exist_ok=True)
        if not self.manifest_path.exists():
            self._write_manifest_atomic([])

    def _verify_clones_root(self) -> None:
        if self.clones_dir.resolve() != self.clones_dir:
            raise UndoSecurityViolationError("UndoJournal clones directory resolves outside its registered path")

    def _read_manifest(self) -> List[dict]:
        if not self.manifest_path.is_file():
            return []
        raw = self.manifest_path.read_text(encoding="utf-8")
        if not raw.strip():
            return []
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            raise UndoIntegrityError("Corrupted manifest.json: root must be a JSON list")
        return parsed

    def _write_manifest_atomic(self, entries: Sequence[Mapping[str, object]]) -> None:
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(list(entries), ensure_ascii=False, indent=2).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(
            prefix=".manifest_tmp_",
            suffix=".json",
            dir=str(self.journal_dir),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(str(tmp_path), str(self.manifest_path))
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def list_entries(self) -> List[dict]:
        """Return all active snapshot records from `manifest.json`."""
        return [dict(item) for item in self._read_manifest()]

    def _clone_or_copy(self, src: Path, dst: Path) -> str:
        if sys.platform == "darwin" and self.CP_BIN.is_file():
            proc = subprocess.run(
                [str(self.CP_BIN), "-c", str(src), str(dst)],
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and dst.is_file():
                return "apfs_clonefile"
            if dst.exists():
                dst.unlink(missing_ok=True)

        shutil.copy2(str(src), str(dst))
        return "copy2_fallback"

    def snapshot(
        self,
        target_path: Union[str, Path],
        ttl_seconds: float = 600.0,
        now: Optional[float] = None,
    ) -> dict:
        """Capture an instant snapshot of `target_path` before mutation."""
        self._verify_clones_root()
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")

        raw_target = Path(target_path)
        if raw_target.is_symlink():
            raise UndoSecurityViolationError(
                f"Refusing to snapshot symlink target: {raw_target}"
            )
        target_abs = raw_target.resolve()
        if not target_abs.is_file():
            raise FileNotFoundError(f"Snapshot target file does not exist: {target_abs}")

        if target_abs == self.journal_dir or _is_strictly_inside(target_abs, self.journal_dir):
            raise UndoSecurityViolationError(
                "Target path must not reside inside UndoJournal directory"
            )

        created_at = float(time.time() if now is None else now)
        expires_at = created_at + float(ttl_seconds)
        before_sha256 = _file_sha256(target_abs)

        action_id = f"act_{int(created_at * 1000)}_{uuid.uuid4().hex[:10]}"
        backup_rel = f"clones/{action_id}.bak"
        backup_abs = (self.journal_dir / backup_rel).resolve()

        if not _is_strictly_inside(backup_abs, self.clones_dir):
            raise UndoSecurityViolationError("Computed backup path escaped clones directory")

        clone_mode = self._clone_or_copy(target_abs, backup_abs)
        backup_sha256 = _file_sha256(backup_abs)
        if backup_sha256 != before_sha256:
            backup_abs.unlink(missing_ok=True)
            raise UndoIntegrityError(
                f"Snapshot digest mismatch: source={before_sha256}, backup={backup_sha256}"
            )

        vcs_checkpoint: Optional[str] = None
        if self.vcs_adapter is not None and self.repo_dir is not None:
            vcs_checkpoint = self.vcs_adapter.record_checkpoint(self.repo_dir, label=action_id)

        entry = {
            "action_id": action_id,
            "target_path": str(target_abs),
            "backup_rel": backup_rel,
            "before_sha256": before_sha256,
            "created_at": created_at,
            "expires_at": expires_at,
            "clone_mode": clone_mode,
            "vcs_checkpoint": vcs_checkpoint,
        }

        entries = self._read_manifest()
        entries.append(entry)
        self._write_manifest_atomic(entries)
        return dict(entry)

    def restore(
        self,
        action_id: str,
        force: bool = False,
        now: Optional[float] = None,
    ) -> dict:
        """Atomically restore `target_path` from snapshot `action_id` with SHA-256 verification."""
        self._verify_clones_root()
        entries = self._read_manifest()
        matched: Optional[dict] = None
        for item in entries:
            if item.get("action_id") == action_id:
                matched = item
                break

        if matched is None:
            raise UndoNotFoundError(f"Unknown action_id: {action_id!r}")

        current_ts = float(time.time() if now is None else now)
        expires_at = float(matched["expires_at"])
        if current_ts > expires_at and not force:
            raise UndoExpiredError(
                f"Snapshot {action_id} expired at {expires_at} (now={current_ts}); "
                "pass force=True to override."
            )

        raw_backup = self.journal_dir / str(matched["backup_rel"])
        if raw_backup.is_symlink():
            raise UndoSecurityViolationError("Backup entry inside journal is an unexpected symlink")
        backup_abs = raw_backup.resolve()
        if not _is_strictly_inside(backup_abs, self.clones_dir) or not backup_abs.is_file():
            raise UndoIntegrityError(f"Backup clone missing or out of bounds: {backup_abs}")

        expected_sha256 = str(matched["before_sha256"])
        actual_backup_sha256 = _file_sha256(backup_abs)
        if actual_backup_sha256 != expected_sha256:
            raise UndoIntegrityError(
                f"Backup clone corrupted: expected {expected_sha256}, got {actual_backup_sha256}"
            )

        target_abs = Path(str(matched["target_path"]))
        if not target_abs.is_absolute() or target_abs.resolve() != target_abs:
            raise UndoSecurityViolationError("Snapshot target path now resolves to a different location")
        if target_abs == self.journal_dir or _is_strictly_inside(target_abs, self.journal_dir):
            raise UndoSecurityViolationError("Refusing to restore into UndoJournal directory")

        target_abs.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_str = tempfile.mkstemp(
            prefix=".vesper_restore_",
            dir=str(target_abs.parent),
        )
        tmp_path = Path(tmp_str)
        try:
            with os.fdopen(fd, "wb") as out_fh, backup_abs.open("rb") as in_fh:
                while True:
                    chunk = in_fh.read(65536)
                    if not chunk:
                        break
                    out_fh.write(chunk)
                out_fh.flush()
                os.fsync(out_fh.fileno())
            shutil.copymode(str(backup_abs), str(tmp_path))
            os.replace(str(tmp_path), str(target_abs))
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        restored_sha256 = _file_sha256(target_abs)
        if restored_sha256 != expected_sha256:
            raise UndoIntegrityError(
                f"Post-restore read-back SHA-256 mismatch: expected {expected_sha256}, got {restored_sha256}"
            )

        vcs_checkpoint_verified: Optional[bool] = None
        checkpoint = matched.get("vcs_checkpoint")
        if (
            isinstance(checkpoint, str)
            and checkpoint
            and self.vcs_adapter is not None
            and self.repo_dir is not None
        ):
            vcs_checkpoint_verified = self.vcs_adapter.verify_checkpoint(
                self.repo_dir,
                checkpoint,
            )

        return {
            "action_id": action_id,
            "target_path": str(target_abs),
            "restored_sha256": restored_sha256,
            "clone_mode": matched["clone_mode"],
            "forced": bool(force),
            "vcs_checkpoint_verified": vcs_checkpoint_verified,
        }

    def expire(self, now: Optional[float] = None) -> dict:
        """Purge expired snapshots strictly inside `journal_dir/clones` without touching target files."""
        self._verify_clones_root()
        current_ts = float(time.time() if now is None else now)
        entries = self._read_manifest()
        protected_business_targets: Set[Path] = {
            Path(str(item["target_path"])).resolve() for item in entries if "target_path" in item
        }

        kept: List[dict] = []
        expired_ids: List[str] = []

        for item in entries:
            expires_at = float(item["expires_at"])
            if current_ts <= expires_at:
                kept.append(item)
                continue

            raw_backup = self.journal_dir / str(item["backup_rel"])
            if raw_backup.is_symlink():
                raise UndoSecurityViolationError(
                    f"Security abort: expired backup entry is a symlink: {raw_backup}"
                )
            backup_abs = raw_backup.resolve()

            # Hard security assertions: ONLY touch files strictly inside `journal_dir/clones`
            # and NEVER touch any registered business target path.
            if not _is_strictly_inside(backup_abs, self.clones_dir):
                raise UndoSecurityViolationError(
                    f"Security abort: backup path {backup_abs} is outside journal clones dir {self.clones_dir}"
                )
            if backup_abs in protected_business_targets:
                raise UndoSecurityViolationError(
                    f"Security abort: backup path {backup_abs} collides with business target path"
                )
            if backup_abs == self.manifest_path:
                raise UndoSecurityViolationError(
                    "Security abort: backup path collides with manifest.json"
                )

            if backup_abs.exists():
                backup_abs.unlink()
            expired_ids.append(str(item["action_id"]))

        self._write_manifest_atomic(kept)
        return {
            "expired_count": len(expired_ids),
            "expired_ids": expired_ids,
            "remaining_count": len(kept),
        }

    # -------------------------------------------------------------------------
    # Part 1b: 30-Day Same-Volume Tombstone Mode (6 Hard Safety Locks)
    # -------------------------------------------------------------------------

    def _device_id_for_path(self, path: Path) -> int:
        """Return filesystem device ID (`st_dev`) via `os.lstat`."""
        return int(os.lstat(path).st_dev)

    def _ensure_tombstone_vault(self) -> None:
        if os.path.lexists(self.tombstones_dir) and os.path.islink(self.tombstones_dir):
            raise TombstoneError(
                "SYMLINK_REFUSED",
                f"Tombstones vault directory must not be a symlink: {self.tombstones_dir}",
            )
        if os.path.lexists(self.tombstone_ledger_path) and os.path.islink(self.tombstone_ledger_path):
            raise TombstoneError(
                "SYMLINK_REFUSED",
                f"Tombstone ledger file must not be a symlink: {self.tombstone_ledger_path}",
            )
        self.tombstones_dir.mkdir(parents=True, exist_ok=True)

    def _append_tombstone_ledger_fsync(self, record: Mapping[str, Any]) -> None:
        """Append a single JSONL record to `tombstones_ledger.jsonl` and `fsync` durably."""
        self._ensure_tombstone_vault()
        encoded = (json.dumps(dict(record), ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(self.tombstone_ledger_path), flags, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _read_tombstone_state(self) -> Dict[str, Dict[str, Any]]:
        """Replay write-ahead JSONL tombstone ledger into latest record per `tombstone_id`."""
        if os.path.lexists(self.tombstone_ledger_path) and os.path.islink(self.tombstone_ledger_path):
            raise TombstoneError("SYMLINK_REFUSED", "Tombstone ledger file is a symlink")
        if not self.tombstone_ledger_path.is_file():
            return {}
        state: Dict[str, Dict[str, Any]] = {}
        for raw_line in self.tombstone_ledger_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise TombstoneError("TOMBSTONE_INTEGRITY_ERROR", f"Corrupted tombstone ledger JSON: {exc}") from exc
            if not isinstance(rec, Mapping) or not isinstance(rec.get("tombstone_id"), str):
                raise TombstoneError("TOMBSTONE_INTEGRITY_ERROR", "Malformed tombstone ledger entry")
            tid = str(rec["tombstone_id"])
            merged = dict(state.get(tid, {}))
            merged.update(rec)
            state[tid] = merged
        return state

    @staticmethod
    def _validate_no_symlink_chain(root_resolved: Path, target_raw: Path) -> Path:
        """Verify neither `target_raw` nor any intermediate segment under `root_resolved` is a symlink."""
        raw_str = str(target_raw)
        if not raw_str or "\x00" in raw_str:
            raise TombstoneError("PATH_ESCAPE", "Target path is empty or contains NUL byte")
        if ".." in target_raw.parts:
            raise TombstoneError("PATH_ESCAPE", f"Parent traversal ('..') refused: {target_raw}")

        try:
            target_lstat = os.lstat(target_raw)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Tombstone target does not exist: {target_raw}") from exc
        if stat.S_ISLNK(target_lstat.st_mode):
            raise TombstoneError("SYMLINK_REFUSED", f"Refusing symlink target: {target_raw}")

        resolved_target = target_raw.resolve()
        try:
            rel = resolved_target.relative_to(root_resolved)
        except ValueError as exc:
            raise TombstoneError(
                "OUTSIDE_EPHEMERAL_ROOT",
                f"Target {resolved_target} is outside allowlisted root {root_resolved}",
            ) from exc
        if resolved_target == root_resolved:
            raise TombstoneError("OUTSIDE_EPHEMERAL_ROOT", "Refusing to tombstone ephemeral root directory itself")

        # Walk every path component under root_resolved with lstat to catch symlinked parent dirs.
        cur = root_resolved
        for part in rel.parts:
            cur = cur / part
            lst = os.lstat(cur)
            if stat.S_ISLNK(lst.st_mode):
                raise TombstoneError("SYMLINK_REFUSED", f"Refusing symlink component in target path: {cur}")

        # Walk lexical ancestor directories from target up until reaching matched root
        # (stops at root_resolved so OS symlinks above root like /var -> /private/var are unaffected).
        cur_lex = Path(os.path.abspath(str(target_raw))).parent
        while True:
            if cur_lex.resolve() == root_resolved:
                break
            if stat.S_ISLNK(os.lstat(cur_lex).st_mode):
                raise TombstoneError(
                    "SYMLINK_REFUSED",
                    f"Refusing symlinked directory component: {cur_lex}",
                )
            if cur_lex.parent == cur_lex:
                break
            cur_lex = cur_lex.parent
        return resolved_target

    @staticmethod
    def _assert_not_sovereign_data(target_abs: Path, matched_root: Path) -> None:
        """Enforce Hard-Deny Sovereign Data Guard even inside an allowlisted ephemeral root."""
        # 1. Check `.vesper-keep` marker in target directory and all ancestors up to matched_root.
        cur_dir = target_abs.parent
        while True:
            marker = cur_dir / TOMBSTONE_KEEP_MARKER
            if os.path.lexists(marker):
                raise TombstoneError(
                    "SOVEREIGN_DATA_DENIED",
                    f"Directory protected by {TOMBSTONE_KEEP_MARKER}: {cur_dir}",
                    details={"marker_path": str(marker)},
                )
            if cur_dir == matched_root or cur_dir.parent == cur_dir:
                break
            cur_dir = cur_dir.parent

        # 2. Check sensitive DB/ledger/secret file extensions and `.env*` names.
        lname = target_abs.name.lower()
        if lname == ".env" or lname.startswith(".env.") or any(lname.endswith(ext) for ext in SOVEREIGN_DENY_EXTENSIONS):
            raise TombstoneError(
                "SOVEREIGN_DATA_DENIED",
                f"Sensitive database/ledger/secret extension denied: {target_abs.name}",
                details={"filename": target_abs.name},
            )

        # 3. Check protected raw-data path component names inside the ephemeral root.
        rel_parts = target_abs.relative_to(matched_root).parts
        for part in rel_parts[:-1]:
            if part.lower() in SOVEREIGN_DENY_DIR_NAMES:
                raise TombstoneError(
                    "SOVEREIGN_DATA_DENIED",
                    f"Protected sovereign/raw-data directory segment denied: {part!r}",
                    details={"segment": part},
                )
        stem_lower = target_abs.stem.lower()
        if stem_lower in {"raw_data", "raw-data", "sovereign", "redlines"}:
            raise TombstoneError(
                "SOVEREIGN_DATA_DENIED",
                f"Protected sovereign filename denied: {target_abs.name!r}",
                details={"filename": target_abs.name},
            )

    def tombstone_remove(
        self,
        target_path: Union[str, Path],
        *,
        ephemeral_roots: Optional[Sequence[Union[str, Path]]] = None,
        reason: str = "ephemeral_cleanup",
        ttl_days: float = DEFAULT_TOMBSTONE_TTL_DAYS,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Safely move a derived-layer file into a 30-day same-volume tombstone vault."""
        # Lock 5 precondition: enforce minimum 30-day TTL.
        if (
            isinstance(ttl_days, bool)
            or not isinstance(ttl_days, (int, float))
            or not math.isfinite(float(ttl_days))
            or float(ttl_days) < MIN_TOMBSTONE_TTL_DAYS
        ):
            raise TombstoneError(
                "TTL_BELOW_MINIMUM",
                f"Tombstone ttl_days must be >= {MIN_TOMBSTONE_TTL_DAYS} (got {ttl_days!r})",
            )

        # Lock 1: Default-Deny Allowlist (`ephemeral_roots` must be explicitly provided and non-empty).
        eff_roots_raw = list(ephemeral_roots) if ephemeral_roots is not None else list(self.ephemeral_roots)
        if not eff_roots_raw:
            raise TombstoneError(
                "OUTSIDE_EPHEMERAL_ROOT",
                "Default-deny: no ephemeral_roots allowlist configured for tombstone removal",
            )

        raw_target = Path(target_path)
        if "\x00" in str(raw_target) or ".." in raw_target.parts:
            raise TombstoneError("PATH_ESCAPE", f"Unsafe target path refused: {target_path!r}")

        # Early lstat symlink check on raw path before resolving.
        try:
            raw_lst = os.lstat(raw_target)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Tombstone target does not exist: {raw_target}") from exc
        if stat.S_ISLNK(raw_lst.st_mode):
            raise TombstoneError("SYMLINK_REFUSED", f"Refusing symlink target: {raw_target}")
        if not stat.S_ISREG(raw_lst.st_mode):
            raise TombstoneError("NOT_REGULAR_FILE", f"Tombstone target must be a regular file: {raw_target}")

        # Check raw path lexical parent symlinks too (resolve parent vs lexical parent under allowlisted root).
        resolved_roots: List[Path] = []
        for r in eff_roots_raw:
            rp = Path(r).expanduser()
            if os.path.lexists(rp) and os.path.islink(rp):
                raise TombstoneError("SYMLINK_REFUSED", f"Allowlisted ephemeral_root must not be a symlink: {rp}")
            resolved_roots.append(rp.resolve())

        target_resolved = raw_target.resolve()
        matched_root: Optional[Path] = None
        for root_res in resolved_roots:
            if _is_strictly_inside(target_resolved, root_res):
                matched_root = root_res
                break
        if matched_root is None:
            raise TombstoneError(
                "OUTSIDE_EPHEMERAL_ROOT",
                f"Target {target_resolved} is outside allowlisted ephemeral_roots",
                details={"target_path": str(target_resolved)},
            )

        # Lock 4: Full symlink chain & containment check.
        target_abs = self._validate_no_symlink_chain(matched_root, raw_target)
        if target_abs == self.journal_dir or _is_strictly_inside(target_abs, self.journal_dir):
            raise TombstoneError("OUTSIDE_EPHEMERAL_ROOT", "Refusing to tombstone files inside UndoJournal")

        # Lock 2: Hard-Deny Sovereign Data Guard.
        self._assert_not_sovereign_data(target_abs, matched_root)

        # Lock 3: Same-Volume Enforcement (`st_dev`).
        self._ensure_tombstone_vault()
        src_dev = self._device_id_for_path(target_abs)
        vault_dev = self._device_id_for_path(self.tombstones_dir)
        if src_dev != vault_dev:
            raise TombstoneError(
                "CROSS_VOLUME_DENIED",
                f"Source device ({src_dev}) differs from tombstone vault device ({vault_dev}); cross-volume move refused",
                details={"source_st_dev": src_dev, "vault_st_dev": vault_dev},
            )

        # Lock 5: Write-Ahead Ledger + SHA-256 + `fsync` BEFORE atomic rename.
        ts = float(time.time() if now is None else now)
        expires_at = ts + float(ttl_days) * 86400.0
        file_sha = _file_sha256(target_abs)
        size_bytes = int(os.lstat(target_abs).st_size)

        tombstone_id = f"tmb_{int(ts * 1000)}_{uuid.uuid4().hex[:10]}"
        vault_rel = f"tombstones/{tombstone_id}.tmb"
        vault_abs = (self.journal_dir / vault_rel).resolve()
        if not _is_strictly_inside(vault_abs, self.tombstones_dir):
            raise TombstoneError("PATH_ESCAPE", "Computed tombstone vault path escaped tombstones directory")

        base_entry: Dict[str, Any] = {
            "tombstone_id": tombstone_id,
            "original_path": str(target_abs),
            "vault_rel": vault_rel,
            "sha256": file_sha,
            "size_bytes": size_bytes,
            "ttl_days": float(ttl_days),
            "created_at": ts,
            "expires_at": expires_at,
            "reason": str(reason).strip() or "ephemeral_cleanup",
            "status": "PENDING_MOVE",
        }
        self._append_tombstone_ledger_fsync(base_entry)

        try:
            os.replace(str(target_abs), str(vault_abs))
        except Exception as exc:
            self._append_tombstone_ledger_fsync(
                {**base_entry, "status": "MOVE_FAILED", "error": str(exc), "updated_at": ts}
            )
            raise

        committed = {**base_entry, "status": "TOMBSTONED", "updated_at": ts}
        self._append_tombstone_ledger_fsync(committed)
        return committed

    def tombstone_restore(
        self,
        tombstone_id: str,
        *,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Restore a tombstoned file with SHA-256 verification and Restore Collision Guard."""
        self._ensure_tombstone_vault()
        state = self._read_tombstone_state()
        rec = state.get(str(tombstone_id))
        if rec is None:
            raise TombstoneError("TOMBSTONE_NOT_FOUND", f"Unknown tombstone_id: {tombstone_id!r}")
        if rec.get("status") != "TOMBSTONED":
            raise TombstoneError(
                "ALREADY_RESTORED_OR_PRUNED",
                f"Tombstone {tombstone_id!r} is in state {rec.get('status')!r}",
            )

        expected_sha = str(rec["sha256"])
        raw_vault = self.journal_dir / str(rec["vault_rel"])
        if os.path.lexists(raw_vault) and os.path.islink(raw_vault):
            raise TombstoneError("SYMLINK_REFUSED", "Vault tombstone file is an unexpected symlink")
        vault_abs = raw_vault.resolve()
        if not _is_strictly_inside(vault_abs, self.tombstones_dir) or not vault_abs.is_file():
            raise TombstoneError("TOMBSTONE_INTEGRITY_ERROR", f"Vault file missing or out of bounds: {vault_abs}")

        actual_vault_sha = _file_sha256(vault_abs)
        if actual_vault_sha != expected_sha:
            raise TombstoneError(
                "TOMBSTONE_INTEGRITY_ERROR",
                f"Vault tombstone SHA-256 mismatch: expected {expected_sha}, got {actual_vault_sha}",
                details={"expected_sha256": expected_sha, "actual_vault_sha256": actual_vault_sha},
            )

        orig_path = Path(str(rec["original_path"]))
        if not orig_path.is_absolute() or ".." in orig_path.parts or "\x00" in str(orig_path):
            raise TombstoneError("PATH_ESCAPE", f"Invalid recorded original_path: {orig_path}")
        if orig_path == self.journal_dir or _is_strictly_inside(orig_path, self.journal_dir):
            raise TombstoneError("PATH_ESCAPE", "Refusing to restore tombstone inside UndoJournal")

        ts = float(time.time() if now is None else now)

        # Lock 6: Restore Collision Guard
        # `original_path` was recorded fully resolved, so any symlink now present on an existing
        # ancestor was planted after tombstoning: refuse instead of writing through it.
        for ancestor in orig_path.parents:
            if os.path.lexists(ancestor) and stat.S_ISLNK(os.lstat(ancestor).st_mode):
                raise TombstoneError(
                    "SYMLINK_REFUSED",
                    f"Restore destination has a symlinked ancestor directory: {ancestor}",
                    details={"symlink_component": str(ancestor)},
                )
        if os.path.lexists(orig_path):
            lst = os.lstat(orig_path)
            if stat.S_ISLNK(lst.st_mode):
                raise TombstoneError("SYMLINK_REFUSED", f"Live destination is a symlink: {orig_path}")
            if not stat.S_ISREG(lst.st_mode):
                raise TombstoneCollisionError(
                    f"Destination path exists as non-regular file: {orig_path}",
                    expected_sha256=expected_sha,
                    live_sha256="NON_REGULAR_FILE",
                    target_path=str(orig_path),
                )
            live_sha = _file_sha256(orig_path)
            if live_sha == expected_sha:
                return {
                    "tombstone_id": tombstone_id,
                    "original_path": str(orig_path),
                    "status": "ALREADY_PRESENT_IDENTICAL",
                    "restored": False,
                    "idempotent": True,
                    "expected_sha256": expected_sha,
                    "live_sha256": live_sha,
                }
            raise TombstoneCollisionError(
                f"Refusing to overwrite newer live file at {orig_path}",
                expected_sha256=expected_sha,
                live_sha256=live_sha,
                target_path=str(orig_path),
            )

        orig_path.parent.mkdir(parents=True, exist_ok=True)
        parent_dev = self._device_id_for_path(orig_path.parent)
        vault_dev = self._device_id_for_path(vault_abs)
        if parent_dev != vault_dev:
            raise TombstoneError(
                "CROSS_VOLUME_DENIED",
                f"Cannot atomic-restore across volumes (parent={parent_dev}, vault={vault_dev})",
            )

        os.replace(str(vault_abs), str(orig_path))
        restored_sha = _file_sha256(orig_path)
        if restored_sha != expected_sha:
            raise TombstoneError(
                "TOMBSTONE_INTEGRITY_ERROR",
                f"Post-restore SHA-256 mismatch: expected {expected_sha}, got {restored_sha}",
            )

        self._append_tombstone_ledger_fsync(
            {
                **rec,
                "status": "RESTORED",
                "restored_at": ts,
                "updated_at": ts,
            }
        )
        return {
            "tombstone_id": tombstone_id,
            "original_path": str(orig_path),
            "status": "RESTORED",
            "restored": True,
            "idempotent": False,
            "restored_sha256": restored_sha,
        }

    def tombstone_list(
        self,
        *,
        now: Optional[float] = None,
        include_inactive: bool = False,
    ) -> List[Dict[str, Any]]:
        """List tombstoned files from the write-ahead ledger."""
        ts = float(time.time() if now is None else now)
        state = self._read_tombstone_state()
        out: List[Dict[str, Any]] = []
        for tid in sorted(state.keys()):
            rec = state[tid]
            if not include_inactive and rec.get("status") != "TOMBSTONED":
                continue
            rem_sec = float(rec.get("expires_at", 0.0)) - ts
            out.append(
                {
                    **rec,
                    "remaining_days": round(max(0.0, rem_sec) / 86400.0, 3),
                    "expired": rem_sec < 0.0,
                }
            )
        return out

    def tombstone_prune(self, *, now: Optional[float] = None) -> Dict[str, Any]:
        """Purge expired tombstone vault files strictly inside `journal_dir/tombstones`."""
        self._ensure_tombstone_vault()
        if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now))):
            raise TombstoneError("INVALID_NOW", f"tombstone_prune now must be a finite number (got {now!r})")
        ts = float(time.time() if now is None else now)
        state = self._read_tombstone_state()
        pruned_ids: List[str] = []
        remaining_count = 0

        # Validate every active record BEFORE deleting anything (fail closed on tampered ledgers).
        min_ttl_sec = MIN_TOMBSTONE_TTL_DAYS * 86400.0
        expiry_by_id: Dict[str, float] = {}
        for tid, rec in state.items():
            if rec.get("status") != "TOMBSTONED":
                continue
            vals = [rec.get("expires_at"), rec.get("created_at"), rec.get("ttl_days")]
            if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) for v in vals):
                raise TombstoneError("TOMBSTONE_INTEGRITY_ERROR", f"Tombstone {tid!r} has non-numeric expiry fields")
            exp_f, created_f, ttl_f = (float(v) for v in vals)
            if ttl_f < MIN_TOMBSTONE_TTL_DAYS or exp_f + 1e-6 < created_f + min_ttl_sec:
                raise TombstoneError(
                    "TOMBSTONE_INTEGRITY_ERROR",
                    f"Tombstone {tid!r} expiry violates the {MIN_TOMBSTONE_TTL_DAYS}-day minimum retention",
                )
            expiry_by_id[tid] = exp_f

        for tid, rec in sorted(state.items()):
            if rec.get("status") != "TOMBSTONED":
                continue
            expires_at = expiry_by_id[tid]
            if ts <= expires_at:
                remaining_count += 1
                continue

            raw_vault = self.journal_dir / str(rec["vault_rel"])
            if os.path.lexists(raw_vault) and os.path.islink(raw_vault):
                raise TombstoneError("SYMLINK_REFUSED", f"Expired tombstone entry is a symlink: {raw_vault}")
            vault_abs = raw_vault.resolve()
            if not _is_strictly_inside(vault_abs, self.tombstones_dir):
                raise TombstoneError("PATH_ESCAPE", f"Expired tombstone path escapes vault: {vault_abs}")
            if str(vault_abs) == str(rec.get("original_path")):
                raise TombstoneError("PATH_ESCAPE", "Refusing to prune path matching original_path")

            if vault_abs.exists():
                vault_abs.unlink()
            self._append_tombstone_ledger_fsync(
                {
                    **rec,
                    "status": "PRUNED",
                    "pruned_at": ts,
                    "updated_at": ts,
                }
            )
            pruned_ids.append(tid)

        return {
            "pruned_count": len(pruned_ids),
            "pruned_ids": pruned_ids,
            "remaining_count": remaining_count,
        }


# =============================================================================
# Part 2: MandateEnvelope (Deterministic Authorization Validator)
# =============================================================================


@dataclasses.dataclass(frozen=True)
class AuthorizationDecision:
    """Deterministic result of a `MandateEnvelope.authorize` check."""

    allowed: bool
    error_code: str
    reason: str
    normalized_target: Optional[str] = None
    content_sha256: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "error_code": self.error_code,
            "reason": self.reason,
            "normalized_target": self.normalized_target,
            "content_sha256": self.content_sha256,
        }


class MandateEnvelope:
    """Deterministic time-bounded and SHA-256-locked authorization validator."""

    def __init__(
        self,
        envelope_data: object,
        workspace_root: Union[str, Path],
        kill_flag_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.kill_flag_path = (
            Path(kill_flag_path).resolve()
            if kill_flag_path is not None
            else (self.workspace_root / ".vesper_journal" / "KILL_ALL.flag").resolve()
        )
        self._local_kill_all = False
        self._raw_data = envelope_data
        self._tamper_error: Optional[str] = None
        self._schema_error: Optional[str] = None

        self.envelope_id: str = ""
        self.issued_at: float = 0.0
        self.expires_at: float = 0.0
        self._envelope_kill_all: bool = False
        # Indexed grants: (action, normalized_rel_target) -> set of approved sha256 digests
        self._grants_by_pair: Dict[Tuple[str, str], Set[str]] = {}
        self._approved_targets: Set[str] = set()

        self._parse_and_validate_envelope(envelope_data)

    @property
    def redline_actions(self) -> frozenset[str]:
        """Immutable copy of the 5-category Red-Line blocked actions."""
        return IMMUTABLE_REDLINE_ACTIONS

    def _parse_and_validate_envelope(self, data: object) -> None:
        if not isinstance(data, Mapping) or len(data) == 0:
            self._schema_error = "Envelope must be a non-empty JSON object"
            return

        # Check explicit attempts to clear, override, or disable redline blacklists.
        for key in data.keys():
            if not isinstance(key, str):
                self._schema_error = "Envelope keys must be strings"
                return
            if key in FORBIDDEN_REDLINE_OVERRIDE_KEYS:
                self._tamper_error = (
                    f"Attempted to override immutable redline configuration via key {key!r}"
                )
                return

        if isinstance(data.get("kill_all"), bool) and data.get("kill_all") is True:
            self._envelope_kill_all = True

        unknown_keys = set(data.keys()) - ALLOWED_ENVELOPE_TOP_KEYS
        if unknown_keys:
            self._schema_error = f"Unknown envelope fields: {sorted(unknown_keys)}"
            return

        env_id = data.get("envelope_id")
        if not isinstance(env_id, str) or not env_id.strip():
            self._schema_error = "Missing or invalid 'envelope_id'"
            return
        self.envelope_id = env_id.strip()

        raw_issued = data.get("issued_at")
        raw_expires = data.get("expires_at")
        if (
            isinstance(raw_issued, bool)
            or not isinstance(raw_issued, (int, float))
            or isinstance(raw_expires, bool)
            or not isinstance(raw_expires, (int, float))
        ):
            self._schema_error = "'issued_at' and 'expires_at' must be numbers"
            return

        try:
            self.issued_at = float(raw_issued)
            self.expires_at = float(raw_expires)
        except OverflowError:
            self._schema_error = "'issued_at' and 'expires_at' must be finite"
            return
        if not (math.isfinite(self.issued_at) and math.isfinite(self.expires_at)):
            self._schema_error = "'issued_at' and 'expires_at' must be finite"
            return

        raw_kill = data.get("kill_all", False)
        if not isinstance(raw_kill, bool):
            self._schema_error = "'kill_all' must be a boolean"
            return
        self._envelope_kill_all = raw_kill

        # Optional cryptographic metadata fields (required by redline_guard G6 unlock path).
        if "sig_alg" in data:
            sig_alg = data.get("sig_alg")
            if not isinstance(sig_alg, str) or sig_alg not in SUPPORTED_SIG_ALGS:
                self._schema_error = f"'sig_alg' must be one of {sorted(SUPPORTED_SIG_ALGS)}"
                return
        for sig_field in ("key_id", "signature", "nonce"):
            if sig_field in data:
                val = data.get(sig_field)
                if not isinstance(val, str) or not val.strip():
                    self._schema_error = f"'{sig_field}' must be a non-empty string"
                    return

        raw_grants = data.get("grants")
        if not isinstance(raw_grants, list) or len(raw_grants) == 0:
            self._schema_error = "'grants' must be a non-empty list"
            return

        for idx, item in enumerate(raw_grants):
            if not isinstance(item, Mapping):
                self._schema_error = f"Grant #{idx} must be an object"
                return
            if set(item.keys()) != {"action", "target", "content_sha256"}:
                if any(k in FORBIDDEN_REDLINE_OVERRIDE_KEYS for k in item.keys()):
                    self._tamper_error = f"Grant #{idx} contains forbidden redline override key"
                    return
                self._schema_error = (
                    f"Grant #{idx} must contain exact keys {{'action', 'target', 'content_sha256'}}"
                )
                return

            g_action = item.get("action")
            g_target = item.get("target")
            g_sha = item.get("content_sha256")
            if not isinstance(g_action, str) or not g_action.strip():
                self._schema_error = f"Grant #{idx} invalid action"
                return
            if not isinstance(g_target, str) or not g_target.strip():
                self._schema_error = f"Grant #{idx} invalid target"
                return
            if not _is_valid_sha256_hex(g_sha):
                self._schema_error = f"Grant #{idx} invalid 64-hex lowercase content_sha256"
                return

            norm_grant_target, err = self._normalize_target(g_target)
            if err is not None or norm_grant_target is None:
                # Keep envelope parseable so individual requests still receive precise
                # redline/bounds errors, or record under raw normalized string if out-of-bounds.
                continue

            self._approved_targets.add(norm_grant_target)
            self._grants_by_pair.setdefault((g_action.strip(), norm_grant_target), set()).add(
                str(g_sha)
            )

    def _normalize_target(self, target: Union[str, Path]) -> Tuple[Optional[str], Optional[str]]:
        raw_str = str(target).strip()
        if not raw_str or "\x00" in raw_str:
            return None, "Target path is empty or contains NUL byte"

        raw_path = Path(raw_str)
        if ".." in raw_path.parts:
            return None, f"Lexical parent traversal ('..') forbidden in target: {raw_str!r}"

        candidate = raw_path if raw_path.is_absolute() else (self.workspace_root / raw_path)
        try:
            resolved = candidate.resolve()
        except OSError as exc:
            return None, f"Failed to resolve target path: {exc}"

        if not _is_strictly_inside(resolved, self.workspace_root):
            return None, f"Target resolves outside workspace_root: {raw_str!r}"

        rel_posix = resolved.relative_to(self.workspace_root).as_posix()
        return rel_posix, None

    @staticmethod
    def _matches_protected_redline_target(norm_rel_posix: str) -> bool:
        lowered = norm_rel_posix.lower()
        pure = PurePosixPath(lowered)
        parts = pure.parts
        if not parts:
            return True
        top = parts[0]
        if top in {"00_constitution", "03_guards", ".git"}:
            return True
        if pure.name == ".env" or pure.name.startswith(".env."):
            return True
        for pattern in IMMUTABLE_PROTECTED_TARGET_PATTERNS:
            if fnmatch.fnmatchcase(lowered, pattern.lower()):
                return True
        return False

    def trigger_kill_all(self) -> Path:
        """Activate emergency stop flag immediately across memory and persistent disk."""
        self._local_kill_all = True
        self.kill_flag_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"kill_all": True, "triggered_at": time.time(), "envelope_id": self.envelope_id}
        ).encode("utf-8")
        fd, tmp_str = tempfile.mkstemp(
            prefix=".kill_tmp_",
            dir=str(self.kill_flag_path.parent),
        )
        tmp_path = Path(tmp_str)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(str(tmp_path), str(self.kill_flag_path))
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        return self.kill_flag_path

    def is_kill_all_active(self) -> bool:
        return (
            self._local_kill_all
            or self._envelope_kill_all
            or self.kill_flag_path.exists()
        )

    def authorize(
        self,
        action: str,
        target: Union[str, Path],
        content_bytes: bytes,
        now: Optional[float] = None,
    ) -> AuthorizationDecision:
        """Deterministically authorize `(action, target, content_bytes)` through 4 strict gates."""
        # Gate 1: Emergency Stop (`kill_all`) check FIRST.
        if self.is_kill_all_active():
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_KILL_ALL_ACTIVE",
                reason="Emergency kill_all stop flag is active; all envelopes invalidated",
            )

        # Gate 0: Config tamper resistance & envelope schema sanity.
        if self._tamper_error is not None:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_REDLINE_CONFIG_OVERRIDE_FORBIDDEN",
                reason=self._tamper_error,
            )
        if self._schema_error is not None:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_MALFORMED_ENVELOPE",
                reason=self._schema_error,
            )
        if not isinstance(action, str) or not action.strip():
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_MALFORMED_REQUEST",
                reason="Action must be a non-empty string",
            )
        if not isinstance(content_bytes, (bytes, bytearray)):
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_MALFORMED_REQUEST",
                reason="content_bytes must be raw bytes",
            )

        clean_action = action.strip()
        actual_sha256 = hashlib.sha256(bytes(content_bytes)).hexdigest()

        # Gate 2a: Hardcoded Red-Line 5 blocked actions (case-insensitive, cannot be whitelisted).
        if clean_action.lower() in IMMUTABLE_REDLINE_ACTIONS:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_REDLINE_ACTION",
                reason=f"Action {clean_action!r} is permanently blocked by Red-Line Constitution",
                content_sha256=actual_sha256,
            )

        # Path confinement check (blocks traversal, absolute escape, and symlink escape).
        norm_target, path_err = self._normalize_target(target)
        if path_err is not None or norm_target is None:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_PATH_OUT_OF_BOUNDS",
                reason=path_err or "Target path out of workspace bounds",
                content_sha256=actual_sha256,
            )

        # Gate 2b: Hardcoded Red-Line protected target guard.
        if self._matches_protected_redline_target(norm_target):
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_REDLINE_PROTECTED_TARGET",
                reason=f"Target {norm_target!r} is protected by Red-Line Constitution boundary",
                normalized_target=norm_target,
                content_sha256=actual_sha256,
            )

        # Gate 3: Time-window / TTL expiration check.
        current_ts = float(time.time() if now is None else now)
        if self.expires_at <= self.issued_at or current_ts >= self.expires_at:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_ENVELOPE_EXPIRED",
                reason=f"Envelope expired at {self.expires_at} (now={current_ts})",
                normalized_target=norm_target,
                content_sha256=actual_sha256,
            )
        if current_ts < self.issued_at:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_ENVELOPE_NOT_YET_VALID",
                reason=f"Envelope issued_at={self.issued_at} is in the future (now={current_ts})",
                normalized_target=norm_target,
                content_sha256=actual_sha256,
            )

        # Gate 4: Exact `(action, target, sha256(content_bytes))` tuple verification.
        if norm_target not in self._approved_targets:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_UNLISTED_TARGET",
                reason=f"Target {norm_target!r} is not listed in mandate envelope grants",
                normalized_target=norm_target,
                content_sha256=actual_sha256,
            )

        approved_hashes = self._grants_by_pair.get((clean_action, norm_target))
        if not approved_hashes:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_UNLISTED_ACTION",
                reason=f"Action {clean_action!r} is not authorized for target {norm_target!r}",
                normalized_target=norm_target,
                content_sha256=actual_sha256,
            )

        if actual_sha256 not in approved_hashes:
            return AuthorizationDecision(
                allowed=False,
                error_code="ERR_CONTENT_SHA256_MISMATCH",
                reason="Payload SHA-256 differs from envelope-locked digest",
                normalized_target=norm_target,
                content_sha256=actual_sha256,
            )

        return AuthorizationDecision(
            allowed=True,
            error_code="OK",
            reason="Authorized by deterministic mandate envelope",
            normalized_target=norm_target,
            content_sha256=actual_sha256,
        )


def tombstone_remove(
    journal_dir: Union[str, Path],
    target_path: Union[str, Path],
    *,
    ephemeral_roots: Sequence[Union[str, Path]],
    reason: str = "ephemeral_cleanup",
    ttl_days: float = DEFAULT_TOMBSTONE_TTL_DAYS,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Module-level convenience wrapper for `UndoJournal.tombstone_remove`."""
    return UndoJournal(journal_dir, ephemeral_roots=ephemeral_roots).tombstone_remove(
        target_path,
        ephemeral_roots=ephemeral_roots,
        reason=reason,
        ttl_days=ttl_days,
        now=now,
    )


def tombstone_restore(
    journal_dir: Union[str, Path],
    tombstone_id: str,
    *,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Module-level convenience wrapper for `UndoJournal.tombstone_restore`."""
    return UndoJournal(journal_dir).tombstone_restore(tombstone_id, now=now)


def tombstone_list(
    journal_dir: Union[str, Path],
    *,
    now: Optional[float] = None,
    include_inactive: bool = False,
) -> List[Dict[str, Any]]:
    """Module-level convenience wrapper for `UndoJournal.tombstone_list`."""
    return UndoJournal(journal_dir).tombstone_list(now=now, include_inactive=include_inactive)


def tombstone_prune(
    journal_dir: Union[str, Path],
    *,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Module-level convenience wrapper for `UndoJournal.tombstone_prune`."""
    return UndoJournal(journal_dir).tombstone_prune(now=now)


def run_tombstone_doctor_check() -> Dict[str, Any]:
    """Compact self-check for 30-day same-volume tombstone mode invoked by `vesper doctor`."""
    passed: List[str] = []
    failures: List[Dict[str, str]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_tmb_") as tmp_tmb:
            troot = Path(tmp_tmb).resolve()
            ephem = troot / "derived"
            ephem.mkdir()
            outside = troot / "outside.txt"
            outside.write_bytes(b"keep")
            j_probe = UndoJournal(troot / "journal", ephemeral_roots=[ephem])
            try:
                j_probe.tombstone_remove(outside)
                failures.append({"case": "default_deny_outside", "expected": "OUTSIDE_EPHEMERAL_ROOT", "actual": "allowed"})
            except TombstoneError as exc:
                if exc.error_code == "OUTSIDE_EPHEMERAL_ROOT":
                    passed.append("default_deny_outside")
                else:
                    failures.append({"case": "default_deny_outside", "expected": "OUTSIDE_EPHEMERAL_ROOT", "actual": exc.error_code})
            temp_f = ephem / "cache.tmp"
            temp_f.write_bytes(b"derived-v1")
            trec = j_probe.tombstone_remove(temp_f, ttl_days=30.0, now=1000.0)
            trest = j_probe.tombstone_restore(trec["tombstone_id"], now=1001.0)
            if trest["restored"] and temp_f.read_bytes() == b"derived-v1":
                passed.append("same_volume_roundtrip")
            else:
                failures.append({"case": "same_volume_roundtrip", "expected": "restored", "actual": str(trest)})
    except Exception as exc:
        failures.append({"case": "tombstone_runtime", "expected": "ok", "actual": str(exc)})
    return {
        "ok": len(failures) == 0,
        "total_cases": 2,
        "passed_cases": passed,
        "failures": failures,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="VesperOS UndoJournal & MandateEnvelope CLI utility."
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_snap = sub.add_parser("snapshot", help="Take an instant snapshot of a target file.")
    p_snap.add_argument("--journal", type=Path, required=True)
    p_snap.add_argument("--target", type=Path, required=True)
    p_snap.add_argument("--ttl", type=float, default=600.0)

    p_rest = sub.add_parser("restore", help="Restore a target file from action_id.")
    p_rest.add_argument("--journal", type=Path, required=True)
    p_rest.add_argument("--action-id", type=str, required=True)
    p_rest.add_argument("--force", action="store_true")

    p_exp = sub.add_parser("expire", help="Purge expired clone backups inside journal.")
    p_exp.add_argument("--journal", type=Path, required=True)

    p_trm = sub.add_parser("tombstone-remove", help="Move an allowlisted ephemeral file to the 30-day tombstone vault.")
    p_trm.add_argument("--journal", type=Path, required=True)
    p_trm.add_argument("--target", type=Path, required=True)
    p_trm.add_argument("--ephemeral-root", type=Path, action="append", required=True)
    p_trm.add_argument("--reason", type=str, default="ephemeral_cleanup")
    p_trm.add_argument("--ttl-days", type=float, default=DEFAULT_TOMBSTONE_TTL_DAYS)

    p_trst = sub.add_parser("tombstone-restore", help="Restore a tombstoned file with collision guard.")
    p_trst.add_argument("--journal", type=Path, required=True)
    p_trst.add_argument("--tombstone-id", type=str, required=True)

    p_tlst = sub.add_parser("tombstone-list", help="List tombstoned files.")
    p_tlst.add_argument("--journal", type=Path, required=True)
    p_tlst.add_argument("--all", action="store_true", dest="include_inactive")

    p_tprn = sub.add_parser("tombstone-prune", help="Prune expired tombstones strictly inside the vault.")
    p_tprn.add_argument("--journal", type=Path, required=True)

    args = parser.parse_args(argv)
    journal = UndoJournal(args.journal)

    try:
        if args.subcmd == "snapshot":
            res: Any = journal.snapshot(args.target, ttl_seconds=args.ttl)
        elif args.subcmd == "restore":
            res = journal.restore(args.action_id, force=args.force)
        elif args.subcmd == "expire":
            res = journal.expire()
        elif args.subcmd == "tombstone-remove":
            res = journal.tombstone_remove(
                args.target,
                ephemeral_roots=args.ephemeral_root,
                reason=args.reason,
                ttl_days=args.ttl_days,
            )
        elif args.subcmd == "tombstone-restore":
            res = journal.tombstone_restore(args.tombstone_id)
        elif args.subcmd == "tombstone-list":
            res = {"entries": journal.tombstone_list(include_inactive=args.include_inactive)}
        else:
            res = journal.tombstone_prune()
    except TombstoneError as exc:
        print(
            json.dumps(
                {"ok": False, "error_code": exc.error_code, "error": str(exc), **exc.details},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
