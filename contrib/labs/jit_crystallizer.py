#!/usr/bin/env python3
"""VesperOS JIT Incremental Crystallizer (`05_engines/jit_crystallizer.py`).

Pure-stdlib deterministic trajectory crystallization and zero-token receipt cache:
  - SQLite WAL ledger created atomically with `0600` file permissions and symlink-safe checks.
  - Records verified task executions (`observe`) and promotes `task_key` to `crystallized`
    once `success_count >= min_successes` (minimum 2) with bound `tool_path`, `tool_sha256`,
    `operator_version`, and `rule_version`.
  - Fail-closed incremental lookup (`check`) returning `REUSE_RECEIPT` only when status,
    `input_hash`, `operator_version`, `rule_version`, live `tool_sha256`, `expires_at`,
    and live `output_sha256` (when present) all match exactly.
  - Automatic deopt (`run_or_deopt` / `record_failure`) with strict subprocess hygiene
    (`shell=False`, scrubbed environment, strict timeout, bounded output capture) and
    optional Immunity Bank failure seed recording.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

SCHEMA_VERSION = "1.4.0"
STATUS_OBSERVED = "observed"
STATUS_CRYSTALLIZED = "crystallized"
STATUS_DEOPTED = "deopted"
VALID_STATUSES = frozenset({STATUS_OBSERVED, STATUS_CRYSTALLIZED, STATUS_DEOPTED})

DECISION_REUSE = "REUSE_RECEIPT"
DECISION_MISS = "MISS_RECOMPUTE"
DECISION_DEOPT = "DEOPT_FALLBACK"
DECISION_EXECUTED = "TOOL_EXECUTED"

DEFAULT_MIN_SUCCESSES = 2
DEFAULT_TTL_SECONDS = 86400.0
DEFAULT_TIMEOUT_SEC = 10.0
DEFAULT_MAX_OUTPUT_BYTES = 65536

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

LEDGER_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jit_receipts (
    task_key TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    operator_version TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    tool_path TEXT,
    tool_sha256 TEXT,
    output_path TEXT,
    output_sha256 TEXT,
    success_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    last_reason_code TEXT
);

CREATE TABLE IF NOT EXISTS jit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_key TEXT NOT NULL,
    event_type TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jit_receipts_status ON jit_receipts (status);
CREATE INDEX IF NOT EXISTS idx_jit_events_task_key ON jit_events (task_key);
"""


class JitCrystallizerError(Exception):
    """Base exception for JIT Crystallizer errors."""


class JitSecurityError(JitCrystallizerError):
    """Raised when symlink or path safety checks fail."""


def _is_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file_safe(path: Union[str, Path]) -> Tuple[Optional[str], Optional[str]]:
    """Compute SHA-256 of a regular non-symlink file; returns `(digest, error_code)`."""
    raw = Path(path)
    if "\x00" in str(raw):
        return None, "INVALID_PATH_NUL"
    try:
        lst = os.lstat(raw)
    except FileNotFoundError:
        return None, "FILE_MISSING"
    except OSError:
        return None, "FILE_UNREADABLE"
    if stat.S_ISLNK(lst.st_mode):
        return None, "SYMLINK_REFUSED"
    if not stat.S_ISREG(lst.st_mode):
        return None, "NOT_REGULAR_FILE"
    digest = hashlib.sha256()
    try:
        with raw.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return None, "FILE_UNREADABLE"
    return digest.hexdigest(), None


def _read_regular_file_nofollow(path: Union[str, Path]) -> Tuple[Optional[bytes], int, Optional[str]]:
    """Read a regular non-symlink file through one `O_NOFOLLOW` descriptor; returns `(data, st_mode, error_code)`."""
    raw = str(path)
    if "\x00" in raw:
        return None, 0, "INVALID_PATH_NUL"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw, flags)
    except FileNotFoundError:
        return None, 0, "FILE_MISSING"
    except OSError as exc:
        if exc.errno == errno.ELOOP or os.path.islink(raw):
            return None, 0, "SYMLINK_REFUSED"
        return None, 0, "FILE_UNREADABLE"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, 0, "NOT_REGULAR_FILE"
        chunks: List[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError:
        return None, 0, "FILE_UNREADABLE"
    finally:
        os.close(fd)
    return b"".join(chunks), int(st.st_mode), None


def _coerce_now(now: Optional[float]) -> float:
    """Return a finite wall-clock timestamp; rejects `bool`, `NaN`, and infinities fail-closed."""
    if now is None:
        return float(time.time())
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
        raise ValueError("now must be a finite number (bool/NaN/inf are rejected)")
    return float(now)


def _kill_process_group(proc: "subprocess.Popen[bytes]") -> None:
    """SIGKILL the whole session/process group of `proc` so no grandchild outlives the run."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass


def _assert_not_symlink(path: Path, label: str) -> None:
    if "\x00" in str(path):
        raise JitSecurityError(f"{label} contains NUL byte")
    if os.path.lexists(path):
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode):
            raise JitSecurityError(f"Refusing symlink for {label}: {path}")


def _ensure_private_file_atomic(path: Path) -> None:
    """Atomically ensure a SQLite ledger path exists as a regular `0600` non-symlink file."""
    _assert_not_symlink(path, "ledger_db")
    for suffix in ("-wal", "-shm", "-journal"):
        _assert_not_symlink(Path(str(path) + suffix), f"ledger_db{suffix}")

    path.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(path):
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(path), flags, 0o600)
        except FileExistsError:
            _assert_not_symlink(path, "ledger_db")
        else:
            os.close(fd)
    else:
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            raise JitSecurityError(f"Ledger path is not a regular file: {path}")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _tighten_wal_permissions(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if os.path.lexists(p) and not os.path.islink(p):
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


def _apply_wal_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA busy_timeout=5000;")
    deadline = time.monotonic() + 5.0
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL;").fetchone()
            break
        except sqlite3.OperationalError as exc:
            if str(exc) != "database is locked" or time.monotonic() >= deadline:
                raise
            time.sleep(0.01)
    conn.execute("PRAGMA synchronous=NORMAL;")


def _append_immunity_seed(
    bank_path: Union[str, Path],
    *,
    task_key: str,
    reason_code: str,
    detail: str,
    input_hash: Optional[str],
    tool_path: Optional[str],
    created_at: float,
) -> str:
    """Append a deduplicated minimized failure seed JSONL line to an Immunity Bank."""
    target = Path(bank_path).expanduser()
    _assert_not_symlink(target, "immunity_bank")
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(target) and not os.path.isfile(target):
        raise JitSecurityError(f"Immunity bank path is not a regular file: {target}")

    fingerprint_obj = {
        "source": "jit_crystallizer",
        "task_key": task_key,
        "reason_code": reason_code,
        "input_hash": input_hash or "",
        "tool_name": Path(tool_path).name if tool_path else "",
    }
    seed_sha256 = _sha256_bytes(
        json.dumps(fingerprint_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    seed_id = f"jit_{seed_sha256[:16]}"

    existing_hashes = set()
    if target.is_file():
        for line in target.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                if isinstance(rec, Mapping) and isinstance(rec.get("seed_sha256"), str):
                    existing_hashes.add(rec["seed_sha256"])
            except json.JSONDecodeError:
                continue

    if seed_sha256 in existing_hashes:
        return seed_id

    seed_record = {
        "seed_id": seed_id,
        "seed_sha256": seed_sha256,
        "source": "jit_crystallizer",
        "task_key": task_key,
        "reason_code": reason_code,
        "detail": detail[:512],
        "input_hash": input_hash,
        "created_at": created_at,
    }
    encoded = (json.dumps(seed_record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(target), flags, 0o600)
    try:
        os.write(fd, encoded)
        os.fsync(fd)
    finally:
        os.close(fd)
    return seed_id


def _build_scrubbed_env(tmp_dir: Path) -> Dict[str, str]:
    """Build a minimal scrubbed subprocess environment without host secrets or user vars."""
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "TMPDIR": str(tmp_dir),
        "TEMP": str(tmp_dir),
        "TMP": str(tmp_dir),
        "HOME": str(tmp_dir),
        "LC_ALL": "C",
        "LANG": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _drain_stream_bounded(stream: Any, limit: int, out_buf: bytearray, flag: List[bool]) -> None:
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            rem = limit - len(out_buf)
            if rem > 0:
                out_buf.extend(chunk[:rem])
                if len(chunk) > rem:
                    flag[0] = True
            else:
                flag[0] = True
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _run_bounded_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_sec: float,
    max_output_bytes: int,
) -> Tuple[Optional[int], bytes, bytes, bool, bool, bool]:
    """Execute a subprocess with `shell=False`, strict timeout, and memory-bounded output capture.

    The child runs in its own session so the entire process group (including any
    backgrounded grandchildren) is killed on timeout and reaped after exit.
    Returns `(returncode, stdout_bytes, stderr_bytes, timed_out, truncated, stdout_truncated)`.
    """
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd),
        env=dict(env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=(os.name == "posix"),
    )
    out_buf = bytearray()
    err_buf = bytearray()
    out_trunc = [False]
    err_trunc = [False]

    t_out = threading.Thread(
        target=_drain_stream_bounded,
        args=(proc.stdout, max_output_bytes, out_buf, out_trunc),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream_bounded,
        args=(proc.stderr, max_output_bytes, err_buf, err_trunc),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        _kill_process_group(proc)
        proc.wait()

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)

    truncated = bool(out_trunc[0] or err_trunc[0])
    return (
        (None if timed_out else proc.returncode),
        bytes(out_buf),
        bytes(err_buf),
        timed_out,
        truncated,
        bool(out_trunc[0]),
    )


def _row_to_receipt(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "task_key": str(row["task_key"]),
        "input_hash": str(row["input_hash"]),
        "operator_version": str(row["operator_version"]),
        "rule_version": str(row["rule_version"]),
        "tool_path": row["tool_path"],
        "tool_sha256": row["tool_sha256"],
        "output_path": row["output_path"],
        "output_sha256": row["output_sha256"],
        "success_count": int(row["success_count"]),
        "status": str(row["status"]),
        "expires_at": float(row["expires_at"]),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
        "last_reason_code": row["last_reason_code"],
    }


class JitCrystallizer:
    """SQLite WAL JIT Incremental Crystallizer and 0-token receipt verifier."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        raw_str = str(db_path)
        if raw_str == ":memory:":
            self.db_path_str = ":memory:"
            self.db_path: Optional[Path] = None
        else:
            raw_path = Path(raw_str).expanduser()
            _assert_not_symlink(raw_path, "ledger_db")
            resolved_parent = raw_path.parent.resolve()
            self.db_path = resolved_parent / raw_path.name
            _ensure_private_file_atomic(self.db_path)
            self.db_path_str = str(self.db_path)

        self.conn = sqlite3.connect(self.db_path_str, timeout=5.0, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        try:
            _apply_wal_pragmas(self.conn)
            self.conn.executescript(LEDGER_SCHEMA_SQL)
            if self.db_path is not None:
                _tighten_wal_permissions(self.db_path)
        except Exception:
            self.conn.close()
            raise

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "JitCrystallizer":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def journal_mode(self) -> str:
        return str(self.conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()

    def _log_event(
        self,
        task_key: str,
        event_type: str,
        reason_code: str,
        detail: str,
        ts: float,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO jit_events (task_key, event_type, reason_code, detail, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (task_key, event_type, reason_code, detail[:512], ts),
        )

    @staticmethod
    def _validate_core_args(
        task_key: str,
        input_hash: str,
        operator_version: str,
        rule_version: str,
    ) -> Tuple[str, str, str, str]:
        tk = str(task_key).strip()
        if not tk:
            raise ValueError("task_key must be a non-empty string")
        ih = str(input_hash).strip().lower()
        if not _is_sha256_hex(ih):
            raise ValueError("input_hash must be a valid 64-char lowercase hex SHA-256")
        ov = str(operator_version).strip()
        if not ov:
            raise ValueError("operator_version must be a non-empty string")
        rv = str(rule_version).strip()
        if not rv:
            raise ValueError("rule_version must be a non-empty string")
        return tk, ih, ov, rv

    def observe(
        self,
        *,
        task_key: str,
        input_hash: str,
        operator_version: str,
        rule_version: str,
        tool_path: Optional[Union[str, Path]] = None,
        output_sha256: Optional[str] = None,
        output_path: Optional[Union[str, Path]] = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        min_successes: int = DEFAULT_MIN_SUCCESSES,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Record a verified execution and auto-promote once `success_count >= min_successes`."""
        tk, ih, ov, rv = self._validate_core_args(task_key, input_hash, operator_version, rule_version)
        if isinstance(min_successes, bool) or not isinstance(min_successes, int) or min_successes < 2:
            raise ValueError("min_successes must be an integer >= 2")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a finite number > 0")

        ts = _coerce_now(now)
        expires_at = ts + float(ttl_seconds)

        norm_tool_path: Optional[str] = None
        computed_tool_sha: Optional[str] = None
        if tool_path is not None:
            raw_tp = Path(tool_path).expanduser()
            _assert_not_symlink(raw_tp, "tool_path")
            tool_sha, tool_err = _sha256_file_safe(raw_tp)
            if tool_err is not None or tool_sha is None:
                raise JitCrystallizerError(f"Invalid tool_path ({tool_err}): {raw_tp}")
            norm_tool_path = str(raw_tp.resolve())
            computed_tool_sha = tool_sha

        norm_output_path: Optional[str] = None
        resolved_output_sha: Optional[str] = None
        if output_path is not None:
            raw_op = Path(output_path).expanduser()
            _assert_not_symlink(raw_op, "output_path")
            out_sha, out_err = _sha256_file_safe(raw_op)
            if out_err is not None or out_sha is None:
                raise JitCrystallizerError(f"Invalid output_path ({out_err}): {raw_op}")
            norm_output_path = str(raw_op.resolve())
            resolved_output_sha = out_sha
        if output_sha256 is not None:
            clean_osha = str(output_sha256).strip().lower()
            if not _is_sha256_hex(clean_osha):
                raise ValueError("output_sha256 must be a valid 64-char lowercase hex SHA-256")
            if resolved_output_sha is not None and resolved_output_sha != clean_osha:
                raise JitCrystallizerError("Provided output_sha256 does not match output_path content")
            resolved_output_sha = clean_osha

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                "SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)
            ).fetchone()

            if row is None:
                success_count = 1
                created_at = ts
            else:
                same_lineage = (
                    str(row["operator_version"]) == ov
                    and str(row["rule_version"]) == rv
                    and str(row["status"]) != STATUS_DEOPTED
                    and (
                        computed_tool_sha is None
                        or row["tool_sha256"] is None
                        or str(row["tool_sha256"]) == computed_tool_sha
                    )
                )
                if same_lineage:
                    success_count = int(row["success_count"]) + 1
                    created_at = float(row["created_at"])
                    if norm_tool_path is None and row["tool_path"] is not None:
                        norm_tool_path = str(row["tool_path"])
                        computed_tool_sha = str(row["tool_sha256"]) if row["tool_sha256"] else None
                else:
                    success_count = 1
                    created_at = ts

            can_crystallize = (
                success_count >= min_successes
                and norm_tool_path is not None
                and computed_tool_sha is not None
                and resolved_output_sha is not None
            )
            status = STATUS_CRYSTALLIZED if can_crystallize else STATUS_OBSERVED
            reason = "AUTO_CRYSTALLIZED" if can_crystallize else "OBSERVED"

            self.conn.execute(
                """
                INSERT INTO jit_receipts (
                    task_key, input_hash, operator_version, rule_version,
                    tool_path, tool_sha256, output_path, output_sha256,
                    success_count, status, expires_at, created_at, updated_at, last_reason_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_key) DO UPDATE SET
                    input_hash = excluded.input_hash,
                    operator_version = excluded.operator_version,
                    rule_version = excluded.rule_version,
                    tool_path = excluded.tool_path,
                    tool_sha256 = excluded.tool_sha256,
                    output_path = excluded.output_path,
                    output_sha256 = excluded.output_sha256,
                    success_count = excluded.success_count,
                    status = excluded.status,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at,
                    updated_at = excluded.updated_at,
                    last_reason_code = excluded.last_reason_code
                """,
                (
                    tk,
                    ih,
                    ov,
                    rv,
                    norm_tool_path,
                    computed_tool_sha,
                    norm_output_path,
                    resolved_output_sha,
                    success_count,
                    status,
                    expires_at,
                    created_at,
                    ts,
                    reason,
                ),
            )
            self._log_event(tk, "observe", reason, f"success_count={success_count}", ts)
            updated_row = self.conn.execute(
                "SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)
            ).fetchone()
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

        if self.db_path is not None:
            _tighten_wal_permissions(self.db_path)
        return _row_to_receipt(updated_row)

    def promote(
        self,
        *,
        task_key: str,
        tool_path: Union[str, Path],
        output_sha256: Optional[str] = None,
        output_path: Optional[Union[str, Path]] = None,
        min_successes: int = DEFAULT_MIN_SUCCESSES,
        ttl_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Explicitly promote an observed `task_key` to `crystallized` after binding `tool_path`."""
        tk = str(task_key).strip()
        if not tk:
            raise ValueError("task_key must be non-empty")
        if isinstance(min_successes, bool) or not isinstance(min_successes, int) or min_successes < 2:
            raise ValueError("min_successes must be an integer >= 2")

        raw_tp = Path(tool_path).expanduser()
        _assert_not_symlink(raw_tp, "tool_path")
        tool_sha, tool_err = _sha256_file_safe(raw_tp)
        if tool_err is not None or tool_sha is None:
            raise JitCrystallizerError(f"Invalid tool_path ({tool_err}): {raw_tp}")
        norm_tool_path = str(raw_tp.resolve())

        ts = _coerce_now(now)

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute(
                "SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)
            ).fetchone()
            if row is None:
                raise JitCrystallizerError(f"Unknown task_key: {tk!r}")
            if str(row["status"]) == STATUS_DEOPTED:
                raise JitCrystallizerError(f"Cannot promote deopted task_key {tk!r} without fresh observations")
            if int(row["success_count"]) < min_successes:
                raise JitCrystallizerError(
                    f"Insufficient verified successes for {tk!r}: {row['success_count']} < {min_successes}"
                )

            norm_out_path = row["output_path"]
            eff_out_sha = row["output_sha256"]
            if output_path is not None:
                raw_op = Path(output_path).expanduser()
                _assert_not_symlink(raw_op, "output_path")
                out_sha, out_err = _sha256_file_safe(raw_op)
                if out_err is not None or out_sha is None:
                    raise JitCrystallizerError(f"Invalid output_path ({out_err}): {raw_op}")
                norm_out_path = str(raw_op.resolve())
                eff_out_sha = out_sha
            if output_sha256 is not None:
                clean_osha = str(output_sha256).strip().lower()
                if not _is_sha256_hex(clean_osha):
                    raise ValueError("output_sha256 must be a valid 64-char lowercase hex SHA-256")
                if output_path is not None and eff_out_sha != clean_osha:
                    raise JitCrystallizerError("output_sha256 does not match output_path content")
                eff_out_sha = clean_osha

            if not _is_sha256_hex(eff_out_sha):
                raise JitCrystallizerError("Cannot promote without a valid output_sha256")

            eff_expires = float(row["expires_at"])
            if ttl_seconds is not None:
                if (
                    isinstance(ttl_seconds, bool)
                    or not isinstance(ttl_seconds, (int, float))
                    or not math.isfinite(float(ttl_seconds))
                    or ttl_seconds <= 0
                ):
                    raise ValueError("ttl_seconds must be a finite number > 0")
                eff_expires = ts + float(ttl_seconds)

            self.conn.execute(
                """
                UPDATE jit_receipts
                SET tool_path = ?, tool_sha256 = ?, output_path = ?, output_sha256 = ?,
                    status = ?, expires_at = ?, updated_at = ?, last_reason_code = ?
                WHERE task_key = ?
                """,
                (
                    norm_tool_path,
                    tool_sha,
                    norm_out_path,
                    eff_out_sha,
                    STATUS_CRYSTALLIZED,
                    eff_expires,
                    ts,
                    "PROMOTED",
                    tk,
                ),
            )
            self._log_event(tk, "promote", "PROMOTED", f"tool_sha256={tool_sha[:12]}", ts)
            updated_row = self.conn.execute(
                "SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)
            ).fetchone()
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

        return _row_to_receipt(updated_row)

    def check(
        self,
        *,
        task_key: str,
        input_hash: str,
        operator_version: str,
        rule_version: str,
        output_path: Optional[Union[str, Path]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Fail-closed incremental receipt check returning `REUSE_RECEIPT` or `MISS_RECOMPUTE`."""
        tk = str(task_key).strip()

        def _miss(code: str, reason: str, receipt: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            return {
                "schema_version": SCHEMA_VERSION,
                "decision": DECISION_MISS,
                "task_key": tk,
                "reason_code": code,
                "reason": reason,
                "receipt": receipt,
            }

        try:
            ts = _coerce_now(now)
        except ValueError:
            return _miss("MISS_INVALID_NOW", "now must be a finite number (bool/NaN/inf rejected)")
        if not tk:
            return _miss("MISS_INVALID_TASK_KEY", "task_key must be non-empty")
        ih = str(input_hash).strip().lower()
        if not _is_sha256_hex(ih):
            return _miss("MISS_INVALID_INPUT_HASH", "input_hash is not a valid 64-hex SHA-256")
        ov = str(operator_version).strip()
        rv = str(rule_version).strip()
        if not ov or not rv:
            return _miss("MISS_INVALID_VERSION", "operator_version and rule_version must be non-empty")

        row = self.conn.execute("SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)).fetchone()
        if row is None:
            return _miss("MISS_NOT_FOUND", f"No receipt recorded for task_key {tk!r}")

        try:
            receipt = _row_to_receipt(row)
        except Exception:
            return _miss("MISS_CORRUPTED_RECEIPT", "Stored receipt row is corrupted")

        status = receipt["status"]
        if status == STATUS_DEOPTED:
            return _miss("MISS_DEOPTED", f"Task {tk!r} is deopted and requires recomputation", receipt)
        if status != STATUS_CRYSTALLIZED:
            return _miss("MISS_NOT_CRYSTALLIZED", f"Task {tk!r} status is {status!r}, not crystallized", receipt)
        if receipt["success_count"] < DEFAULT_MIN_SUCCESSES:
            return _miss(
                "MISS_INSUFFICIENT_SUCCESSES",
                f"Crystallized receipt records only {receipt['success_count']} verified successes",
                receipt,
            )
        if receipt["input_hash"] != ih:
            return _miss("MISS_INPUT_HASH_MISMATCH", "input_hash differs from crystallized receipt", receipt)
        if receipt["operator_version"] != ov:
            return _miss("MISS_OPERATOR_VERSION_MISMATCH", "operator_version differs from crystallized receipt", receipt)
        if receipt["rule_version"] != rv:
            return _miss("MISS_RULE_VERSION_MISMATCH", "rule_version differs from crystallized receipt", receipt)
        if not math.isfinite(receipt["expires_at"]) or ts >= receipt["expires_at"]:
            return _miss("MISS_EXPIRED", f"Receipt expired at {receipt['expires_at']} (now={ts})", receipt)

        rec_tool_path = receipt["tool_path"]
        rec_tool_sha = receipt["tool_sha256"]
        if not rec_tool_path or not _is_sha256_hex(rec_tool_sha):
            return _miss("MISS_TOOL_UNBOUND", "Receipt is missing bound tool_path or tool_sha256", receipt)

        live_tool_sha, tool_err = _sha256_file_safe(rec_tool_path)
        if tool_err is not None or live_tool_sha is None:
            return _miss(f"MISS_TOOL_{tool_err}", f"Crystallized tool verification failed: {tool_err}", receipt)
        if live_tool_sha != rec_tool_sha:
            return _miss("MISS_TOOL_HASH_MISMATCH", "Live tool SHA-256 differs from recorded tool_sha256", receipt)

        rec_out_sha = receipt["output_sha256"]
        if not _is_sha256_hex(rec_out_sha):
            return _miss("MISS_OUTPUT_HASH_INVALID", "Recorded output_sha256 is invalid", receipt)

        effective_out_path = output_path if output_path is not None else receipt["output_path"]
        if effective_out_path is not None:
            live_out_sha, out_err = _sha256_file_safe(effective_out_path)
            if out_err is not None or live_out_sha is None:
                return _miss(f"MISS_OUTPUT_{out_err}", f"Existing output artifact check failed: {out_err}", receipt)
            if live_out_sha != rec_out_sha:
                return _miss("MISS_OUTPUT_HASH_MISMATCH", "Existing output artifact SHA-256 differs from receipt", receipt)

        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_REUSE,
            "task_key": tk,
            "reason_code": "RECEIPT_EXACT_MATCH",
            "reason": "All receipt invariants verified; zero-token reuse authorized",
            "receipt": receipt,
        }

    def record_failure(
        self,
        *,
        task_key: str,
        reason_code: str,
        reason: str = "",
        input_hash: Optional[str] = None,
        immunity_bank_path: Optional[Union[str, Path]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Transition `task_key` to `deopted` and optionally append a failure seed to Immunity Bank."""
        tk = str(task_key).strip()
        if not tk:
            raise ValueError("task_key must be non-empty")
        rc = str(reason_code).strip() or "DEOPT_FAILURE"
        detail = str(reason).strip() or rc
        ts = _coerce_now(now)

        tool_path_for_seed: Optional[str] = None
        eff_input_hash = input_hash

        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self.conn.execute("SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)).fetchone()
            if row is not None:
                tool_path_for_seed = row["tool_path"]
                if eff_input_hash is None:
                    eff_input_hash = row["input_hash"]
                self.conn.execute(
                    """
                    UPDATE jit_receipts
                    SET status = ?, success_count = 0, updated_at = ?, last_reason_code = ?
                    WHERE task_key = ?
                    """,
                    (STATUS_DEOPTED, ts, rc, tk),
                )
            else:
                zero_hash = "0" * 64
                self.conn.execute(
                    """
                    INSERT INTO jit_receipts (
                        task_key, input_hash, operator_version, rule_version,
                        tool_path, tool_sha256, output_path, output_sha256,
                        success_count, status, expires_at, created_at, updated_at, last_reason_code
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tk,
                        eff_input_hash if _is_sha256_hex(eff_input_hash) else zero_hash,
                        "unknown",
                        "unknown",
                        None,
                        None,
                        None,
                        None,
                        0,
                        STATUS_DEOPTED,
                        ts,
                        ts,
                        ts,
                        rc,
                    ),
                )
            self._log_event(tk, "deopt", rc, detail, ts)
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

        seed_id: Optional[str] = None
        if immunity_bank_path is not None:
            seed_id = _append_immunity_seed(
                immunity_bank_path,
                task_key=tk,
                reason_code=rc,
                detail=detail,
                input_hash=eff_input_hash,
                tool_path=tool_path_for_seed,
                created_at=ts,
            )

        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_DEOPT,
            "task_key": tk,
            "status": STATUS_DEOPTED,
            "reason_code": rc,
            "reason": detail,
            "deopted_at": ts,
            "immunity_seed_id": seed_id,
        }

    def run_or_deopt(
        self,
        *,
        task_key: str,
        input_hash: str,
        operator_version: str,
        rule_version: str,
        tool_args: Sequence[str] = (),
        expected_json_keys: Optional[Sequence[str]] = None,
        output_path: Optional[Union[str, Path]] = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        immunity_bank_path: Optional[Union[str, Path]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Run a verified crystallized tool in a scrubbed subprocess, auto-deopting on any failure."""
        tk, ih, ov, rv = self._validate_core_args(task_key, input_hash, operator_version, rule_version)
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, (int, float))
            or not math.isfinite(float(timeout_sec))
            or timeout_sec <= 0
        ):
            raise ValueError("timeout_sec must be a finite number > 0")
        if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be an integer > 0")

        ts = _coerce_now(now)

        row = self.conn.execute("SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)).fetchone()
        if row is None:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_NOT_FOUND",
                reason="No crystallized tool registered for task_key",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )

        receipt = _row_to_receipt(row)
        if receipt["status"] != STATUS_CRYSTALLIZED:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_NOT_CRYSTALLIZED",
                reason=f"Task status is {receipt['status']!r}, expected crystallized",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )
        if receipt["operator_version"] != ov or receipt["rule_version"] != rv:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_VERSION_DRIFT",
                reason="operator_version or rule_version drifted from crystallized receipt",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )
        if receipt["success_count"] < DEFAULT_MIN_SUCCESSES:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_INSUFFICIENT_SUCCESSES",
                reason="Crystallized receipt lacks the minimum verified success count",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )
        if not math.isfinite(receipt["expires_at"]) or ts >= receipt["expires_at"]:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_EXPIRED",
                reason=f"Crystallized tool expired at {receipt['expires_at']}",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )

        rec_tool_path = receipt["tool_path"]
        rec_tool_sha = receipt["tool_sha256"]
        if not rec_tool_path or not _is_sha256_hex(rec_tool_sha):
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_TOOL_UNBOUND",
                reason="Crystallized receipt lacks tool_path or tool_sha256",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )

        # TOCTOU-safe: read the tool bytes once through an O_NOFOLLOW descriptor, verify that exact
        # payload, and execute a private copy of the verified bytes (never the mutable original path).
        tool_bytes, tool_mode, tool_err = _read_regular_file_nofollow(rec_tool_path)
        live_tool_sha = _sha256_bytes(tool_bytes) if tool_bytes is not None else None
        if tool_err is not None or live_tool_sha != rec_tool_sha:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_TOOL_TAMPERED" if tool_err is None else f"DEOPT_TOOL_{tool_err}",
                reason="Crystallized tool failed SHA-256 or symlink integrity verification",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )

        tool_file = Path(rec_tool_path)
        str_args = [str(a) for a in tool_args]

        t0 = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="vesper_jit_run_") as sandbox_tmp:
            tmp_path = Path(sandbox_tmp).resolve()
            verified_tool = tmp_path / ("vesper_jit_tool" + tool_file.suffix)
            exec_bits = 0o700 if (tool_mode & 0o111) else 0o600
            vfd = os.open(
                str(verified_tool),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                exec_bits,
            )
            try:
                os.write(vfd, tool_bytes if tool_bytes is not None else b"")
            finally:
                os.close(vfd)
            if tool_file.suffix == ".py":
                cmd = [sys.executable, "-B", str(verified_tool), *str_args]
            else:
                cmd = [str(verified_tool), *str_args]
            env = _build_scrubbed_env(tmp_path)
            try:
                rc, out_bytes, err_bytes, timed_out, truncated, out_truncated = _run_bounded_subprocess(
                    cmd,
                    cwd=tmp_path,
                    env=env,
                    timeout_sec=float(timeout_sec),
                    max_output_bytes=int(max_output_bytes),
                )
            except OSError as exc:
                return self.record_failure(
                    task_key=tk,
                    reason_code="DEOPT_EXEC_ERROR",
                    reason=f"Tool execution failed to launch: {exc}",
                    input_hash=ih,
                    immunity_bank_path=immunity_bank_path,
                    now=ts,
                )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if timed_out:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_TIMEOUT",
                reason=f"Crystallized tool exceeded timeout {timeout_sec}s",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )
        if rc != 0:
            err_preview = err_bytes.decode("utf-8", errors="replace").strip()[:240]
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_NONZERO_EXIT",
                reason=f"Crystallized tool exited with rc={rc}: {err_preview}",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )
        if out_truncated:
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_OUTPUT_TRUNCATED",
                reason=f"Crystallized tool stdout exceeded max_output_bytes={max_output_bytes}; truncated output is never accepted",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )

        out_text = out_bytes.decode("utf-8", errors="replace")
        if not out_text.strip():
            return self.record_failure(
                task_key=tk,
                reason_code="DEOPT_EMPTY_OUTPUT",
                reason="Crystallized tool produced empty output (non-vacuous check failed)",
                input_hash=ih,
                immunity_bank_path=immunity_bank_path,
                now=ts,
            )

        parsed_json: Any = None
        if expected_json_keys is not None:
            try:
                parsed_json = json.loads(out_text)
            except json.JSONDecodeError as exc:
                return self.record_failure(
                    task_key=tk,
                    reason_code="DEOPT_SCHEMA_MISMATCH",
                    reason=f"Output is not valid JSON: {exc}",
                    input_hash=ih,
                    immunity_bank_path=immunity_bank_path,
                    now=ts,
                )
            if not isinstance(parsed_json, Mapping):
                return self.record_failure(
                    task_key=tk,
                    reason_code="DEOPT_SCHEMA_MISMATCH",
                    reason="Expected JSON object output from crystallized tool",
                    input_hash=ih,
                    immunity_bank_path=immunity_bank_path,
                    now=ts,
                )
            missing_keys = [k for k in expected_json_keys if k not in parsed_json]
            if missing_keys:
                return self.record_failure(
                    task_key=tk,
                    reason_code="DEOPT_SCHEMA_MISMATCH",
                    reason=f"Missing required JSON keys: {missing_keys}",
                    input_hash=ih,
                    immunity_bank_path=immunity_bank_path,
                    now=ts,
                )

        norm_out_path: Optional[str] = None
        if output_path is not None:
            raw_op = Path(output_path).expanduser()
            _assert_not_symlink(raw_op, "output_path")
            raw_op.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_out = tempfile.mkstemp(prefix=".jit_out_", dir=str(raw_op.parent))
            tmp_out_path = Path(tmp_out)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(out_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(str(tmp_out_path), str(raw_op))
            except Exception:
                if tmp_out_path.exists():
                    tmp_out_path.unlink(missing_ok=True)
                raise
            norm_out_path = str(raw_op.resolve())

        out_sha256 = _sha256_bytes(out_bytes)
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.conn.execute(
                """
                UPDATE jit_receipts
                SET input_hash = ?, output_path = ?, output_sha256 = ?,
                    updated_at = ?, last_reason_code = ?
                WHERE task_key = ?
                """,
                (ih, norm_out_path, out_sha256, ts, "TOOL_EXECUTED", tk),
            )
            self._log_event(tk, "run", "TOOL_EXECUTED", f"elapsed_ms={elapsed_ms}", ts)
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_EXECUTED,
            "ok": True,
            "task_key": tk,
            "returncode": 0,
            "elapsed_ms": elapsed_ms,
            "truncated": truncated,
            "output_sha256": out_sha256,
            "output_path": norm_out_path,
            "stdout": out_text,
            "parsed_json": parsed_json,
        }

    def status(self, task_key: Optional[str] = None) -> Dict[str, Any]:
        """Return ledger summary counts and matching receipt records."""
        if task_key is not None:
            tk = str(task_key).strip()
            row = self.conn.execute("SELECT * FROM jit_receipts WHERE task_key = ?", (tk,)).fetchone()
            return {
                "schema_version": SCHEMA_VERSION,
                "db_path": self.db_path_str,
                "journal_mode": self.journal_mode(),
                "found": row is not None,
                "receipt": _row_to_receipt(row) if row is not None else None,
            }

        rows = self.conn.execute(
            "SELECT * FROM jit_receipts ORDER BY updated_at DESC, task_key ASC"
        ).fetchall()
        counts = {STATUS_OBSERVED: 0, STATUS_CRYSTALLIZED: 0, STATUS_DEOPTED: 0}
        receipts: List[Dict[str, Any]] = []
        for row in rows:
            rec = _row_to_receipt(row)
            st = rec["status"]
            if st in counts:
                counts[st] += 1
            receipts.append(rec)
        return {
            "schema_version": SCHEMA_VERSION,
            "db_path": self.db_path_str,
            "journal_mode": self.journal_mode(),
            "total_count": len(receipts),
            "counts": counts,
            "receipts": receipts,
        }


def run_doctor_check(repo_root: Path) -> Dict[str, Any]:
    """Compact self-check invoked by `vesper doctor`."""
    schema_path = repo_root / "01_contracts" / "jit_receipt.schema.json"
    if not schema_path.is_file():
        schema_path = repo_root / "python" / "01_contracts" / "jit_receipt.schema.json"
    passed: List[str] = []
    failures: List[Dict[str, str]] = []

    schema_ok = False
    if not schema_path.is_file():
        failures.append({"case": "jit_schema_exists", "expected": "file", "actual": "missing"})
    else:
        try:
            doc = json.loads(schema_path.read_text(encoding="utf-8"))
            defs = doc.get("$defs") if isinstance(doc, Mapping) else None
            rdef = defs.get("JitReceipt") if isinstance(defs, Mapping) else None
            req = set(rdef.get("required") or []) if isinstance(rdef, Mapping) else set()
            if {"task_key", "input_hash", "operator_version", "rule_version", "tool_sha256", "output_sha256", "status"} <= req:
                schema_ok = True
                passed.append("jit_schema_valid")
            else:
                failures.append({"case": "jit_schema_valid", "expected": "JitReceipt", "actual": "incomplete"})
        except Exception as exc:
            failures.append({"case": "jit_schema_valid", "expected": "valid_json", "actual": str(exc)})

    try:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_jit_") as tmp:
            root = Path(tmp).resolve()
            tool = root / "ok_tool.py"
            tool.write_text('import json\nprint(json.dumps({"ok": True}))\n', encoding="utf-8")
            in_hash = _sha256_bytes(b"doc-input")
            out_hash = _sha256_bytes(b'{"ok": true}\n')
            with JitCrystallizer(root / "jit.sqlite") as jit:
                if jit.journal_mode() == "wal":
                    passed.append("wal_ledger_active")
                else:
                    failures.append({"case": "wal_ledger_active", "expected": "wal", "actual": jit.journal_mode()})
                jit.observe(
                    task_key="doc.probe",
                    input_hash=in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    tool_path=tool,
                    output_sha256=out_hash,
                    now=1000.0,
                )
                rec = jit.observe(
                    task_key="doc.probe",
                    input_hash=in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    tool_path=tool,
                    output_sha256=out_hash,
                    now=1001.0,
                )
                chk = jit.check(
                    task_key="doc.probe",
                    input_hash=in_hash,
                    operator_version="op-1",
                    rule_version="r-1",
                    now=1002.0,
                )
                if rec["status"] == STATUS_CRYSTALLIZED and chk["decision"] == DECISION_REUSE:
                    passed.append("auto_promote_and_reuse")
                else:
                    failures.append({"case": "auto_promote_and_reuse", "expected": "REUSE_RECEIPT", "actual": str(chk["decision"])})
                miss = jit.check(
                    task_key="doc.probe",
                    input_hash=in_hash,
                    operator_version="op-2",
                    rule_version="r-1",
                    now=1002.0,
                )
                if miss["decision"] == DECISION_MISS:
                    passed.append("version_drift_fail_closed")
                else:
                    failures.append({"case": "version_drift_fail_closed", "expected": "MISS_RECOMPUTE", "actual": str(miss["decision"])})
    except Exception as exc:
        failures.append({"case": "jit_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})

    return {
        "ok": len(failures) == 0 and schema_ok,
        "schema_path": "01_contracts/jit_receipt.schema.json",
        "schema_ok": schema_ok,
        "total_cases": 4,
        "passed_cases": passed,
        "failures": failures,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VesperOS JIT Incremental Crystallizer CLI.")
    parser.add_argument("--db", type=Path, required=True, help="Path to SQLite WAL ledger.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_obs = sub.add_parser("observe", help="Record a verified task execution.")
    p_obs.add_argument("--task-key", required=True)
    p_obs.add_argument("--input-hash", required=True)
    p_obs.add_argument("--operator-version", required=True)
    p_obs.add_argument("--rule-version", required=True)
    p_obs.add_argument("--tool-path", type=Path, default=None)
    p_obs.add_argument("--output-sha256", default=None)
    p_obs.add_argument("--output-path", type=Path, default=None)
    p_obs.add_argument("--ttl", type=float, default=DEFAULT_TTL_SECONDS)
    p_obs.add_argument("--min-successes", type=int, default=DEFAULT_MIN_SUCCESSES)

    p_pro = sub.add_parser("promote", help="Promote an observed task to crystallized.")
    p_pro.add_argument("--task-key", required=True)
    p_pro.add_argument("--tool-path", type=Path, required=True)
    p_pro.add_argument("--output-sha256", default=None)
    p_pro.add_argument("--output-path", type=Path, default=None)
    p_pro.add_argument("--min-successes", type=int, default=DEFAULT_MIN_SUCCESSES)
    p_pro.add_argument("--ttl", type=float, default=None)

    p_chk = sub.add_parser("check", help="Check whether a task receipt can be reused with 0 tokens.")
    p_chk.add_argument("--task-key", required=True)
    p_chk.add_argument("--input-hash", required=True)
    p_chk.add_argument("--operator-version", required=True)
    p_chk.add_argument("--rule-version", required=True)
    p_chk.add_argument("--output-path", type=Path, default=None)

    p_deo = sub.add_parser("deopt", help="Record a failure and deopt a crystallized task.")
    p_deo.add_argument("--task-key", required=True)
    p_deo.add_argument("--reason-code", default="MANUAL_DEOPT")
    p_deo.add_argument("--reason", default="")
    p_deo.add_argument("--input-hash", default=None)
    p_deo.add_argument("--immunity-bank", type=Path, default=None)

    p_run = sub.add_parser("run", help="Execute a crystallized tool with strict hygiene and auto-deopt.")
    p_run.add_argument("--task-key", required=True)
    p_run.add_argument("--input-hash", required=True)
    p_run.add_argument("--operator-version", required=True)
    p_run.add_argument("--rule-version", required=True)
    p_run.add_argument("--tool-arg", action="append", default=[])
    p_run.add_argument("--expect-key", action="append", default=None)
    p_run.add_argument("--output-path", type=Path, default=None)
    p_run.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC)
    p_run.add_argument("--immunity-bank", type=Path, default=None)

    p_st = sub.add_parser("status", help="Inspect JIT ledger status.")
    p_st.add_argument("--task-key", default=None)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    with JitCrystallizer(args.db) as jit:
        if args.action == "observe":
            res = jit.observe(
                task_key=args.task_key,
                input_hash=args.input_hash,
                operator_version=args.operator_version,
                rule_version=args.rule_version,
                tool_path=args.tool_path,
                output_sha256=args.output_sha256,
                output_path=args.output_path,
                ttl_seconds=args.ttl,
                min_successes=args.min_successes,
            )
            code = 0
        elif args.action == "promote":
            res = jit.promote(
                task_key=args.task_key,
                tool_path=args.tool_path,
                output_sha256=args.output_sha256,
                output_path=args.output_path,
                min_successes=args.min_successes,
                ttl_seconds=args.ttl,
            )
            code = 0
        elif args.action == "check":
            res = jit.check(
                task_key=args.task_key,
                input_hash=args.input_hash,
                operator_version=args.operator_version,
                rule_version=args.rule_version,
                output_path=args.output_path,
            )
            code = 0 if res["decision"] == DECISION_REUSE else 1
        elif args.action == "deopt":
            res = jit.record_failure(
                task_key=args.task_key,
                reason_code=args.reason_code,
                reason=args.reason,
                input_hash=args.input_hash,
                immunity_bank_path=args.immunity_bank,
            )
            code = 0
        elif args.action == "run":
            res = jit.run_or_deopt(
                task_key=args.task_key,
                input_hash=args.input_hash,
                operator_version=args.operator_version,
                rule_version=args.rule_version,
                tool_args=args.tool_arg,
                expected_json_keys=args.expect_key,
                output_path=args.output_path,
                timeout_sec=args.timeout,
                immunity_bank_path=args.immunity_bank,
            )
            code = 0 if res["decision"] == DECISION_EXECUTED else 1
        else:
            res = jit.status(task_key=args.task_key)
            code = 0

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
