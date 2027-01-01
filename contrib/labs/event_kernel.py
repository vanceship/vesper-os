#!/usr/bin/env python3
"""VesperOS Zero-LLM-Idle Unified Event Scheduling Kernel (`02_kernel/event_kernel.py`).

Pure-stdlib deterministic event scheduler that prevents wasteful LLM wake-ups:
  - Registers deterministic read-only sensor callbacks or command-hook descriptors.
  - Built-in per-sensor cooldown window, fingerprint deduplication, and batch window aggregation.
  - Strict zero-wake guarantee: returns `should_wake=False` and empty payload when no high-signal
    events are ready.
  - Strict UTF-8 wake payload ceiling (`<= 500 B` by default): deterministically truncates excess
    summary text and collapses overflow events with a canonical pointer placeholder.
  - Persists scheduler state directly inside existing `brain.db` via clean extension tables
    (`event_kernel_sensors`, `event_kernel_dedupe`, `event_kernel_batch`) without altering the
    core 6 V1.0/V1.1 tables.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import importlib.util
import json
import math
import plistlib
import re
import selectors
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
import uuid

DEFAULT_MAX_WAKE_BYTES = 500
MAX_HOOK_STDOUT_BYTES = 1024 * 1024
HIGH_SIGNAL_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})
ALL_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
SEVERITY_PRIORITY: Dict[str, int] = {
    "low": 10,
    "medium": 40,
    "high": 80,
    "critical": 100,
}

EVENT_KERNEL_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS event_kernel_sensors (
    sensor_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    cooldown_sec REAL NOT NULL,
    last_run_at REAL,
    last_wake_at REAL,
    last_status TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS event_kernel_dedupe (
    fingerprint TEXT PRIMARY KEY,
    sensor_id TEXT NOT NULL,
    first_seen_at REAL NOT NULL,
    last_seen_at REAL NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS event_kernel_batch (
    item_id TEXT PRIMARY KEY,
    sensor_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    priority INTEGER NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    pointer_ref TEXT NOT NULL,
    created_at REAL NOT NULL,
    flushed_at REAL
);

CREATE INDEX IF NOT EXISTS idx_ek_dedupe_expires
    ON event_kernel_dedupe (expires_at);

CREATE INDEX IF NOT EXISTS idx_ek_batch_pending
    ON event_kernel_batch (flushed_at, priority DESC, created_at ASC);
"""


def _load_brain_db_module() -> Any:
    alias = "vesper_brain_db"
    if alias in sys.modules:
        return sys.modules[alias]
    target = Path(__file__).resolve().parent / "brain_db.py"
    spec = importlib.util.spec_from_file_location(alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load brain_db from {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def ensure_event_kernel_schema(conn: sqlite3.Connection) -> None:
    """Idempotently ensure both core `brain.db` tables and EventKernel extension tables exist."""
    brain_db = _load_brain_db_module()
    brain_db.ensure_schema(conn)
    conn.executescript(EVENT_KERNEL_SCHEMA_SQL)
    with _tx(conn):
        columns = {row[1] for row in conn.execute("PRAGMA table_info(event_kernel_batch)")}
        if "batch_id" not in columns:
            conn.execute("ALTER TABLE event_kernel_batch ADD COLUMN batch_id TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ek_batch_id ON event_kernel_batch (batch_id)")


@contextlib.contextmanager
def _tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    if conn.in_transaction:
        yield conn
        return
    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise


def _truncate_utf8(text: str, max_bytes: int, suffix: str = "…") -> str:
    """Truncate `text` safely on UTF-8 codepoint boundaries so encoded length <= `max_bytes`."""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    if len(suffix_bytes) >= max_bytes:
        return suffix_bytes[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suffix_bytes)
    clipped = raw[:budget].decode("utf-8", errors="ignore")
    return clipped + suffix


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


@dataclasses.dataclass(frozen=True)
class SensorEvent:
    """Single deterministic signal emitted by a read-only sensor."""

    sensor_id: str
    kind: str
    severity: str
    summary: str
    pointer_ref: str = ""
    fingerprint: Optional[str] = None
    high_signal: Optional[bool] = None
    priority: Optional[int] = None

    def normalized(self) -> "SensorEvent":
        sid = str(self.sensor_id).strip()
        kind = str(self.kind).strip() or "signal"
        sev = str(self.severity).strip().lower()
        if sev not in ALL_SEVERITIES:
            raise ValueError(f"Unsupported event severity: {self.severity!r}")
        summary = " ".join(str(self.summary).split()).strip()
        if not sid:
            raise ValueError("sensor_id must be non-empty")
        if not summary:
            raise ValueError("summary must be non-empty")
        ptr = str(self.pointer_ref or "").strip()
        is_high = (sev in HIGH_SIGNAL_SEVERITIES) if self.high_signal is None else bool(self.high_signal)
        prio = SEVERITY_PRIORITY[sev] if self.priority is None else int(self.priority)
        fp = (
            str(self.fingerprint).strip()
            if self.fingerprint is not None and str(self.fingerprint).strip()
            else hashlib.sha256(
                f"{sid}|{kind}|{sev}|{summary}|{ptr}".encode("utf-8")
            ).hexdigest()[:24]
        )
        return SensorEvent(
            sensor_id=sid,
            kind=kind,
            severity=sev,
            summary=summary,
            pointer_ref=ptr,
            fingerprint=fp,
            high_signal=is_high,
            priority=prio,
        )


SensorCallback = Callable[[float], Sequence[Union[SensorEvent, Mapping[str, Any]]]]


def _require_finite_number(name: str, value: Any, *, min_val: Optional[float] = None, gt_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ValueError(f"{name} must be a finite number")
    num = float(value)
    if gt_zero and num <= 0.0:
        raise ValueError(f"{name} must be > 0")
    if min_val is not None and num < min_val:
        raise ValueError(f"{name} must be >= {min_val}")
    return num


@dataclasses.dataclass(frozen=True)
class SensorSpec:
    """Read-only sensor or command-hook registration descriptor."""

    sensor_id: str
    callback: Optional[SensorCallback] = None
    command: Optional[Sequence[str]] = None
    cooldown_sec: float = 0.0
    dedupe_window_sec: float = 300.0
    timeout_sec: float = 5.0
    enabled: bool = True

    def validate(self) -> None:
        if not isinstance(self.sensor_id, str) or not self.sensor_id.strip():
            raise ValueError("sensor_id must be a non-empty string")
        if self.callback is None and not self.command:
            raise ValueError(f"Sensor {self.sensor_id!r} requires either callback or command")
        if self.callback is not None and self.command:
            raise ValueError(f"Sensor {self.sensor_id!r} must specify only one of callback or command")
        _require_finite_number("cooldown_sec", self.cooldown_sec, min_val=0.0)
        _require_finite_number("dedupe_window_sec", self.dedupe_window_sec, min_val=0.0)
        _require_finite_number("timeout_sec", self.timeout_sec, gt_zero=True)


@dataclasses.dataclass(frozen=True)
class TickResult:
    """Deterministic outcome of one `EventKernel.tick()` scheduling cycle."""

    should_wake: bool
    wake_payload: str
    wake_payload_bytes: int
    max_wake_bytes: int
    woken_count: int
    truncated: bool
    pending_batch_count: int
    sensors_polled: int
    sensors_in_cooldown: int
    low_signal_ignored: int
    deduped_count: int
    batch_id: Optional[str]
    brain_event_seq: Optional[int]

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def build_bounded_wake_payload(
    items: Sequence[Mapping[str, Any]],
    *,
    batch_id: str,
    max_bytes: int = DEFAULT_MAX_WAKE_BYTES,
) -> Tuple[str, int, bool]:
    """Pack high-signal items into a deterministic compact UTF-8 JSON payload <= `max_bytes`.

    Never exceeds `max_bytes` UTF-8 bytes: truncates long summaries and folds overflow entries
    into `more` count with a deterministic pointer placeholder `ptr`.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 64:
        raise ValueError("max_bytes must be an integer >= 64")

    pointer_placeholder = f"brain://event_kernel_batch/{batch_id}"
    total_n = len(items)
    truncated = False

    def _encode(entries: List[Dict[str, Any]], more: int, include_ptr: bool) -> Tuple[str, int]:
        obj: Dict[str, Any] = {"v": "1.2", "n": total_n, "e": entries}
        if more > 0:
            obj["more"] = more
        if include_ptr:
            obj["ptr"] = pointer_placeholder
        s = _compact_json(obj)
        return s, len(s.encode("utf-8"))

    # Start by packing items in priority order, trimming individual summaries if needed.
    packed: List[Dict[str, Any]] = []
    for idx, item in enumerate(items):
        sid = _truncate_utf8(str(item["sensor_id"]), 24, suffix="")
        lv = str(item["severity"])[:8]
        ptr = _truncate_utf8(str(item.get("pointer_ref", "")), 40, suffix="…")
        raw_msg = str(item["summary"])

        remaining_after = total_n - (idx + 1)
        entry: Dict[str, Any] = {"s": sid, "lv": lv, "m": raw_msg}
        if ptr:
            entry["p"] = ptr

        cand_text, cand_len = _encode([*packed, entry], more=remaining_after, include_ptr=(remaining_after > 0 or truncated))
        if cand_len <= max_bytes:
            packed.append(entry)
            continue

        # Entry does not fit verbatim: binary-search max UTF-8 summary length that still fits.
        truncated = True
        empty_entry: Dict[str, Any] = {"s": sid, "lv": lv, "m": ""}
        if ptr:
            empty_entry["p"] = ptr
        _, base_len = _encode([*packed, empty_entry], more=remaining_after, include_ptr=True)
        if base_len > max_bytes and "p" in empty_entry:
            empty_entry.pop("p")
            _, base_len = _encode([*packed, empty_entry], more=remaining_after, include_ptr=True)

        if base_len <= max_bytes:
            # Reserve exact headroom for escaped JSON summary text
            lo, hi = 0, len(raw_msg.encode("utf-8"))
            best_msg = ""
            while lo <= hi:
                mid = (lo + hi) // 2
                trial_msg = _truncate_utf8(raw_msg, mid)
                trial_entry = dict(empty_entry, m=trial_msg)
                _, t_len = _encode([*packed, trial_entry], more=remaining_after, include_ptr=True)
                if t_len <= max_bytes:
                    best_msg = trial_msg
                    lo = mid + 1
                else:
                    hi = mid - 1
            if best_msg:
                packed.append(dict(empty_entry, m=best_msg))
                continue

        # No more room for additional entries; fold the rest into `more` + pointer.
        break

    more_count = total_n - len(packed)
    if more_count > 0:
        truncated = True

    final_text, final_bytes = _encode(packed, more=more_count, include_ptr=truncated)

    # Hard defensive fallback if even empty list + pointer somehow exceeded tight max_bytes
    while final_bytes > max_bytes and packed:
        packed.pop()
        more_count = total_n - len(packed)
        truncated = True
        final_text, final_bytes = _encode(packed, more=more_count, include_ptr=True)

    if final_bytes > max_bytes:
        # 预算过小就省略指针，避免返回一个无法定位的截断地址。
        final_text, final_bytes = _encode([], more=total_n, include_ptr=False)
        truncated = True
    if final_bytes > max_bytes:
        raise ValueError("max_bytes is too small for the wake payload")
    return final_text, final_bytes, truncated


def _coerce_sensor_event(sensor_id: str, item: Union[SensorEvent, Mapping[str, Any]]) -> SensorEvent:
    if isinstance(item, SensorEvent):
        if item.sensor_id != sensor_id:
            item = dataclasses.replace(item, sensor_id=sensor_id)
        return item.normalized()
    if isinstance(item, Mapping):
        return SensorEvent(
            sensor_id=sensor_id,
            kind=str(item.get("kind", "signal")),
            severity=str(item.get("severity", "low")),
            summary=str(item.get("summary", "")),
            pointer_ref=str(item.get("pointer_ref", "")),
            fingerprint=item.get("fingerprint"),  # type: ignore[arg-type]
            high_signal=item.get("high_signal"),  # type: ignore[arg-type]
            priority=item.get("priority"),  # type: ignore[arg-type]
        ).normalized()
    raise TypeError(f"Sensor {sensor_id!r} emitted unsupported event type: {type(item).__name__}")


class _HookOutputTooLarge(ValueError):
    pass


def _read_command_stdout(command: Sequence[str], timeout: float) -> Tuple[int, bytes]:
    deadline = time.monotonic() + timeout
    captured = bytearray()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        assert proc.stdout is not None
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(proc.stdout, selectors.EVENT_READ)
                while ready.select(max(0.0, deadline - time.monotonic())):
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(command, timeout)
                    limit = min(65536, MAX_HOOK_STDOUT_BYTES + 1 - len(captured))
                    chunk = proc.stdout.read1(limit)
                    if not chunk:
                        return proc.wait(timeout=max(0.0, deadline - time.monotonic())), bytes(captured)
                    captured.extend(chunk)
                    if len(captured) > MAX_HOOK_STDOUT_BYTES:
                        raise _HookOutputTooLarge
            raise subprocess.TimeoutExpired(command, timeout)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def _run_command_hook(spec: SensorSpec) -> List[SensorEvent]:
    assert spec.command is not None
    try:
        returncode, stdout = _read_command_stdout(spec.command, spec.timeout_sec)
    except _HookOutputTooLarge:
        return [
            SensorEvent(
                sensor_id=spec.sensor_id,
                kind="sensor_hook_stdout_limit",
                severity="high",
                summary=f"Sensor hook stdout exceeded {MAX_HOOK_STDOUT_BYTES} bytes",
                pointer_ref=f"sensor://{spec.sensor_id}",
            ).normalized()
        ]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [
            SensorEvent(
                sensor_id=spec.sensor_id,
                kind="sensor_hook_error",
                severity="high",
                summary=f"Sensor hook execution error: {type(exc).__name__}",
                pointer_ref=f"sensor://{spec.sensor_id}",
            ).normalized()
        ]

    if returncode != 0:
        return [
            SensorEvent(
                sensor_id=spec.sensor_id,
                kind="sensor_hook_nonzero",
                severity="high",
                summary=f"Sensor hook exited with code {returncode}",
                pointer_ref=f"sensor://{spec.sensor_id}",
            ).normalized()
        ]

    out = stdout.decode("utf-8").strip()
    if not out:
        return []

    parsed = json.loads(out)
    if isinstance(parsed, Mapping):
        raw_items: Sequence[Any] = [parsed]
    elif isinstance(parsed, list):
        raw_items = parsed
    else:
        raise ValueError("Command sensor stdout JSON must be an object or list")
    return [_coerce_sensor_event(spec.sensor_id, it) for it in raw_items]


class EventKernel:
    """Zero-LLM-idle unified event scheduler backed by `brain.db` SQLite WAL."""

    def __init__(self, db_or_conn: Union[str, Path, sqlite3.Connection]) -> None:
        self._owns_conn = not isinstance(db_or_conn, sqlite3.Connection)
        if isinstance(db_or_conn, sqlite3.Connection):
            self.conn = db_or_conn
        else:
            brain_db = _load_brain_db_module()
            self.conn = brain_db.connect_db(db_or_conn, initialize=True)
        ensure_event_kernel_schema(self.conn)
        self._sensors: Dict[str, SensorSpec] = {}

    def close(self) -> None:
        if self._owns_conn:
            self.conn.close()

    def __enter__(self) -> "EventKernel":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def register_sensor(
        self,
        sensor_id: str,
        *,
        callback: Optional[SensorCallback] = None,
        command: Optional[Sequence[str]] = None,
        cooldown_sec: float = 0.0,
        dedupe_window_sec: float = 300.0,
        timeout_sec: float = 5.0,
        enabled: bool = True,
    ) -> SensorSpec:
        """Register or replace a deterministic read-only sensor callback or command hook."""
        spec = SensorSpec(
            sensor_id=sensor_id.strip() if isinstance(sensor_id, str) else sensor_id,
            callback=callback,
            command=tuple(command) if command is not None else None,
            cooldown_sec=float(cooldown_sec),
            dedupe_window_sec=float(dedupe_window_sec),
            timeout_sec=float(timeout_sec),
            enabled=bool(enabled),
        )
        spec.validate()
        now_ts = time.time()
        kind = "callback" if spec.callback is not None else "command"
        with _tx(self.conn):
            self.conn.execute(
                """
                INSERT INTO event_kernel_sensors (
                    sensor_id, kind, cooldown_sec, last_run_at, last_wake_at, last_status, updated_at
                )
                VALUES (?, ?, ?, NULL, NULL, 'REGISTERED', ?)
                ON CONFLICT(sensor_id) DO UPDATE SET
                    kind = excluded.kind,
                    cooldown_sec = excluded.cooldown_sec,
                    updated_at = excluded.updated_at
                """,
                (spec.sensor_id, kind, spec.cooldown_sec, now_ts),
            )
        self._sensors[spec.sensor_id] = spec
        return spec

    def register_hooks_from_config(self, hooks_config: Sequence[Mapping[str, Any]]) -> List[SensorSpec]:
        """Register command-hook sensors from a JSON list of hook descriptors."""
        if not isinstance(hooks_config, list):
            raise ValueError("Hook config must be a JSON list of hook descriptors")
        registered: List[SensorSpec] = []
        for idx, item in enumerate(hooks_config):
            if not isinstance(item, Mapping):
                raise ValueError(f"Hook descriptor [{idx}] must be a JSON object")
            sensor_id = item.get("sensor_id")
            if not isinstance(sensor_id, str) or not sensor_id.strip():
                raise ValueError(f"Hook descriptor [{idx}] requires a non-empty string 'sensor_id'")
            cmd = item.get("command")
            if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) and c for c in cmd):
                raise ValueError(f"Hook descriptor [{idx}] requires non-empty string list 'command'")
            registered.append(
                self.register_sensor(
                    sensor_id,
                    command=cmd,
                    cooldown_sec=float(item.get("cooldown_sec", 0.0)),
                    dedupe_window_sec=float(item.get("dedupe_window_sec", 300.0)),
                    timeout_sec=float(item.get("timeout_sec", 5.0)),
                    enabled=bool(item.get("enabled", True)),
                )
            )
        return registered

    def tick(
        self,
        *,
        now: Optional[float] = None,
        batch_window_sec: float = 0.0,
        batch_max_items: int = 20,
        max_wake_bytes: int = DEFAULT_MAX_WAKE_BYTES,
        force_flush: bool = False,
        record_to_brain_events: bool = True,
    ) -> TickResult:
        """Execute one deterministic poll -> cooldown -> dedupe -> batch -> bounded wake cycle."""
        _require_finite_number("batch_window_sec", batch_window_sec, min_val=0.0)
        if isinstance(batch_max_items, bool) or not isinstance(batch_max_items, int) or batch_max_items < 1:
            raise ValueError("batch_max_items must be an integer >= 1")
        if isinstance(max_wake_bytes, bool) or not isinstance(max_wake_bytes, int) or max_wake_bytes < 64:
            raise ValueError("max_wake_bytes must be an integer >= 64")

        ts = time.time() if now is None else _require_finite_number("now", now, min_val=0.0)
        sensors_polled = 0
        sensors_in_cooldown = 0
        low_signal_ignored = 0
        deduped_count = 0

        # Step 1: Load sensor states & check cooldowns
        sensor_rows = {
            str(r["sensor_id"]): dict(r)
            for r in self.conn.execute("SELECT * FROM event_kernel_sensors").fetchall()
        }

        collected_high: List[Tuple[SensorSpec, SensorEvent]] = []
        polled_sensor_status: List[Tuple[str, float, str]] = []

        for sid in sorted(self._sensors.keys()):
            spec = self._sensors[sid]
            if not spec.enabled:
                continue
            state = sensor_rows.get(sid)
            last_wake_at = state["last_wake_at"] if state is not None else None
            if (
                spec.cooldown_sec > 0.0
                and last_wake_at is not None
                and (ts - float(last_wake_at)) < spec.cooldown_sec
            ):
                sensors_in_cooldown += 1
                continue

            sensors_polled += 1
            try:
                if spec.callback is not None:
                    raw_events = spec.callback(ts) or ()
                    events = [_coerce_sensor_event(sid, ev) for ev in raw_events]
                else:
                    events = _run_command_hook(spec)
                polled_sensor_status.append((sid, ts, "OK"))
            except Exception as exc:
                events = [
                    SensorEvent(
                        sensor_id=sid,
                        kind="sensor_exception",
                        severity="high",
                        summary=f"Sensor callback failed: {type(exc).__name__}",
                        pointer_ref=f"sensor://{sid}",
                    ).normalized()
                ]
                polled_sensor_status.append((sid, ts, f"ERR:{type(exc).__name__}"))

            for ev in events:
                if not ev.high_signal:
                    low_signal_ignored += 1
                    continue
                collected_high.append((spec, ev))

        # Step 2: Persist dedupe + enqueue surviving high-signal events in one short transaction
        with _tx(self.conn):
            # Prune expired dedupe records
            self.conn.execute("DELETE FROM event_kernel_dedupe WHERE expires_at <= ?", (ts,))

            for sid, run_ts, status_str in polled_sensor_status:
                self.conn.execute(
                    """
                    UPDATE event_kernel_sensors
                    SET last_run_at = ?, last_status = ?, updated_at = ?
                    WHERE sensor_id = ?
                    """,
                    (run_ts, status_str, run_ts, sid),
                )

            for spec, ev in collected_high:
                assert ev.fingerprint is not None and ev.priority is not None
                if spec.dedupe_window_sec > 0.0:
                    existing = self.conn.execute(
                        "SELECT fingerprint, expires_at FROM event_kernel_dedupe WHERE fingerprint = ?",
                        (ev.fingerprint,),
                    ).fetchone()
                    if existing is not None and float(existing["expires_at"]) > ts:
                        self.conn.execute(
                            """
                            UPDATE event_kernel_dedupe
                            SET last_seen_at = ?, hit_count = hit_count + 1
                            WHERE fingerprint = ?
                            """,
                            (ts, ev.fingerprint),
                        )
                        deduped_count += 1
                        continue

                    self.conn.execute(
                        """
                        INSERT INTO event_kernel_dedupe (
                            fingerprint, sensor_id, first_seen_at, last_seen_at, hit_count, expires_at
                        )
                        VALUES (?, ?, ?, ?, 1, ?)
                        ON CONFLICT(fingerprint) DO UPDATE SET
                            last_seen_at = excluded.last_seen_at,
                            hit_count = event_kernel_dedupe.hit_count + 1,
                            expires_at = excluded.expires_at
                        """,
                        (ev.fingerprint, spec.sensor_id, ts, ts, ts + spec.dedupe_window_sec),
                    )

                item_id = f"ek_{uuid.uuid4().hex[:12]}"
                self.conn.execute(
                    """
                    INSERT INTO event_kernel_batch (
                        item_id, sensor_id, fingerprint, priority, severity,
                        summary, pointer_ref, created_at, flushed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        item_id,
                        ev.sensor_id,
                        ev.fingerprint,
                        ev.priority,
                        ev.severity,
                        ev.summary,
                        ev.pointer_ref,
                        ts,
                    ),
                )

        # 先保留收到的信号，审计失败时允许下一次 tick 补发。
        with _tx(self.conn):
            # Inspect all pending (unflushed) high-signal items
            pending_rows = [
                dict(r)
                for r in self.conn.execute(
                    """
                    SELECT *
                    FROM event_kernel_batch
                    WHERE flushed_at IS NULL
                    ORDER BY priority DESC, created_at ASC, item_id ASC
                    """
                ).fetchall()
            ]

            if not pending_rows:
                return TickResult(
                    should_wake=False,
                    wake_payload="",
                    wake_payload_bytes=0,
                    max_wake_bytes=max_wake_bytes,
                    woken_count=0,
                    truncated=False,
                    pending_batch_count=0,
                    sensors_polled=sensors_polled,
                    sensors_in_cooldown=sensors_in_cooldown,
                    low_signal_ignored=low_signal_ignored,
                    deduped_count=deduped_count,
                    batch_id=None,
                    brain_event_seq=None,
                )

            oldest_created = min(float(r["created_at"]) for r in pending_rows)
            has_critical = any(str(r["severity"]) == "critical" for r in pending_rows)
            window_ready = (
                force_flush
                or has_critical
                or batch_window_sec <= 0.0
                or len(pending_rows) >= batch_max_items
                or (ts - oldest_created) >= batch_window_sec
            )

            if not window_ready:
                return TickResult(
                    should_wake=False,
                    wake_payload="",
                    wake_payload_bytes=0,
                    max_wake_bytes=max_wake_bytes,
                    woken_count=0,
                    truncated=False,
                    pending_batch_count=len(pending_rows),
                    sensors_polled=sensors_polled,
                    sensors_in_cooldown=sensors_in_cooldown,
                    low_signal_ignored=low_signal_ignored,
                    deduped_count=deduped_count,
                    batch_id=None,
                    brain_event_seq=None,
                )

            # Flush pending batch into a single <= max_wake_bytes wake payload
            batch_id = f"wk_{int(ts * 1000)}_{uuid.uuid4().hex[:8]}"
            payload_text, payload_bytes, truncated = build_bounded_wake_payload(
                pending_rows,
                batch_id=batch_id,
                max_bytes=max_wake_bytes,
            )

            flushed_ids = [(ts, batch_id, str(r["item_id"])) for r in pending_rows]
            self.conn.executemany(
                "UPDATE event_kernel_batch SET flushed_at = ?, batch_id = ? WHERE item_id = ?",
                flushed_ids,
            )
            woken_sensors = sorted({str(r["sensor_id"]) for r in pending_rows})
            for ws in woken_sensors:
                self.conn.execute(
                    """
                    UPDATE event_kernel_sensors
                    SET last_wake_at = ?, updated_at = ?
                    WHERE sensor_id = ?
                    """,
                    (ts, ts, ws),
                )

            # Step 3: Commit the wake audit and batch in the same transaction
            brain_seq: Optional[int] = None
            if record_to_brain_events:
                brain_db = _load_brain_db_module()
                ev_res = brain_db.append_event(
                    self.conn,
                    tenant="local",
                    lane="infra_ops",
                    subject_id="event_kernel",
                    kind="EVENT_KERNEL_WAKE",
                    dedup_key=f"dedup_ek_{batch_id}",
                    payload_ref=f"brain://event_kernel_batch/{batch_id}",
                    causation={
                        "batch_id": batch_id,
                        "woken_count": len(pending_rows),
                        "wake_payload_bytes": payload_bytes,
                        "truncated": truncated,
                    },
                    created_at=ts,
                )
                if not ev_res.accepted:
                    raise ValueError(f"Wake audit was rejected: {ev_res.status}")

                brain_seq = ev_res.seq

        return TickResult(
            should_wake=True,
            wake_payload=payload_text,
            wake_payload_bytes=payload_bytes,
            max_wake_bytes=max_wake_bytes,
            woken_count=len(pending_rows),
            truncated=truncated,
            pending_batch_count=0,
            sensors_polled=sensors_polled,
            sensors_in_cooldown=sensors_in_cooldown,
            low_signal_ignored=low_signal_ignored,
            deduped_count=deduped_count,
            batch_id=batch_id,
            brain_event_seq=brain_seq,
        )

    def get_state_summary(self) -> Dict[str, Any]:
        sensors = int(self.conn.execute("SELECT COUNT(*) FROM event_kernel_sensors").fetchone()[0])
        active_dedupe = int(self.conn.execute("SELECT COUNT(*) FROM event_kernel_dedupe").fetchone()[0])
        pending_batch = int(
            self.conn.execute("SELECT COUNT(*) FROM event_kernel_batch WHERE flushed_at IS NULL").fetchone()[0]
        )
        flushed_batch = int(
            self.conn.execute("SELECT COUNT(*) FROM event_kernel_batch WHERE flushed_at IS NOT NULL").fetchone()[0]
        )
        return {
            "registered_sensors": len(self._sensors),
            "persisted_sensors": sensors,
            "dedupe_records": active_dedupe,
            "pending_batch_items": pending_batch,
            "flushed_batch_items": flushed_batch,
        }


_TIMER_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _validate_timer_params(label: str, interval_sec: int) -> Tuple[str, int]:
    if not isinstance(label, str) or not _TIMER_LABEL_RE.match(label):
        raise ValueError(f"Timer label must match [A-Za-z0-9._-]+, got {label!r}")
    if isinstance(interval_sec, bool) or not isinstance(interval_sec, int) or interval_sec < 10:
        raise ValueError(f"Timer interval must be an integer >= 10 seconds, got {interval_sec!r}")
    return label, interval_sec


def _systemd_quote_arg(arg: str) -> str:
    """Safely quote an individual argument for systemd ExecStart."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in arg):
        raise ValueError(f"Timer argument contains control characters (newline injection risk): {arg!r}")
    if not arg or any(ch.isspace() or ch in ('"', "'", "\\", "$", "%", ";") for ch in arg):
        escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
        return f'"{escaped}"'
    return arg


def _reject_control_chars(values: Sequence[str]) -> None:
    for val in values:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
            raise ValueError(f"Timer argument contains control characters (invalid XML/unit): {val!r}")


def render_launchd_plist(
    *,
    label: str = "local.vesper.event-tick",
    interval_sec: int = 300,
    state_dir: Union[str, Path],
    python_executable: Optional[str] = None,
    vesper_script: Optional[Union[str, Path]] = None,
) -> str:
    """Render a valid macOS launchd `.plist` XML document using stdlib `plistlib.dumps`."""
    clean_label, clean_interval = _validate_timer_params(label, interval_sec)
    py_bin = str(python_executable or sys.executable)
    script_path = (
        Path(vesper_script).expanduser().resolve()
        if vesper_script is not None
        else (Path(__file__).resolve().parents[2] / "python" / "vesper.py").resolve()
    )
    state_path = Path(state_dir).expanduser().resolve()
    _reject_control_chars([py_bin, str(script_path), str(state_path)])

    plist_obj: Dict[str, Any] = {
        "Label": clean_label,
        "ProgramArguments": [
            py_bin,
            "-B",
            str(script_path),
            "--state-dir",
            str(state_path),
            "event-tick",
            "--json",
        ],
        "EnvironmentVariables": {
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        "StartInterval": clean_interval,
        "RunAtLoad": False,
    }
    return plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def render_systemd_units(
    *,
    label: str = "vesper-event-tick",
    interval_sec: int = 300,
    state_dir: Union[str, Path],
    python_executable: Optional[str] = None,
    vesper_script: Optional[Union[str, Path]] = None,
) -> Dict[str, str]:
    """Render systemd `.service` and `.timer` unit files with safely quoted ExecStart."""
    clean_label, clean_interval = _validate_timer_params(label, interval_sec)
    py_bin = str(python_executable or sys.executable)
    script_path = (
        Path(vesper_script).expanduser().resolve()
        if vesper_script is not None
        else (Path(__file__).resolve().parents[2] / "python" / "vesper.py").resolve()
    )
    state_path = Path(state_dir).expanduser().resolve()

    exec_args = [
        py_bin,
        "-B",
        str(script_path),
        "--state-dir",
        str(state_path),
        "event-tick",
        "--json",
    ]
    exec_start = " ".join(_systemd_quote_arg(a) for a in exec_args)

    service_unit = (
        "[Unit]\n"
        f"Description=VesperOS Zero-LLM-Idle Event Kernel Tick ({clean_label})\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "Environment=PYTHONDONTWRITEBYTECODE=1\n"
        f"ExecStart={exec_start}\n"
    )
    timer_unit = (
        "[Unit]\n"
        f"Description=VesperOS Event Kernel Timer ({clean_label})\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=60s\n"
        f"OnUnitActiveSec={clean_interval}s\n"
        "Persistent=true\n"
        f"Unit={clean_label}.service\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return {
        "label": clean_label,
        "service_filename": f"{clean_label}.service",
        "timer_filename": f"{clean_label}.timer",
        "service": service_unit,
        "timer": timer_unit,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VesperOS Zero-LLM-Idle Event Scheduling Kernel.")
    parser.add_argument("--db", type=Path, required=True, help="Path to brain.db SQLite file.")
    parser.add_argument("--hooks", type=Path, default=None, help="Optional JSON file defining command sensors.")
    parser.add_argument("--batch-window", type=float, default=0.0, help="Batch aggregation window in seconds.")
    parser.add_argument("--max-wake-bytes", type=int, default=DEFAULT_MAX_WAKE_BYTES, help="Max UTF-8 wake bytes.")
    parser.add_argument("--force-flush", action="store_true", help="Force flushing pending batch items.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    with EventKernel(args.db) as kernel:
        if args.hooks is not None:
            hook_cfg = json.loads(args.hooks.expanduser().resolve().read_text(encoding="utf-8"))
            kernel.register_hooks_from_config(hook_cfg)
        res = kernel.tick(
            batch_window_sec=args.batch_window,
            max_wake_bytes=args.max_wake_bytes,
            force_flush=args.force_flush,
        )
        payload = {"ok": True, **res.to_dict(), "state": kernel.get_state_summary()}

    if args.as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(
            f"EventKernel tick: should_wake={res.should_wake} bytes={res.wake_payload_bytes}/{res.max_wake_bytes} "
            f"woken={res.woken_count} pending={res.pending_batch_count}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
