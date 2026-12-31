"""VesperOS single-core SQLite event bus, contract ledger, and bitemporal fact store (`02_kernel/brain_db.py`).

Pure-stdlib implementation strictly conforming to `BRAIN_DB_SCHEMA_CONTRACT.md`:
  - WAL connection initialization with mandatory PRAGMAs and idempotent `ensure_schema(conn)`.
  - Short-transaction `append_event` enforcing `dedup_key` idempotency, `lease_epoch` fencing
    against zombie late writers, and `expected_rev` optimistic concurrency control per
    `(tenant, lane, subject_id)` with incremental `seq` catch-up reads.
  - `upsert_contract`, `record_attention`, and daily `summarize_attention`.
  - Bitemporal incremental facts: `upsert_fact`, `retract_and_replace`, `query_as_of`,
    and delta-ledger `incremental_sum` supporting late cross-week corrections and exact
    point-in-time historical reproduction.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import json
import math
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
import uuid


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    tenant TEXT NOT NULL,
    lane TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    input_rev INTEGER NOT NULL,
    lease_epoch INTEGER NOT NULL DEFAULT 1,
    dedup_key TEXT UNIQUE NOT NULL,
    causation_json TEXT NOT NULL,
    payload_ref TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS contracts (
    contract_id TEXT PRIMARY KEY,
    lane TEXT NOT NULL,
    desired_state TEXT NOT NULL,
    risk_light TEXT NOT NULL,
    status TEXT NOT NULL,
    invariants_json TEXT NOT NULL,
    oracle_json TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    value_num REAL,
    value_text TEXT,
    unit TEXT NOT NULL,
    effective_time TEXT NOT NULL,
    observed_time TEXT NOT NULL,
    source_rev TEXT NOT NULL,
    is_retracted INTEGER NOT NULL DEFAULT 0,
    replaces_fact_id TEXT
);

CREATE TABLE IF NOT EXISTS atoms (
    atom_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    domain TEXT NOT NULL,
    atom_type TEXT NOT NULL,
    confidence TEXT NOT NULL,
    body TEXT NOT NULL,
    source_path TEXT NOT NULL,
    recall_count INTEGER NOT NULL DEFAULT 0,
    success_score REAL NOT NULL DEFAULT 0.0,
    updated_at REAL NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS atoms_fts USING fts5(
    atom_id UNINDEXED,
    title,
    domain,
    body
);

CREATE TABLE IF NOT EXISTS atom_edges (
    src_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    rel_type TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id, rel_type)
);

CREATE TABLE IF NOT EXISTS races (
    race_id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    lane TEXT NOT NULL,
    winner_branch TEXT NOT NULL,
    winner_score REAL NOT NULL,
    total_branches INTEGER NOT NULL,
    quota_cost_pct REAL NOT NULL,
    oracle_passed INTEGER NOT NULL,
    hit_adopted INTEGER,
    summary_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS attention_ledger (
    entry_id TEXT PRIMARY KEY,
    day_str TEXT NOT NULL,
    category TEXT NOT NULL,
    human_seconds REAL NOT NULL,
    interruptions INTEGER NOT NULL,
    auto_handled INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_subject_rev
    ON events (tenant, lane, subject_id, input_rev);

CREATE INDEX IF NOT EXISTS idx_events_lane_seq
    ON events (lane, seq);

CREATE INDEX IF NOT EXISTS idx_facts_domain_eff_obs
    ON facts (domain, effective_time, observed_time);

CREATE INDEX IF NOT EXISTS idx_facts_replaces
    ON facts (replaces_fact_id, observed_time);

CREATE INDEX IF NOT EXISTS idx_attention_day_cat
    ON attention_ledger (day_str, category);
"""


class BrainDBError(Exception):
    """Base exception for VesperOS `brain_db` violations."""


class StaleLeaseError(BrainDBError):
    """Raised when an event write carries a `lease_epoch` older than the subject high-water mark."""


class RevisionConflictError(BrainDBError):
    """Raised when `expected_rev` does not match the latest `input_rev` of `(tenant, lane, subject_id)`."""


class DedupCollisionError(BrainDBError):
    """Raised when an existing `dedup_key` is reused with mismatched subject coordinates."""


class FactMutationError(BrainDBError):
    """Raised when bitemporal fact invariants (e.g. double retraction or causal time reversal) fail."""


@dataclasses.dataclass(frozen=True)
class AppendEventResult:
    """Deterministic outcome of an `append_event` short transaction."""

    accepted: bool
    idempotent: bool
    status: str
    seq: Optional[int]
    event_id: Optional[str]
    input_rev: Optional[int]
    lease_epoch: int
    current_rev: int
    current_lease_epoch: int
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def apply_wal_pragmas(conn: sqlite3.Connection) -> None:
    """Apply frozen contract PRAGMAs on an open SQLite connection."""
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Idempotently initialize PRAGMAs and all 6+ core tables from `BRAIN_DB_SCHEMA_CONTRACT.md`."""
    apply_wal_pragmas(conn)
    conn.executescript(SCHEMA_SQL)


def connect_db(db_path: Union[str, Path], initialize: bool = True) -> sqlite3.Connection:
    """Open a short-transaction WAL SQLite connection (`isolation_level=None` manual transactions)."""
    target = ":memory:" if str(db_path) == ":memory:" else str(Path(db_path).resolve())
    if target != ":memory:":
        Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    apply_wal_pragmas(conn)
    if initialize:
        ensure_schema(conn)
    return conn


@contextlib.contextmanager
def immediate_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Execute a short `BEGIN IMMEDIATE` write transaction with automatic rollback on failure."""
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


def _to_json_text(value: Union[str, Mapping[str, Any], Sequence[Any], None], default: str = "{}") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        parsed = json.loads(value)
        return json.dumps(parsed, ensure_ascii=False, sort_keys=True)
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _require_non_empty_str(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def append_event(
    conn: sqlite3.Connection,
    *,
    tenant: str,
    lane: str,
    subject_id: str,
    kind: str,
    dedup_key: str,
    payload_ref: str,
    lease_epoch: int = 1,
    expected_rev: Optional[int] = None,
    input_rev: Optional[int] = None,
    event_id: Optional[str] = None,
    schema_version: str = "1.0.0",
    causation: Union[str, Mapping[str, Any], None] = None,
    created_at: Optional[float] = None,
    raise_on_reject: bool = False,
) -> AppendEventResult:
    """Append an event in a short `BEGIN IMMEDIATE` transaction with zero silent overwrites.

    Guarantees:
      1. `dedup_key` idempotency: duplicate deliveries of the exact same subject return
         `status="DUPLICATE_NOOP"` without inserting a second row or advancing `input_rev`.
      2. `lease_epoch` fencing: rejects zombie writers whose `lease_epoch` is strictly less
         than the subject's highest committed `lease_epoch` (`status="STALE_LEASE"`).
      3. `expected_rev` optimistic locking: verifies the subject's latest `input_rev` (0 if none)
         before committing `current_rev + 1` (`status="REV_CONFLICT"` on mismatch).
    """
    clean_tenant = _require_non_empty_str("tenant", tenant)
    clean_lane = _require_non_empty_str("lane", lane)
    clean_subject = _require_non_empty_str("subject_id", subject_id)
    clean_kind = _require_non_empty_str("kind", kind)
    clean_dedup = _require_non_empty_str("dedup_key", dedup_key)
    clean_payload = _require_non_empty_str("payload_ref", payload_ref)
    clean_schema = _require_non_empty_str("schema_version", schema_version)

    if isinstance(lease_epoch, bool) or not isinstance(lease_epoch, int) or lease_epoch < 1:
        raise ValueError("lease_epoch must be an integer >= 1")
    if expected_rev is not None and (
        isinstance(expected_rev, bool) or not isinstance(expected_rev, int) or expected_rev < 0
    ):
        raise ValueError("expected_rev must be an integer >= 0")
    if input_rev is not None and (
        isinstance(input_rev, bool) or not isinstance(input_rev, int) or input_rev < 1
    ):
        raise ValueError("input_rev must be an integer >= 1")
    if expected_rev is not None and input_rev is not None and input_rev != expected_rev + 1:
        raise ValueError(
            f"Inconsistent expected_rev={expected_rev} and input_rev={input_rev} (must be expected_rev + 1)"
        )

    causation_text = _to_json_text(causation, default="{}")
    ts = float(time.time() if created_at is None else created_at)
    eid = _require_non_empty_str("event_id", event_id) if event_id is not None else f"evt_{uuid.uuid4().hex}"

    with immediate_tx(conn):
        # 1. Check idempotent `dedup_key` first.
        existing = conn.execute(
            """
            SELECT seq, event_id, tenant, lane, subject_id, input_rev, lease_epoch
            FROM events
            WHERE dedup_key = ?
            """,
            (clean_dedup,),
        ).fetchone()
        if existing is not None:
            if (
                existing["tenant"] != clean_tenant
                or existing["lane"] != clean_lane
                or existing["subject_id"] != clean_subject
            ):
                if raise_on_reject:
                    raise DedupCollisionError(
                        f"dedup_key={clean_dedup!r} already bound to another subject"
                    )
                return AppendEventResult(
                    accepted=False,
                    idempotent=False,
                    status="DEDUP_COLLISION",
                    seq=None,
                    event_id=None,
                    input_rev=None,
                    lease_epoch=lease_epoch,
                    current_rev=int(existing["input_rev"]),
                    current_lease_epoch=int(existing["lease_epoch"]),
                    reason=f"dedup_key {clean_dedup!r} collided across distinct subjects",
                )

            agg = conn.execute(
                """
                SELECT COALESCE(MAX(input_rev), 0) AS max_rev,
                       COALESCE(MAX(lease_epoch), 0) AS max_epoch
                FROM events
                WHERE tenant = ? AND lane = ? AND subject_id = ?
                """,
                (clean_tenant, clean_lane, clean_subject),
            ).fetchone()
            return AppendEventResult(
                accepted=False,
                idempotent=True,
                status="DUPLICATE_NOOP",
                seq=int(existing["seq"]),
                event_id=str(existing["event_id"]),
                input_rev=int(existing["input_rev"]),
                lease_epoch=int(existing["lease_epoch"]),
                current_rev=int(agg["max_rev"]),
                current_lease_epoch=int(agg["max_epoch"]),
                reason="Duplicate dedup_key ignored idempotently",
            )

        # 2. Fetch current aggregate high-water marks for `(tenant, lane, subject_id)`.
        head = conn.execute(
            """
            SELECT MAX(input_rev) AS max_rev,
                   MAX(lease_epoch) AS max_epoch
            FROM events
            WHERE tenant = ? AND lane = ? AND subject_id = ?
            """,
            (clean_tenant, clean_lane, clean_subject),
        ).fetchone()

        current_rev = 0 if head["max_rev"] is None else int(head["max_rev"])
        current_epoch = 0 if head["max_epoch"] is None else int(head["max_epoch"])

        # 3. Lease fencing: reject late writes from superseded zombie epochs.
        if current_epoch > 0 and lease_epoch < current_epoch:
            msg = (
                f"Stale lease_epoch={lease_epoch} < current_lease_epoch={current_epoch} "
                f"for ({clean_tenant}, {clean_lane}, {clean_subject})"
            )
            if raise_on_reject:
                raise StaleLeaseError(msg)
            return AppendEventResult(
                accepted=False,
                idempotent=False,
                status="STALE_LEASE",
                seq=None,
                event_id=None,
                input_rev=None,
                lease_epoch=lease_epoch,
                current_rev=current_rev,
                current_lease_epoch=current_epoch,
                reason=msg,
            )

        # 4. Optimistic concurrency control (`expected_rev` / `input_rev`).
        effective_expected = expected_rev
        if effective_expected is None and input_rev is not None:
            effective_expected = input_rev - 1

        if effective_expected is not None and effective_expected != current_rev:
            msg = (
                f"Optimistic lock mismatch: expected_rev={effective_expected}, "
                f"actual current_rev={current_rev} for ({clean_tenant}, {clean_lane}, {clean_subject})"
            )
            if raise_on_reject:
                raise RevisionConflictError(msg)
            return AppendEventResult(
                accepted=False,
                idempotent=False,
                status="REV_CONFLICT",
                seq=None,
                event_id=None,
                input_rev=None,
                lease_epoch=lease_epoch,
                current_rev=current_rev,
                current_lease_epoch=current_epoch,
                reason=msg,
            )

        next_rev = current_rev + 1
        cur = conn.execute(
            """
            INSERT INTO events (
                event_id, tenant, lane, subject_id, kind, schema_version,
                input_rev, lease_epoch, dedup_key, causation_json, payload_ref, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                eid,
                clean_tenant,
                clean_lane,
                clean_subject,
                clean_kind,
                clean_schema,
                next_rev,
                lease_epoch,
                clean_dedup,
                causation_text,
                clean_payload,
                ts,
            ),
        )
        seq_id = int(cur.lastrowid)
        new_max_epoch = max(current_epoch, lease_epoch)
        return AppendEventResult(
            accepted=True,
            idempotent=False,
            status="APPENDED",
            seq=seq_id,
            event_id=eid,
            input_rev=next_rev,
            lease_epoch=lease_epoch,
            current_rev=next_rev,
            current_lease_epoch=new_max_epoch,
            reason="Committed",
        )


def read_events_since(
    conn: sqlite3.Connection,
    after_seq: int = 0,
    *,
    limit: int = 500,
    tenant: Optional[str] = None,
    lane: Optional[str] = None,
    subject_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Incrementally catch up on committed events strictly ordered by `seq > after_seq`."""
    if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
        raise ValueError("after_seq must be an integer >= 0")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be an integer >= 1")

    clauses = ["seq > ?"]
    params: List[Any] = [after_seq]
    if tenant is not None:
        clauses.append("tenant = ?")
        params.append(tenant)
    if lane is not None:
        clauses.append("lane = ?")
        params.append(lane)
    if subject_id is not None:
        clauses.append("subject_id = ?")
        params.append(subject_id)

    params.append(limit)
    sql = f"""
        SELECT seq, event_id, tenant, lane, subject_id, kind, schema_version,
               input_rev, lease_epoch, dedup_key, causation_json, payload_ref, created_at
        FROM events
        WHERE {' AND '.join(clauses)}
        ORDER BY seq ASC
        LIMIT ?
    """
    rows = conn.execute(sql, params).fetchall()
    results: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["causation"] = json.loads(item["causation_json"])
        results.append(item)
    return results


def upsert_contract(
    conn: sqlite3.Connection,
    *,
    contract_id: str,
    lane: str,
    desired_state: str,
    risk_light: str,
    status: str,
    invariants: Union[str, Sequence[Any], Mapping[str, Any]] = (),
    oracle: Union[str, Mapping[str, Any]] = "{}",
    payload: Union[str, Mapping[str, Any]] = "{}",
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Insert or update a contract record while preserving original `created_at`."""
    cid = _require_non_empty_str("contract_id", contract_id)
    clean_lane = _require_non_empty_str("lane", lane)
    clean_desired = _require_non_empty_str("desired_state", desired_state)
    clean_light = _require_non_empty_str("risk_light", risk_light)
    clean_status = _require_non_empty_str("status", status)

    inv_json = _to_json_text(invariants, default="[]")
    orc_json = _to_json_text(oracle, default="{}")
    pay_json = _to_json_text(payload, default="{}")
    ts = float(time.time() if now is None else now)

    with immediate_tx(conn):
        conn.execute(
            """
            INSERT INTO contracts (
                contract_id, lane, desired_state, risk_light, status,
                invariants_json, oracle_json, payload_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(contract_id) DO UPDATE SET
                lane = excluded.lane,
                desired_state = excluded.desired_state,
                risk_light = excluded.risk_light,
                status = excluded.status,
                invariants_json = excluded.invariants_json,
                oracle_json = excluded.oracle_json,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at
            """,
            (cid, clean_lane, clean_desired, clean_light, clean_status, inv_json, orc_json, pay_json, ts, ts),
        )
        row = conn.execute("SELECT * FROM contracts WHERE contract_id = ?", (cid,)).fetchone()
    return dict(row)


def get_contract(conn: sqlite3.Connection, contract_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a contract by `contract_id`, or return None if absent."""
    row = conn.execute("SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)).fetchone()
    return dict(row) if row is not None else None


def record_attention(
    conn: sqlite3.Connection,
    *,
    day_str: str,
    category: str,
    human_seconds: float,
    interruptions: int = 0,
    auto_handled: int = 0,
    note: str = "",
    entry_id: Optional[str] = None,
    created_at: Optional[float] = None,
) -> Dict[str, Any]:
    """Record an attention ledger entry tracking human vs automated effort."""
    clean_day = _require_non_empty_str("day_str", day_str)
    clean_cat = _require_non_empty_str("category", category)
    if isinstance(human_seconds, bool) or not isinstance(human_seconds, (int, float)) or human_seconds < 0:
        raise ValueError("human_seconds must be a number >= 0")
    if isinstance(interruptions, bool) or not isinstance(interruptions, int) or interruptions < 0:
        raise ValueError("interruptions must be an integer >= 0")
    if isinstance(auto_handled, bool) or not isinstance(auto_handled, int) or auto_handled < 0:
        raise ValueError("auto_handled must be an integer >= 0")
    if not isinstance(note, str):
        raise ValueError("note must be a string")

    eid = _require_non_empty_str("entry_id", entry_id) if entry_id is not None else f"att_{uuid.uuid4().hex}"
    ts = float(time.time() if created_at is None else created_at)

    with immediate_tx(conn):
        conn.execute(
            """
            INSERT INTO attention_ledger (
                entry_id, day_str, category, human_seconds,
                interruptions, auto_handled, note, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(entry_id) DO UPDATE SET
                day_str = excluded.day_str,
                category = excluded.category,
                human_seconds = excluded.human_seconds,
                interruptions = excluded.interruptions,
                auto_handled = excluded.auto_handled,
                note = excluded.note
            """,
            (eid, clean_day, clean_cat, float(human_seconds), interruptions, auto_handled, note, ts),
        )
        row = conn.execute("SELECT * FROM attention_ledger WHERE entry_id = ?", (eid,)).fetchone()
    return dict(row)


def summarize_attention(
    conn: sqlite3.Connection,
    *,
    start_day: Optional[str] = None,
    end_day: Optional[str] = None,
    category: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Aggregate attention ledger metrics by `day_str` (ascending) with per-category breakdown."""
    clauses: List[str] = []
    params: List[Any] = []
    if start_day is not None:
        clauses.append("day_str >= ?")
        params.append(start_day)
    if end_day is not None:
        clauses.append("day_str <= ?")
        params.append(end_day)
    if category is not None:
        clauses.append("category = ?")
        params.append(category)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"""
        SELECT day_str,
               category,
               COUNT(*) AS entry_count,
               SUM(human_seconds) AS sum_seconds,
               SUM(interruptions) AS sum_interruptions,
               SUM(auto_handled) AS sum_auto
        FROM attention_ledger
        {where_sql}
        GROUP BY day_str, category
        ORDER BY day_str ASC, category ASC
        """,
        params,
    ).fetchall()

    by_day: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        day = str(row["day_str"])
        cat = str(row["category"])
        cnt = int(row["entry_count"])
        sec = float(row["sum_seconds"] or 0.0)
        intr = int(row["sum_interruptions"] or 0)
        auto = int(row["sum_auto"] or 0)

        bucket = by_day.get(day)
        if bucket is None:
            bucket = {
                "day_str": day,
                "entry_count": 0,
                "total_human_seconds": 0.0,
                "total_interruptions": 0,
                "total_auto_handled": 0,
                "automation_ratio": 0.0,
                "by_category": {},
            }
            by_day[day] = bucket

        bucket["entry_count"] += cnt
        bucket["total_human_seconds"] = round(bucket["total_human_seconds"] + sec, 6)
        bucket["total_interruptions"] += intr
        bucket["total_auto_handled"] += auto
        bucket["by_category"][cat] = {
            "entry_count": cnt,
            "human_seconds": round(sec, 6),
            "interruptions": intr,
            "auto_handled": auto,
        }

    summaries: List[Dict[str, Any]] = []
    for day in sorted(by_day.keys()):
        item = by_day[day]
        denom = item["total_auto_handled"] + item["total_interruptions"]
        item["automation_ratio"] = round(item["total_auto_handled"] / denom, 6) if denom > 0 else 1.0
        summaries.append(item)
    return summaries


def upsert_fact(
    conn: sqlite3.Connection,
    *,
    fact_id: str,
    domain: str,
    entity_key: str,
    metric_key: str,
    unit: str,
    effective_time: str,
    observed_time: str,
    source_rev: str,
    value_num: Optional[float] = None,
    value_text: Optional[str] = None,
    is_retracted: int = 0,
    replaces_fact_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Idempotently insert a bitemporal fact row without mutating retracted history."""
    fid = _require_non_empty_str("fact_id", fact_id)
    clean_domain = _require_non_empty_str("domain", domain)
    clean_entity = _require_non_empty_str("entity_key", entity_key)
    clean_metric = _require_non_empty_str("metric_key", metric_key)
    clean_unit = _require_non_empty_str("unit", unit)
    clean_eff = _require_non_empty_str("effective_time", effective_time)
    clean_obs = _require_non_empty_str("observed_time", observed_time)
    clean_src = _require_non_empty_str("source_rev", source_rev)

    if is_retracted not in (0, 1):
        raise ValueError("is_retracted must be 0 or 1")
    num_val = float(value_num) if value_num is not None else None

    with immediate_tx(conn):
        existing = conn.execute("SELECT * FROM facts WHERE fact_id = ?", (fid,)).fetchone()
        if existing is not None:
            if int(existing["is_retracted"]) == 1:
                # Retracted historical facts are strictly immutable; only exact idempotent replays pass.
                same_num = (
                    existing["value_num"] is None and num_val is None
                ) or (
                    existing["value_num"] is not None
                    and num_val is not None
                    and abs(float(existing["value_num"]) - num_val) <= 1e-12
                )
                if (
                    int(is_retracted) == 1
                    and existing["domain"] == clean_domain
                    and existing["entity_key"] == clean_entity
                    and existing["metric_key"] == clean_metric
                    and same_num
                    and existing["value_text"] == value_text
                    and existing["unit"] == clean_unit
                    and existing["effective_time"] == clean_eff
                    and existing["observed_time"] == clean_obs
                    and existing["source_rev"] == clean_src
                    and existing["replaces_fact_id"] == replaces_fact_id
                ):
                    return dict(existing)
                raise FactMutationError(
                    f"Retracted historical fact_id={fid!r} is immutable; use retract_and_replace on active facts"
                )
            conn.execute(
                """
                UPDATE facts
                SET domain = ?,
                    entity_key = ?,
                    metric_key = ?,
                    value_num = ?,
                    value_text = ?,
                    unit = ?,
                    effective_time = ?,
                    observed_time = ?,
                    source_rev = ?,
                    is_retracted = ?,
                    replaces_fact_id = ?
                WHERE fact_id = ?
                """,
                (
                    clean_domain,
                    clean_entity,
                    clean_metric,
                    num_val,
                    value_text,
                    clean_unit,
                    clean_eff,
                    clean_obs,
                    clean_src,
                    int(is_retracted),
                    replaces_fact_id,
                    fid,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO facts (
                    fact_id, domain, entity_key, metric_key, value_num, value_text,
                    unit, effective_time, observed_time, source_rev, is_retracted, replaces_fact_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fid,
                    clean_domain,
                    clean_entity,
                    clean_metric,
                    num_val,
                    value_text,
                    clean_unit,
                    clean_eff,
                    clean_obs,
                    clean_src,
                    int(is_retracted),
                    replaces_fact_id,
                ),
            )
        row = conn.execute("SELECT * FROM facts WHERE fact_id = ?", (fid,)).fetchone()
    return dict(row)


def retract_and_replace(
    conn: sqlite3.Connection,
    *,
    old_fact_id: str,
    new_fact_id: str,
    observed_time: str,
    source_rev: str,
    value_num: Optional[float] = None,
    value_text: Optional[str] = None,
    effective_time: Optional[str] = None,
    entity_key: Optional[str] = None,
    metric_key: Optional[str] = None,
    unit: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Atomically mark `old_fact_id` as `is_retracted=1` and insert `new_fact_id` with `replaces_fact_id`.

    Supports both same-period value corrections and cross-week `effective_time` reassignments
    while preserving full historical reconstructability via `observed_time` causal chains.
    """
    old_id = _require_non_empty_str("old_fact_id", old_fact_id)
    new_id = _require_non_empty_str("new_fact_id", new_fact_id)
    if old_id == new_id:
        raise ValueError("new_fact_id must differ from old_fact_id")
    clean_obs = _require_non_empty_str("observed_time", observed_time)
    clean_src = _require_non_empty_str("source_rev", source_rev)

    with immediate_tx(conn):
        old_row = conn.execute("SELECT * FROM facts WHERE fact_id = ?", (old_id,)).fetchone()
        if old_row is None:
            raise KeyError(f"old_fact_id not found: {old_id!r}")
        if int(old_row["is_retracted"]) == 1:
            raise FactMutationError(f"Fact {old_id!r} is already retracted; cannot retract twice")
        if clean_obs < str(old_row["observed_time"]):
            raise FactMutationError(
                f"Replacement observed_time={clean_obs!r} precedes original {old_row['observed_time']!r}"
            )
        dup_new = conn.execute("SELECT 1 FROM facts WHERE fact_id = ?", (new_id,)).fetchone()
        if dup_new is not None:
            raise FactMutationError(f"new_fact_id already exists: {new_id!r}")

        conn.execute("UPDATE facts SET is_retracted = 1 WHERE fact_id = ?", (old_id,))

        next_entity = _require_non_empty_str("entity_key", entity_key) if entity_key is not None else str(old_row["entity_key"])
        next_metric = _require_non_empty_str("metric_key", metric_key) if metric_key is not None else str(old_row["metric_key"])
        next_unit = _require_non_empty_str("unit", unit) if unit is not None else str(old_row["unit"])
        next_eff = _require_non_empty_str("effective_time", effective_time) if effective_time is not None else str(old_row["effective_time"])
        next_num = float(value_num) if value_num is not None else (
            float(old_row["value_num"]) if old_row["value_num"] is not None else None
        )
        next_text = value_text if value_text is not None else old_row["value_text"]

        conn.execute(
            """
            INSERT INTO facts (
                fact_id, domain, entity_key, metric_key, value_num, value_text,
                unit, effective_time, observed_time, source_rev, is_retracted, replaces_fact_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                new_id,
                str(old_row["domain"]),
                next_entity,
                next_metric,
                next_num,
                next_text,
                next_unit,
                next_eff,
                clean_obs,
                clean_src,
                old_id,
            ),
        )
        updated_old = conn.execute("SELECT * FROM facts WHERE fact_id = ?", (old_id,)).fetchone()
        inserted_new = conn.execute("SELECT * FROM facts WHERE fact_id = ?", (new_id,)).fetchone()
    return dict(updated_old), dict(inserted_new)


def query_as_of(
    conn: sqlite3.Connection,
    domain: str,
    observed_time: str,
    *,
    metric_key: Optional[str] = None,
    entity_key: Optional[str] = None,
    effective_start: Optional[str] = None,
    effective_end: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Reconstruct the exact point-in-time visible fact view as of `observed_time`.

    A fact `f` was active at `observed_time` iff:
      1. `f.observed_time <= observed_time` (it had been recorded by then), AND
      2. No replacement `r` (`r.replaces_fact_id = f.fact_id`) had arrived with
         `r.observed_time <= observed_time`, AND
      3. Either `f.is_retracted = 0` currently, OR `f` was only retracted by a future
         replacement `r2` whose `r2.observed_time > observed_time`.
    """
    clean_domain = _require_non_empty_str("domain", domain)
    clean_obs = _require_non_empty_str("observed_time", observed_time)

    extra_clauses: List[str] = []
    params: List[Any] = [clean_domain, clean_obs, clean_obs, clean_obs]
    if metric_key is not None:
        extra_clauses.append("AND f.metric_key = ?")
        params.append(metric_key)
    if entity_key is not None:
        extra_clauses.append("AND f.entity_key = ?")
        params.append(entity_key)
    if effective_start is not None:
        extra_clauses.append("AND f.effective_time >= ?")
        params.append(effective_start)
    if effective_end is not None:
        extra_clauses.append("AND f.effective_time <= ?")
        params.append(effective_end)

    sql = f"""
        SELECT f.*
        FROM facts f
        WHERE f.domain = ?
          AND f.observed_time <= ?
          AND NOT EXISTS (
              SELECT 1 FROM facts r
              WHERE r.replaces_fact_id = f.fact_id
                AND r.observed_time <= ?
          )
          AND (
              f.is_retracted = 0
              OR EXISTS (
                  SELECT 1 FROM facts r2
                  WHERE r2.replaces_fact_id = f.fact_id
                    AND r2.observed_time > ?
              )
          )
          {' '.join(extra_clauses)}
        ORDER BY f.effective_time ASC, f.fact_id ASC
    """
    rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def incremental_sum(
    conn: sqlite3.Connection,
    domain: str,
    effective_start: str,
    effective_end: str,
    observed_time: Optional[str] = None,
    *,
    metric_key: Optional[str] = None,
) -> float:
    """Compute bitemporal retract-and-add incremental sum over `[effective_start, effective_end]`.

    Evaluates the delta stream up to `observed_time` (or latest state when `None`):
      - `+f.value_num` for every observed entry whose `effective_time` lies in `[start, end]`
        (excluding standalone born-retracted rows with no successor);
      - `-old.value_num` for every replacement entry `f` observed by `observed_time` whose
        predecessor `old` (`f.replaces_fact_id = old.fact_id`) had `old.effective_time` in
        `[start, end]` (correctly handling cross-week `effective_time` migrations).
    """
    clean_domain = _require_non_empty_str("domain", domain)
    clean_start = _require_non_empty_str("effective_start", effective_start)
    clean_end = _require_non_empty_str("effective_end", effective_end)
    if clean_end < clean_start:
        raise ValueError("effective_end must be >= effective_start")

    obs_clause_f = ""
    params_add: List[Any] = [clean_domain, clean_start, clean_end]
    if observed_time is not None:
        obs_clause_f = "AND f.observed_time <= ?"
        params_add.append(observed_time)

    metric_clause_f = ""
    if metric_key is not None:
        metric_clause_f = "AND f.metric_key = ?"
        params_add.append(metric_key)

    # Stream 1: Positive additions from rows observed up to cutoff (excluding orphan born-retracted rows).
    add_rows = conn.execute(
        f"""
        SELECT f.value_num
        FROM facts f
        WHERE f.domain = ?
          AND f.effective_time >= ?
          AND f.effective_time <= ?
          {obs_clause_f}
          {metric_clause_f}
          AND f.value_num IS NOT NULL
          AND (
              f.is_retracted = 0
              OR EXISTS (SELECT 1 FROM facts s WHERE s.replaces_fact_id = f.fact_id)
          )
        ORDER BY f.observed_time ASC, f.fact_id ASC
        """,
        params_add,
    ).fetchall()

    # Stream 2: Negative retractions emitted by replacement rows observed up to cutoff
    # whose replaced predecessor belonged to the target effective window.
    params_sub: List[Any] = [clean_domain, clean_start, clean_end]
    obs_clause_r = ""
    if observed_time is not None:
        obs_clause_r = "AND r.observed_time <= ?"
        params_sub.append(observed_time)

    metric_clause_old = ""
    if metric_key is not None:
        metric_clause_old = "AND old.metric_key = ?"
        params_sub.append(metric_key)

    sub_rows = conn.execute(
        f"""
        SELECT old.value_num
        FROM facts r
        JOIN facts old ON r.replaces_fact_id = old.fact_id
        WHERE old.domain = ?
          AND old.effective_time >= ?
          AND old.effective_time <= ?
          {obs_clause_r}
          {metric_clause_old}
          AND old.value_num IS NOT NULL
        ORDER BY r.observed_time ASC, r.fact_id ASC
        """,
        params_sub,
    ).fetchall()

    deltas: List[float] = [float(row["value_num"]) for row in add_rows]
    deltas.extend(-float(row["value_num"]) for row in sub_rows)
    return round(math.fsum(deltas), 6)


class BrainDB:
    """Convenience facade managing a WAL SQLite connection to `brain.db`."""

    def __init__(self, db_path: Union[str, Path] = ":memory:") -> None:
        self.db_path = db_path
        self.conn = connect_db(db_path, initialize=True)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "BrainDB":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def ensure_schema(self) -> None:
        ensure_schema(self.conn)

    def append_event(self, **kwargs: Any) -> AppendEventResult:
        return append_event(self.conn, **kwargs)

    def read_events_since(self, after_seq: int = 0, **kwargs: Any) -> List[Dict[str, Any]]:
        return read_events_since(self.conn, after_seq=after_seq, **kwargs)

    def upsert_contract(self, **kwargs: Any) -> Dict[str, Any]:
        return upsert_contract(self.conn, **kwargs)

    def get_contract(self, contract_id: str) -> Optional[Dict[str, Any]]:
        return get_contract(self.conn, contract_id)

    def record_attention(self, **kwargs: Any) -> Dict[str, Any]:
        return record_attention(self.conn, **kwargs)

    def summarize_attention(self, **kwargs: Any) -> List[Dict[str, Any]]:
        return summarize_attention(self.conn, **kwargs)

    def upsert_fact(self, **kwargs: Any) -> Dict[str, Any]:
        return upsert_fact(self.conn, **kwargs)

    def retract_and_replace(self, **kwargs: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        return retract_and_replace(self.conn, **kwargs)

    def query_as_of(self, domain: str, observed_time: str, **kwargs: Any) -> List[Dict[str, Any]]:
        return query_as_of(self.conn, domain=domain, observed_time=observed_time, **kwargs)

    def incremental_sum(
        self,
        domain: str,
        effective_start: str,
        effective_end: str,
        observed_time: Optional[str] = None,
        **kwargs: Any,
    ) -> float:
        return incremental_sum(
            self.conn,
            domain=domain,
            effective_start=effective_start,
            effective_end=effective_end,
            observed_time=observed_time,
            **kwargs,
        )
