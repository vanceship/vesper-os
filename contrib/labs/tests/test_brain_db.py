"""Hard tests for VesperOS single-core `brain_db` (`02_kernel/brain_db.py`).

Covers:
  1. Idempotent `ensure_schema()` and WAL PRAGMA verification against `BRAIN_DB_SCHEMA_CONTRACT.md`.
  2. 1,000 synthetic events with out-of-order arrivals, duplicate `dedup_key` deliveries,
     zombie stale-lease late writes, and concurrent optimistic-lock revision conflicts
     verifying 0 silent overwrites and lossless `seq` incremental catch-up.
  3. Contract upserts (preserving `created_at`) and daily `attention_ledger` summaries.
  4. 100 bitemporal `retract_and_replace` mutations including cross-week late `effective_time`
     reassignments, reconciled 100% against independent full-table SQL across multiple
     historical `observed_time` checkpoints.
"""

from __future__ import annotations

import math
from pathlib import Path
import random
import sqlite3
import tempfile
import unittest

import sys
from pathlib import Path
if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import load_vesper_module

brain_db = load_vesper_module("vesper_brain_db", "contrib/labs/brain_db.py")


class TestBrainDBSchemaAndContracts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_brain_test_")
        self.db_file = Path(self._tmp.name) / "brain.db"
        self.db = brain_db.BrainDB(self.db_file)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_wal_pragmas_and_idempotent_ensure_schema(self) -> None:
        # Calling ensure_schema repeatedly must be strictly idempotent.
        self.db.ensure_schema()
        self.db.ensure_schema()

        journal_mode = self.db.conn.execute("PRAGMA journal_mode;").fetchone()[0]
        foreign_keys = self.db.conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        busy_timeout = self.db.conn.execute("PRAGMA busy_timeout;").fetchone()[0]

        self.assertEqual(str(journal_mode).lower(), "wal")
        self.assertEqual(int(foreign_keys), 1)
        self.assertEqual(int(busy_timeout), 5000)

        rows = self.db.conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
        ).fetchall()
        table_names = {str(r["name"]) for r in rows}
        expected_tables = {
            "events",
            "contracts",
            "facts",
            "atoms",
            "atoms_fts",
            "atom_edges",
            "races",
            "attention_ledger",
        }
        self.assertTrue(expected_tables.issubset(table_names))

    def test_contracts_and_attention_ledger_daily_summary(self) -> None:
        c1 = self.db.upsert_contract(
            contract_id="ctr_weekly_digest",
            lane="work_ops",
            desired_state="compiled_clean",
            risk_light="green",
            status="pending",
            invariants=["no_null_keys", "revenue_non_negative"],
            oracle={"kind": "deterministic_6op"},
            payload={"window": "2026-W05"},
            now=1700000100.0,
        )
        self.assertEqual(c1["status"], "pending")
        self.assertEqual(c1["created_at"], 1700000100.0)

        c2 = self.db.upsert_contract(
            contract_id="ctr_weekly_digest",
            lane="work_ops",
            desired_state="compiled_clean",
            risk_light="yellow",
            status="succeeded",
            invariants=["no_null_keys"],
            oracle={"kind": "deterministic_6op"},
            payload={"window": "2026-W05", "rows": 1000},
            now=1700000900.0,
        )
        self.assertEqual(c2["status"], "succeeded")
        self.assertEqual(c2["risk_light"], "yellow")
        # Original created_at must never be overwritten on upsert.
        self.assertEqual(c2["created_at"], 1700000100.0)
        self.assertEqual(c2["updated_at"], 1700000900.0)

        self.db.record_attention(
            entry_id="att_01",
            day_str="2026-02-01",
            category="night_race",
            human_seconds=12.5,
            interruptions=1,
            auto_handled=9,
            note="Single morning card review",
        )
        self.db.record_attention(
            entry_id="att_02",
            day_str="2026-02-01",
            category="guard_heal",
            human_seconds=0.0,
            interruptions=0,
            auto_handled=10,
            note="Autonomous patch verification",
        )
        self.db.record_attention(
            entry_id="att_03",
            day_str="2026-02-02",
            category="night_race",
            human_seconds=30.0,
            interruptions=2,
            auto_handled=6,
            note="Redline confirmation",
        )

        daily = self.db.summarize_attention(start_day="2026-02-01", end_day="2026-02-02")
        self.assertEqual(len(daily), 2)
        day1, day2 = daily[0], daily[1]
        self.assertEqual(day1["day_str"], "2026-02-01")
        self.assertEqual(day1["entry_count"], 2)
        self.assertAlmostEqual(day1["total_human_seconds"], 12.5)
        self.assertEqual(day1["total_interruptions"], 1)
        self.assertEqual(day1["total_auto_handled"], 19)
        self.assertAlmostEqual(day1["automation_ratio"], 19 / 20)
        self.assertIn("guard_heal", day1["by_category"])

        self.assertEqual(day2["day_str"], "2026-02-02")
        self.assertAlmostEqual(day2["automation_ratio"], 6 / 8)


class TestBrainDB1000EventsConcurrencyAndFencing(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_events_1000_")
        self.db_file = Path(self._tmp.name) / "brain.db"
        self.db = brain_db.BrainDB(self.db_file)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_1000_synthetic_events_zero_silent_overwrites(self) -> None:
        rng = random.Random(20260228)
        subjects = [f"subj_{i:02d}" for i in range(20)]
        subject_rev = {s: 0 for s in subjects}
        subject_epoch = {s: 1 for s in subjects}
        committed_payload_by_coord: dict[tuple[str, int], str] = {}
        known_dedups: list[tuple[str, str, int]] = []

        total_attempts = 1000
        appended_count = 0
        duplicate_noop_count = 0
        stale_lease_count = 0
        rev_conflict_count = 0

        for idx in range(total_attempts):
            subj = subjects[idx % len(subjects)]
            lane = "work_ops" if (idx % 2 == 0) else "infra_ops"
            cur_rev = subject_rev[subj]
            cur_epoch = subject_epoch[subj]

            # Deterministic mix of 5 realistic distributed anomalies across 1,000 events:
            # - 55% valid sequential advance (occasionally bumping lease_epoch)
            # - 15% duplicate retry delivery (same dedup_key)
            # - 10% zombie late write (stale lease_epoch < cur_epoch)
            # - 10% concurrent lost-race writer (stale expected_rev < cur_rev)
            # - 10% out-of-order future arrival (expected_rev > cur_rev)
            bucket = idx % 20

            if bucket in (3, 9, 15) and known_dedups:
                dup_key, dup_subj, dup_lane_flag = rng.choice(known_dedups)
                dup_lane = "work_ops" if dup_lane_flag == 0 else "infra_ops"
                res = self.db.append_event(
                    tenant="t_core",
                    lane=dup_lane,
                    subject_id=dup_subj,
                    kind="state_delta",
                    dedup_key=dup_key,
                    payload_ref=f"blob://mutated_retry_{idx}",
                    lease_epoch=1,
                    expected_rev=0,
                )
                self.assertFalse(res.accepted)
                self.assertTrue(res.idempotent)
                self.assertEqual(res.status, "DUPLICATE_NOOP")
                duplicate_noop_count += 1
                continue

            if bucket in (5, 17) and cur_rev > 0:
                # Bump valid lease first if epoch is still 1 so we have a zombie epoch to test.
                if cur_epoch == 1:
                    bump_epoch = 2
                    bump_key = f"dedup_bump_{idx}"
                    bump_payload = f"blob://epoch_bump_{idx}"
                    bump_res = self.db.append_event(
                        tenant="t_core",
                        lane=lane,
                        subject_id=subj,
                        kind="lease_takeover",
                        dedup_key=bump_key,
                        payload_ref=bump_payload,
                        lease_epoch=bump_epoch,
                        expected_rev=cur_rev,
                    )
                    self.assertTrue(bump_res.accepted)
                    subject_rev[subj] = cur_rev + 1
                    subject_epoch[subj] = bump_epoch
                    committed_payload_by_coord[(subj, cur_rev + 1)] = bump_payload
                    known_dedups.append((bump_key, subj, 0 if lane == "work_ops" else 1))
                    appended_count += 1
                    # Now counted 1 attempt; test zombie write on a follow-up check immediately:
                    zombie_res = self.db.append_event(
                        tenant="t_core",
                        lane=lane,
                        subject_id=subj,
                        kind="zombie_late_write",
                        dedup_key=f"dedup_zombie_inline_{idx}",
                        payload_ref=f"blob://zombie_{idx}",
                        lease_epoch=1,
                        expected_rev=subject_rev[subj],
                    )
                    self.assertFalse(zombie_res.accepted)
                    self.assertEqual(zombie_res.status, "STALE_LEASE")
                    stale_lease_count += 1
                    continue
                else:
                    zombie_res = self.db.append_event(
                        tenant="t_core",
                        lane=lane,
                        subject_id=subj,
                        kind="zombie_late_write",
                        dedup_key=f"dedup_zombie_{idx}",
                        payload_ref=f"blob://zombie_{idx}",
                        lease_epoch=cur_epoch - 1,
                        expected_rev=cur_rev,
                    )
                    self.assertFalse(zombie_res.accepted)
                    self.assertEqual(zombie_res.status, "STALE_LEASE")
                    stale_lease_count += 1
                    continue

            if bucket in (7, 13) and cur_rev > 0:
                # Concurrent writer racing with stale expected_rev (attempting overwrite).
                stale_expected = rng.randint(0, cur_rev - 1)
                res = self.db.append_event(
                    tenant="t_core",
                    lane=lane,
                    subject_id=subj,
                    kind="concurrent_overwrite_attempt",
                    dedup_key=f"dedup_conflict_low_{idx}",
                    payload_ref=f"blob://overwrite_{idx}",
                    lease_epoch=cur_epoch,
                    expected_rev=stale_expected,
                )
                self.assertFalse(res.accepted)
                self.assertEqual(res.status, "REV_CONFLICT")
                rev_conflict_count += 1
                continue

            if bucket in (11, 19):
                # Out-of-order future packet arriving before predecessor revisions.
                future_expected = cur_rev + rng.randint(1, 4)
                res = self.db.append_event(
                    tenant="t_core",
                    lane=lane,
                    subject_id=subj,
                    kind="out_of_order_future",
                    dedup_key=f"dedup_conflict_high_{idx}",
                    payload_ref=f"blob://future_{idx}",
                    lease_epoch=cur_epoch,
                    expected_rev=future_expected,
                )
                self.assertFalse(res.accepted)
                self.assertEqual(res.status, "REV_CONFLICT")
                rev_conflict_count += 1
                continue

            # Valid sequential commit (periodically advancing lease_epoch).
            next_epoch = cur_epoch + (1 if (idx % 97 == 0 and cur_rev > 0) else 0)
            dkey = f"dedup_ok_{idx}"
            pref = f"blob://valid_{subj}_r{cur_rev + 1}_{idx}"
            res = self.db.append_event(
                tenant="t_core",
                lane=lane,
                subject_id=subj,
                kind="state_delta",
                dedup_key=dkey,
                payload_ref=pref,
                lease_epoch=next_epoch,
                expected_rev=cur_rev,
            )
            self.assertTrue(res.accepted)
            self.assertEqual(res.status, "APPENDED")
            self.assertEqual(res.input_rev, cur_rev + 1)

            subject_rev[subj] = cur_rev + 1
            subject_epoch[subj] = next_epoch
            committed_payload_by_coord[(subj, cur_rev + 1)] = pref
            known_dedups.append((dkey, subj, 0 if lane == "work_ops" else 1))
            appended_count += 1

        # Ensure all 4 anomaly classes actually executed non-trivially across 1,000 events.
        self.assertGreater(appended_count, 500)
        self.assertGreater(duplicate_noop_count, 100)
        self.assertGreater(stale_lease_count, 50)
        self.assertGreater(rev_conflict_count, 150)
        self.assertGreaterEqual(
            appended_count + duplicate_noop_count + stale_lease_count + rev_conflict_count,
            1000,
        )

        # Incremental catch-up via `read_events_since` in small pages must recover every event
        # in strict monotonic `seq` order with 0 gaps and 0 silent payload overwrites.
        caught_up: list[dict] = []
        cursor_seq = 0
        while True:
            batch = self.db.read_events_since(after_seq=cursor_seq, limit=73)
            if not batch:
                break
            for item in batch:
                self.assertGreater(item["seq"], cursor_seq)
                cursor_seq = item["seq"]
            caught_up.extend(batch)

        self.assertEqual(len(caught_up), appended_count)
        self.assertEqual(len(caught_up), len(committed_payload_by_coord))

        # Verify per-subject contiguous revisions 1..N and exact payload integrity (0 silent overwrite).
        seen_by_subj: dict[str, list[int]] = {s: [] for s in subjects}
        for row in caught_up:
            coord = (row["subject_id"], row["input_rev"])
            self.assertIn(coord, committed_payload_by_coord)
            self.assertEqual(row["payload_ref"], committed_payload_by_coord[coord])
            seen_by_subj[row["subject_id"]].append(int(row["input_rev"]))

        for s in subjects:
            expected_revs = list(range(1, subject_rev[s] + 1))
            self.assertEqual(sorted(seen_by_subj[s]), expected_revs)

        # Verify raise_on_reject=True raises typed exceptions for strict callers.
        sample_subj = subjects[0]
        if subject_epoch[sample_subj] < 2:
            self.db.append_event(
                tenant="t_core",
                lane="work_ops",
                subject_id=sample_subj,
                kind="bump",
                dedup_key="strict_bump",
                payload_ref="blob://strict_bump",
                lease_epoch=2,
                expected_rev=subject_rev[sample_subj],
            )
            subject_rev[sample_subj] += 1
            subject_epoch[sample_subj] = 2

        with self.assertRaises(brain_db.StaleLeaseError):
            self.db.append_event(
                tenant="t_core",
                lane="work_ops",
                subject_id=sample_subj,
                kind="strict_zombie",
                dedup_key="strict_zombie_key",
                payload_ref="blob://z",
                lease_epoch=1,
                expected_rev=subject_rev[sample_subj],
                raise_on_reject=True,
            )

        with self.assertRaises(brain_db.RevisionConflictError):
            self.db.append_event(
                tenant="t_core",
                lane="work_ops",
                subject_id=sample_subj,
                kind="strict_rev",
                dedup_key="strict_rev_key",
                payload_ref="blob://r",
                lease_epoch=subject_epoch[sample_subj],
                expected_rev=subject_rev[sample_subj] + 5,
                raise_on_reject=True,
            )


class TestBrainDBBitemporal100Corrections(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_bitemporal_100_")
        self.db_file = Path(self._tmp.name) / "brain.db"
        self.db = brain_db.BrainDB(self.db_file)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    @staticmethod
    def _independent_full_sql_sum(
        conn: sqlite3.Connection,
        domain: str,
        eff_start: str,
        eff_end: str,
        as_of_obs: str | None,
    ) -> float:
        """Independent full-scan SQL oracle without calling `brain_db.incremental_sum`."""
        if as_of_obs is None:
            rows = conn.execute(
                """
                SELECT value_num
                FROM facts
                WHERE domain = ?
                  AND is_retracted = 0
                  AND effective_time >= ?
                  AND effective_time <= ?
                """,
                (domain, eff_start, eff_end),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT f.value_num
                FROM facts f
                WHERE f.domain = ?
                  AND f.effective_time >= ?
                  AND f.effective_time <= ?
                  AND f.observed_time <= ?
                  AND NOT EXISTS (
                      SELECT 1 FROM facts child
                      WHERE child.replaces_fact_id = f.fact_id
                        AND child.observed_time <= ?
                  )
                """,
                (domain, eff_start, eff_end, as_of_obs, as_of_obs),
            ).fetchall()
        return round(math.fsum(float(r[0]) for r in rows if r[0] is not None), 6)

    def test_100_retract_and_replace_with_cross_week_late_corrections(self) -> None:
        rng = random.Random(20261229)
        domain = "ops_ledger"
        weeks = [
            ("2026-01-01", "2026-01-07"),
            ("2026-01-08", "2026-01-14"),
            ("2026-01-15", "2026-01-21"),
            ("2026-01-22", "2026-01-28"),
        ]
        all_days = [
            f"2026-01-{day:02d}" for day in range(1, 29)
        ]

        # Maintain an independent in-memory event log of truth snapshots to cross-verify `query_as_of`.
        # Map: fact_id -> record dict
        active_ids: list[str] = []
        historical_snapshots: dict[str, dict[str, dict]] = {}

        # Step 1: Seed 60 base facts observed across timestamps T001..T060.
        obs_counter = 1
        for i in range(60):
            fid = f"fact_base_{i:03d}"
            eff_day = all_days[i % len(all_days)]
            obs_ts = f"2026-02-01T00:{obs_counter // 60:02d}:{obs_counter % 60:02d}Z"
            obs_counter += 1
            val = round(rng.uniform(10.0, 500.0), 2)
            row = self.db.upsert_fact(
                fact_id=fid,
                domain=domain,
                entity_key=f"store_{i % 8:02d}",
                metric_key="net_sales",
                value_num=val,
                unit="CNY",
                effective_time=eff_day,
                observed_time=obs_ts,
                source_rev=f"rev_{obs_counter}",
            )
            active_ids.append(fid)

        # Capture baseline snapshot after seeding all 60 base facts.
        checkpoint_t0 = f"2026-02-01T00:{obs_counter // 60:02d}:{obs_counter % 60:02d}Z"
        obs_counter += 1
        historical_snapshots[checkpoint_t0] = {
            r["fact_id"]: r
            for r in self.db.conn.execute(
                "SELECT * FROM facts WHERE domain = ? AND is_retracted = 0", (domain,)
            ).fetchall()
        }

        # Step 2: Execute 100 retract_and_replace mutations (including 40+ cross-week reassignments
        # and chained multi-hop corrections where a replacement itself gets corrected later).
        cross_week_shifts = 0
        checkpoints: list[str] = [checkpoint_t0]

        for step in range(100):
            target_idx = rng.randrange(len(active_ids))
            old_fid = active_ids[target_idx]
            new_fid = f"fact_corr_{step:03d}"
            obs_ts = f"2026-02-02T{(obs_counter // 3600) % 24:02d}:{(obs_counter // 60) % 60:02d}:{obs_counter % 60:02d}Z"
            obs_counter += 1

            old_rec = self.db.conn.execute(
                "SELECT effective_time, value_num FROM facts WHERE fact_id = ?",
                (old_fid,),
            ).fetchone()
            old_eff = str(old_rec["effective_time"])

            # Every even step shifts `effective_time` across weeks to simulate late cross-week settlement fixes.
            if step % 2 == 0:
                candidate_days = [d for d in all_days if abs(int(d[-2:]) - int(old_eff[-2:])) >= 8]
                new_eff = rng.choice(candidate_days)
                cross_week_shifts += 1
            else:
                new_eff = old_eff

            new_val = round(rng.uniform(-50.0, 800.0), 2)
            old_out, new_out = self.db.retract_and_replace(
                old_fact_id=old_fid,
                new_fact_id=new_fid,
                observed_time=obs_ts,
                source_rev=f"corr_rev_{step:03d}",
                value_num=new_val,
                effective_time=new_eff,
            )
            self.assertEqual(old_out["is_retracted"], 1)
            self.assertEqual(new_out["is_retracted"], 0)
            self.assertEqual(new_out["replaces_fact_id"], old_fid)
            active_ids[target_idx] = new_fid

            # Record ground-truth active view every 10 corrections for historical `query_as_of` replay.
            if (step + 1) % 10 == 0:
                historical_snapshots[obs_ts] = {
                    str(r["fact_id"]): dict(r)
                    for r in self.db.conn.execute(
                        "SELECT * FROM facts WHERE domain = ? AND is_retracted = 0",
                        (domain,),
                    ).fetchall()
                }
                checkpoints.append(obs_ts)

        self.assertGreaterEqual(cross_week_shifts, 50)

        # Double retraction of an already retracted fact must fail closed.
        retracted_row = self.db.conn.execute(
            "SELECT * FROM facts WHERE is_retracted = 1 LIMIT 1"
        ).fetchone()
        retracted_sample = str(retracted_row["fact_id"])
        with self.assertRaises(brain_db.FactMutationError):
            self.db.retract_and_replace(
                old_fact_id=retracted_sample,
                new_fact_id="fact_illegal_double_retract",
                observed_time="2026-02-09T00:00:00Z",
                source_rev="illegal",
                value_num=1.0,
            )

        # Mutating value_num or effective_time of an already retracted historical row via upsert_fact must fail closed.
        with self.assertRaises(brain_db.FactMutationError):
            self.db.upsert_fact(
                fact_id=retracted_sample,
                domain=str(retracted_row["domain"]),
                entity_key=str(retracted_row["entity_key"]),
                metric_key=str(retracted_row["metric_key"]),
                value_num=float(retracted_row["value_num"]) + 100.0,
                unit=str(retracted_row["unit"]),
                effective_time=str(retracted_row["effective_time"]),
                observed_time=str(retracted_row["observed_time"]),
                source_rev=str(retracted_row["source_rev"]),
                is_retracted=1,
                replaces_fact_id=retracted_row["replaces_fact_id"],
            )

        # Step 3: Verify current latest state across every week and full month against independent full SQL.
        for w_start, w_end in [*weeks, ("2026-01-01", "2026-01-28")]:
            inc_latest = self.db.incremental_sum(domain, w_start, w_end, observed_time=None)
            sql_latest = self._independent_full_sql_sum(self.db.conn, domain, w_start, w_end, None)
            self.assertEqual(inc_latest, sql_latest)

        # Step 4: Verify exact historical point-in-time reproduction across ALL recorded checkpoints!
        self.assertEqual(len(checkpoints), 11)
        for cp_obs in checkpoints:
            reconstructed = self.db.query_as_of(domain, cp_obs)
            expected_map = historical_snapshots[cp_obs]
            self.assertEqual(len(reconstructed), 60)
            self.assertEqual({r["fact_id"] for r in reconstructed}, set(expected_map.keys()))
            for rec in reconstructed:
                exp = expected_map[rec["fact_id"]]
                self.assertEqual(rec["effective_time"], exp["effective_time"])
                self.assertAlmostEqual(float(rec["value_num"]), float(exp["value_num"]), places=6)

            # Reconcile incremental_sum at historical observed_time against independent full SQL
            # AND direct Python summation over the captured historical snapshot.
            for w_start, w_end in [*weeks, ("2026-01-01", "2026-01-28")]:
                inc_hist = self.db.incremental_sum(domain, w_start, w_end, observed_time=cp_obs)
                sql_hist = self._independent_full_sql_sum(self.db.conn, domain, w_start, w_end, cp_obs)
                snap_sum = round(
                    math.fsum(
                        float(v["value_num"])
                        for v in expected_map.values()
                        if w_start <= str(v["effective_time"]) <= w_end
                    ),
                    6,
                )
                self.assertEqual(inc_hist, sql_hist)
                self.assertEqual(inc_hist, snap_sum)


if __name__ == "__main__":
    unittest.main()
