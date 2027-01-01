"""Comprehensive unit and CLI tests for `02_kernel/event_kernel.py`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from typing import Any, List, Sequence

if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import REPO_ROOT, load_vesper_module

brain_db = load_vesper_module("vesper_brain_db", "contrib/labs/brain_db.py")
ek_mod = load_vesper_module("vesper_event_kernel", "contrib/labs/event_kernel.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


def _run_vesper(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(VESPER_CLI), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )


class TestEventKernel(unittest.TestCase):
    def test_zero_wake_on_no_or_low_signal_and_brain_db_core6_compatibility(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_ek_zero_") as tmp:
            db_path = Path(tmp).resolve() / "brain.db"
            # Seed existing V1.0/V1.1 core tables first to verify non-destructive schema extension
            with brain_db.BrainDB(db_path) as bdb:
                bdb.upsert_contract(
                    contract_id="ctr_v10_keep",
                    lane="work_ops",
                    desired_state="ready",
                    risk_light="green",
                    status="AUTO_EXECUTABLE",
                )
                bdb.upsert_fact(
                    fact_id="fct_v10_keep",
                    domain="work_ops",
                    entity_key="e1",
                    metric_key="m1",
                    value_num=42.0,
                    unit="u",
                    effective_time="2026-01-01",
                    observed_time="2026-01-01T00:00:00Z",
                    source_rev="r1",
                )

            with ek_mod.EventKernel(db_path) as kernel:
                kernel.register_sensor("s_empty", callback=lambda _ts: [])
                kernel.register_sensor(
                    "s_noise",
                    callback=lambda _ts: [
                        ek_mod.SensorEvent(sensor_id="s_noise", kind="hb", severity="low", summary="ok"),
                        ek_mod.SensorEvent(sensor_id="s_noise", kind="info", severity="medium", summary="minor info"),
                    ],
                )
                res = kernel.tick(now=1000.0)
                self.assertFalse(res.should_wake)
                self.assertEqual(res.wake_payload, "")
                self.assertEqual(res.wake_payload_bytes, 0)
                self.assertEqual(res.low_signal_ignored, 2)
                self.assertEqual(res.sensors_polled, 2)
                self.assertIsNone(res.brain_event_seq)

            # Verify V1.0/V1.1 data and all 6 core tables are completely intact
            with brain_db.BrainDB(db_path) as bdb:
                self.assertEqual(bdb.get_contract("ctr_v10_keep")["status"], "AUTO_EXECUTABLE")
                facts = bdb.query_as_of("work_ops", "2026-01-02T00:00:00Z")
                self.assertEqual(len(facts), 1)
                self.assertEqual(facts[0]["value_num"], 42.0)

    def test_cooldown_window_and_fingerprint_dedupe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_ek_cool_") as tmp:
            db_path = Path(tmp).resolve() / "brain.db"
            polls = {"cool": 0, "dedupe": 0}

            with ek_mod.EventKernel(db_path) as kernel:
                # Sensor A: 60s cooldown, unique fingerprints each time
                def _cool_cb(ts: float) -> List[Any]:
                    polls["cool"] += 1
                    return [
                        ek_mod.SensorEvent(
                            sensor_id="s_cool",
                            kind="drift",
                            severity="high",
                            summary=f"Drift detected at {int(ts)}",
                            pointer_ref="file://manifest.json",
                            fingerprint=f"fp_cool_{int(ts)}",
                        )
                    ]

                kernel.register_sensor("s_cool", callback=_cool_cb, cooldown_sec=60.0, dedupe_window_sec=10.0)

                t1 = kernel.tick(now=2000.0)
                self.assertTrue(t1.should_wake)
                self.assertEqual(polls["cool"], 1)
                self.assertIsNotNone(t1.brain_event_seq)

                # Within 60s cooldown -> skipped completely (zero wake)
                t2 = kernel.tick(now=2030.0)
                self.assertFalse(t2.should_wake)
                self.assertEqual(t2.sensors_in_cooldown, 1)
                self.assertEqual(polls["cool"], 1)

                # Past 60s cooldown -> wakes again
                t3 = kernel.tick(now=2065.0)
                self.assertTrue(t3.should_wake)
                self.assertEqual(polls["cool"], 2)

            # Re-open persisted brain.db and test fingerprint dedupe window (cooldown=0)
            with ek_mod.EventKernel(db_path) as kernel2:
                def _dup_cb(_ts: float) -> List[Any]:
                    polls["dedupe"] += 1
                    return [
                        ek_mod.SensorEvent(
                            sensor_id="s_dup",
                            kind="alert",
                            severity="high",
                            summary="Repeated stale index alert",
                            pointer_ref="db://atoms",
                            fingerprint="fp_static_alert",
                        )
                    ]

                kernel2.register_sensor("s_dup", callback=_dup_cb, cooldown_sec=0.0, dedupe_window_sec=120.0)

                d1 = kernel2.tick(now=3000.0)
                self.assertTrue(d1.should_wake)
                self.assertEqual(d1.deduped_count, 0)

                # Duplicate fingerprint within 120s window -> zero wake
                d2 = kernel2.tick(now=3050.0)
                self.assertFalse(d2.should_wake)
                self.assertEqual(d2.deduped_count, 1)

                # After dedupe window expires -> wakes again
                d3 = kernel2.tick(now=3125.0)
                self.assertTrue(d3.should_wake)
                self.assertEqual(d3.deduped_count, 0)

    def test_batch_window_aggregation_and_critical_bypass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_ek_batch_") as tmp:
            db_path = Path(tmp).resolve() / "brain.db"
            emitted_queue: List[List[Any]] = [
                [
                    ek_mod.SensorEvent(
                        sensor_id="s_batch",
                        kind="drift",
                        severity="high",
                        summary="High signal #1",
                        pointer_ref="ref://1",
                        fingerprint="fp_b1",
                    )
                ],
                [
                    ek_mod.SensorEvent(
                        sensor_id="s_batch",
                        kind="drift",
                        severity="high",
                        summary="High signal #2",
                        pointer_ref="ref://2",
                        fingerprint="fp_b2",
                    )
                ],
                [],
                [
                    ek_mod.SensorEvent(
                        sensor_id="s_batch",
                        kind="panic",
                        severity="critical",
                        summary="Critical immediate signal",
                        pointer_ref="ref://crit",
                        fingerprint="fp_crit",
                    )
                ],
            ]
            step = {"i": 0}

            def _cb(_ts: float) -> List[Any]:
                idx = step["i"]
                step["i"] += 1
                return emitted_queue[idx] if idx < len(emitted_queue) else []

            with ek_mod.EventKernel(db_path) as kernel:
                kernel.register_sensor("s_batch", callback=_cb, cooldown_sec=0.0, dedupe_window_sec=600.0)

                # t=100: buffered inside 30s batch window -> no wake yet
                r1 = kernel.tick(now=100.0, batch_window_sec=30.0)
                self.assertFalse(r1.should_wake)
                self.assertEqual(r1.pending_batch_count, 1)

                # t=115: second high signal buffered -> still inside 30s window
                r2 = kernel.tick(now=115.0, batch_window_sec=30.0)
                self.assertFalse(r2.should_wake)
                self.assertEqual(r2.pending_batch_count, 2)

                # t=135: batch window elapsed -> wakes ONCE aggregating both events
                r3 = kernel.tick(now=135.0, batch_window_sec=30.0)
                self.assertTrue(r3.should_wake)
                self.assertEqual(r3.woken_count, 2)
                self.assertEqual(r3.pending_batch_count, 0)
                self.assertLessEqual(r3.wake_payload_bytes, 500)
                parsed = json.loads(r3.wake_payload)
                self.assertEqual(parsed["n"], 2)
                self.assertEqual(len(parsed["e"]), 2)

                # t=140: critical event bypasses batch window immediately
                r4 = kernel.tick(now=140.0, batch_window_sec=300.0)
                self.assertTrue(r4.should_wake)
                self.assertEqual(r4.woken_count, 1)
                self.assertEqual(json.loads(r4.wake_payload)["e"][0]["lv"], "critical")

    def test_wake_payload_hard_500b_utf8_cap_under_extreme_cjk_storm(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_ek_500b_") as tmp:
            db_path = Path(tmp).resolve() / "brain.db"
            storm = [
                ek_mod.SensorEvent(
                    sensor_id=f"sensor_{i:02d}",
                    kind="storm_alert",
                    severity="critical" if i == 0 else "high",
                    summary=f"警报{i:02d}：" + ("系统核心契约校验发现严重偏移需要立即核查" * 20),
                    pointer_ref=f"brain://events/storm/{i:02d}",
                    fingerprint=f"fp_storm_{i:02d}",
                )
                for i in range(40)
            ]

            with ek_mod.EventKernel(db_path) as kernel:
                kernel.register_sensor("s_storm", callback=lambda _ts: storm, cooldown_sec=0.0)
                res = kernel.tick(now=5000.0, max_wake_bytes=500)

                self.assertTrue(res.should_wake)
                self.assertTrue(res.truncated)
                self.assertEqual(res.woken_count, 40)
                raw_utf8 = res.wake_payload.encode("utf-8")
                self.assertEqual(len(raw_utf8), res.wake_payload_bytes)
                self.assertLessEqual(res.wake_payload_bytes, 500)

                # Valid UTF-8 JSON with pointer placeholder and priority ordering
                payload = json.loads(res.wake_payload)
                self.assertEqual(payload["n"], 40)
                self.assertIn("ptr", payload)
                self.assertTrue(str(payload["ptr"]).startswith("brain://event_kernel_batch/"))
                self.assertGreater(payload.get("more", 0), 0)
                if payload.get("e"):
                    self.assertEqual(payload["e"][0]["lv"], "critical")

    def test_regression_tight_64b_budget_and_nonfinite_float_rejection(self) -> None:
        # Regression 1: tight max_bytes=64 with large count (10000) must never overflow
        items = [
            {
                "sensor_id": f"s{i}",
                "severity": "critical",
                "summary": "中文超级长警报" * 20,
                "pointer_ref": "x" * 80,
            }
            for i in range(10000)
        ]
        txt, nbytes, trunc = ek_mod.build_bounded_wake_payload(
            items,
            batch_id="wk_" + "a" * 80,
            max_bytes=64,
        )
        self.assertTrue(trunc)
        self.assertLessEqual(nbytes, 64)
        self.assertEqual(len(txt.encode("utf-8")), nbytes)
        self.assertEqual(json.loads(txt)["n"], 10000)

        # Regression 2: NaN / Inf timestamps and windows must fail closed with ValueError
        with ek_mod.EventKernel(":memory:") as kernel:
            with self.assertRaises(ValueError):
                kernel.register_sensor("s_nan", callback=lambda _ts: [], cooldown_sec=float("nan"))
            with self.assertRaises(ValueError):
                kernel.register_sensor("s_inf", callback=lambda _ts: [], dedupe_window_sec=float("inf"))
            kernel.register_sensor("s_ok", callback=lambda _ts: [])
            with self.assertRaises(ValueError):
                kernel.tick(now=float("nan"))
            with self.assertRaises(ValueError):
                kernel.tick(now=float("inf"))
            with self.assertRaises(ValueError):
                kernel.tick(now=1000.0, batch_window_sec=float("nan"))

    def test_command_hook_sensor_and_vesper_cli_event_tick(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_ek_cli_") as tmp:
            root = Path(tmp).resolve()
            state_dir = root / "state"
            db_path = root / "brain.db"

            # Command-hook sensor returning valid JSON + failing hook returning high signal
            hooks_cfg = [
                {
                    "sensor_id": "cmd_ok",
                    "command": [
                        sys.executable,
                        "-B",
                        "-c",
                        'import json; print(json.dumps([{"kind":"probe","severity":"high","summary":"Hook signal ok","pointer_ref":"hook://1"}]))',
                    ],
                    "cooldown_sec": 0.0,
                    "dedupe_window_sec": 300.0,
                },
                {
                    "sensor_id": "cmd_fail",
                    "command": [sys.executable, "-B", "-c", "import sys; sys.exit(2)"],
                    "cooldown_sec": 0.0,
                    "dedupe_window_sec": 300.0,
                },
            ]
            with ek_mod.EventKernel(db_path) as kernel:
                kernel.register_hooks_from_config(hooks_cfg)
                t_cmd = kernel.tick(now=6000.0)
                self.assertTrue(t_cmd.should_wake)
                self.assertEqual(t_cmd.woken_count, 2)
                self.assertLessEqual(t_cmd.wake_payload_bytes, 500)

            # CLI: default built-in health sensor on clean state_dir -> zero wake
            p_idle = _run_vesper(["--state-dir", str(state_dir), "event-tick", "--now", "7000", "--json"])
            self.assertEqual(p_idle.returncode, 0, msg=p_idle.stderr or p_idle.stdout)
            idle_json = json.loads(p_idle.stdout)
            self.assertTrue(idle_json["ok"])
            self.assertFalse(idle_json["should_wake"])
            self.assertEqual(idle_json["wake_payload_bytes"], 0)

            # CLI: inject high-signal event -> wakes once <=500B, second call deduped to zero wake
            ev_spec = json.dumps(
                [
                    {
                        "kind": "drift",
                        "severity": "high",
                        "summary": "Manifest drift detected",
                        "pointer_ref": "file://manifest.json",
                        "fingerprint": "fp_cli_01",
                    }
                ]
            )
            p_wake = _run_vesper(
                [
                    "--state-dir",
                    str(state_dir),
                    "event-tick",
                    "--events-json",
                    ev_spec,
                    "--now",
                    "7010",
                    "--json",
                ]
            )
            self.assertEqual(p_wake.returncode, 0, msg=p_wake.stderr or p_wake.stdout)
            wake_json = json.loads(p_wake.stdout)
            self.assertTrue(wake_json["should_wake"])
            self.assertLessEqual(wake_json["wake_payload_bytes"], 500)

            p_dup = _run_vesper(
                [
                    "--state-dir",
                    str(state_dir),
                    "event-tick",
                    "--events-json",
                    ev_spec,
                    "--now",
                    "7020",
                    "--json",
                ]
            )
            self.assertEqual(p_dup.returncode, 0, msg=p_dup.stderr or p_dup.stdout)
            dup_json = json.loads(p_dup.stdout)
            self.assertFalse(dup_json["should_wake"])
            self.assertEqual(dup_json["deduped_count"], 1)

    def test_v13_emit_timer_launchd_and_systemd_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_timer_test_") as tmp:
            root = Path(tmp).resolve()
            # Include spaces & XML special char `&` to verify proper plistlib/systemd escaping
            state_dir = root / "state & dir"
            state_dir.mkdir()

            # 1. launchd plist via CLI stdout -> validate with plistlib.loads and ElementTree
            p_ld = _run_vesper(
                [
                    "--state-dir",
                    str(state_dir),
                    "emit-timer",
                    "--target",
                    "launchd",
                    "--interval",
                    "120",
                    "--label",
                    "local.vesper.unit-test",
                ]
            )
            self.assertEqual(p_ld.returncode, 0, msg=p_ld.stderr)
            xml_root = ET.fromstring(p_ld.stdout)
            self.assertEqual(xml_root.tag, "plist")
            plist_data = plistlib.loads(p_ld.stdout.encode("utf-8"))
            self.assertEqual(plist_data["Label"], "local.vesper.unit-test")
            self.assertEqual(plist_data["StartInterval"], 120)
            self.assertIn("event-tick", plist_data["ProgramArguments"])
            self.assertIn(str(state_dir), plist_data["ProgramArguments"])

            # 2. systemd units written to --output dir
            out_dir = root / "systemd_units"
            p_sd = _run_vesper(
                [
                    "--state-dir",
                    str(state_dir),
                    "emit-timer",
                    "--target",
                    "systemd",
                    "--interval",
                    "300",
                    "--label",
                    "vesper-unit-test",
                    "--output",
                    str(out_dir),
                    "--json",
                ]
            )
            self.assertEqual(p_sd.returncode, 0, msg=p_sd.stderr or p_sd.stdout)
            sd_json = json.loads(p_sd.stdout)
            self.assertTrue(sd_json["ok"])
            svc_text = (out_dir / "vesper-unit-test.service").read_text(encoding="utf-8")
            tmr_text = (out_dir / "vesper-unit-test.timer").read_text(encoding="utf-8")
            self.assertIn("ExecStart=", svc_text)
            self.assertIn("event-tick", svc_text)
            self.assertIn("OnUnitActiveSec=300s", tmr_text)
            self.assertIn("Unit=vesper-unit-test.service", tmr_text)

            # 3. Validation failures: interval < 10 and unsafe label must fail closed
            p_bad_int = _run_vesper(["emit-timer", "--target", "launchd", "--interval", "5", "--json"])
            self.assertNotEqual(p_bad_int.returncode, 0)

            p_bad_lbl = _run_vesper(
                ["emit-timer", "--target", "systemd", "--label", "../evil", "--json"]
            )
            self.assertNotEqual(p_bad_lbl.returncode, 0)


if __name__ == "__main__":
    unittest.main()
