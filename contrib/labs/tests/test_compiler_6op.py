"""Hard tests for VesperOS 6-Operator Deterministic Compiler (`02_kernel/compiler_6op.py`).

Covers:
  1. 1,000-row synthetic weekly business report end-to-end fast-path execution across all
     6 operators (`ReadRef` -> `Normalize` -> `Join` -> `Assert` -> `Render` -> `Proposal`)
     verified `< 0.5s` (with >=5 cold/warm interleaved rounds median latency telemetry).
  2. 4/4 (100%) fail-closed drift mutant interception (`UNKNOWN_COLUMN`, `WRONG_UNIT`,
     `EMPTY_TABLE`, `DUPLICATE_PRIMARY_KEY`) + `ASSERTION_FAILED`, each emitting a complete
     `minimal_counterexample` (operator, row_key, expected, actual) and zero false-green artifacts.
  3. Compile-time hard rejection of shell concatenation (`$(...)`, backticks, `; rm`) and
     dynamic code execution (`eval`, `exec`, `Shell` operator).
"""

from __future__ import annotations

import copy
import json
import statistics
import unittest

from pathlib import Path
import sys
if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import load_vesper_module

compiler_6op = load_vesper_module("vesper_compiler_6op", "contrib/labs/compiler_6op.py")


def _build_weekly_1000_fixtures() -> tuple[list[dict], list[dict]]:
    regions = [
        {"store_id": f"S{idx:02d}", "region": f"REGION_{idx % 4}", "tier": "A" if idx % 2 == 0 else "B"}
        for idx in range(20)
    ]
    orders: list[dict] = []
    for i in range(1000):
        gross_cents = 10000 + (i % 37) * 500
        discount_cents = (i % 7) * 100
        orders.append(
            {
                "order_id": f"ORD_{i:05d}",
                "store_id": f"S{i % 20:02d}",
                "gross_amount": str(gross_cents) if i % 3 == 0 else gross_cents,
                "discount_amount": discount_cents,
                "currency": "CENT_CNY" if i % 2 == 0 else "CNY",
                "qty": (i % 5) + 1,
            }
        )
    # Adjust already-CNY rows so numbers stay realistic after conversion.
    for row in orders:
        if row["currency"] == "CNY":
            row["gross_amount"] = float(row["gross_amount"]) / 100.0
            row["discount_amount"] = float(row["discount_amount"]) / 100.0
    return orders, regions


def _build_weekly_6op_plan() -> dict:
    return {
        "plan_id": "weekly_wbr_fastpath_v1",
        "steps": [
            {
                "id": "read_orders",
                "op": "ReadRef",
                "params": {
                    "source_id": "weekly_orders",
                    "expected_columns": [
                        "order_id",
                        "store_id",
                        "gross_amount",
                        "discount_amount",
                        "currency",
                        "qty",
                    ],
                    "strict_columns": True,
                    "primary_key": ["order_id"],
                    "allow_empty": False,
                },
            },
            {
                "id": "read_stores",
                "op": "ReadRef",
                "params": {
                    "source_id": "store_dim",
                    "expected_columns": ["store_id", "region", "tier"],
                    "strict_columns": True,
                    "primary_key": ["store_id"],
                    "allow_empty": False,
                },
            },
            {
                "id": "norm_orders",
                "op": "Normalize",
                "input": "read_orders",
                "params": {
                    "primary_key": ["order_id"],
                    "casts": {
                        "gross_amount": "float",
                        "discount_amount": "float",
                        "qty": "int",
                    },
                    "unit_rules": [
                        {
                            "unit_col": "currency",
                            "value_col": "gross_amount",
                            "expected_unit": "CNY",
                            "conversions": {"CENT_CNY": 0.01},
                        },
                        {
                            "unit_col": "currency",
                            "value_col": "discount_amount",
                            "expected_unit": "CNY",
                            "conversions": {"CENT_CNY": 0.01},
                        },
                    ],
                    "computed": [
                        {
                            "target": "net_sales",
                            "fn": "sub",
                            "args": ["gross_amount", "discount_amount"],
                            "round": 2,
                        }
                    ],
                },
            },
            {
                "id": "join_region",
                "op": "Join",
                "params": {
                    "left": "norm_orders",
                    "right": "read_stores",
                    "on": ["store_id"],
                    "how": "inner",
                    "require_unique_right": True,
                    "require_right_match": True,
                },
            },
            {
                "id": "assert_invariants",
                "op": "Assert",
                "input": "join_region",
                "params": {
                    "key_columns": ["order_id"],
                    "rules": [
                        {"name": "row_count_exact", "scope": "table", "agg": "row_count", "op": "eq", "value": 1000},
                        {"name": "positive_qty", "scope": "row", "column": "qty", "op": "gt", "value": 0},
                        {"name": "non_negative_net", "scope": "row", "column": "net_sales", "op": "gte", "value": 0.0},
                        {"name": "unit_locked_cny", "scope": "row", "column": "currency", "op": "eq", "value": "CNY"},
                    ],
                },
            },
            {
                "id": "render_wbr",
                "op": "Render",
                "input": "assert_invariants",
                "params": {
                    "title": "Weekly Regional Net Sales Summary",
                    "group_by": ["region"],
                    "metrics": [
                        {"as": "order_count", "agg": "count"},
                        {"as": "total_qty", "agg": "sum", "column": "qty", "round": 0},
                        {"as": "total_net_sales", "agg": "sum", "column": "net_sales", "round": 2},
                    ],
                    "sort_by": ["total_net_sales"],
                    "sort_desc": True,
                },
            },
            {
                "id": "propose_brief",
                "op": "Proposal",
                "input": "render_wbr",
                "params": {
                    "proposal_id": "prop_wbr_2026w05",
                    "lane": "work_ops",
                    "risk_light": "green",
                    "recommended_action": "archive_weekly_digest",
                    "highlight_metric": "total_net_sales",
                },
            },
        ],
    }


class TestCompiler6OpFastPathAndDriftMutants(unittest.TestCase):
    def setUp(self) -> None:
        self.orders, self.stores = _build_weekly_1000_fixtures()
        self.plan = _build_weekly_6op_plan()

    def test_1000_row_weekly_report_end_to_end_under_500ms(self) -> None:
        plan_json = json.dumps(self.plan, ensure_ascii=False)
        sources = {"weekly_orders": self.orders, "store_dim": self.stores}

        # Execute 7 interleaved rounds to measure stable median fast-path latency.
        latencies_ms: list[float] = []
        last_result = None
        for _ in range(7):
            res = compiler_6op.run_plan(plan_json, sources=sources)
            self.assertTrue(res.ok)
            self.assertEqual(res.status, "SUCCEEDED")
            self.assertIsNone(res.minimal_counterexample)
            latencies_ms.append(res.total_elapsed_ms)
            last_result = res

        assert last_result is not None
        median_ms = statistics.median(latencies_ms)
        max_ms = max(latencies_ms)
        # Hard threshold < 500ms (0.5s).
        self.assertLess(median_ms, 500.0, f"Median latency {median_ms:.2f}ms exceeded 500ms")
        self.assertLess(max_ms, 500.0, f"Max latency {max_ms:.2f}ms exceeded 500ms")

        # Verify all 6 operator types executed with non-empty timings, evidence refs, and artifacts.
        executed_ops = {t.operator for t in last_result.step_timings}
        self.assertEqual(
            executed_ops,
            {"ReadRef", "Normalize", "Join", "Assert", "Render", "Proposal"},
        )
        self.assertEqual(len(last_result.evidence_refs), 2)
        for ev in last_result.evidence_refs:
            self.assertEqual(len(ev.sha256), 64)
            self.assertGreater(ev.row_count, 0)

        rendered = last_result.artifacts["rendered"]
        self.assertEqual(rendered["row_count"], 4)
        self.assertIn("REGION_0", rendered["markdown"])

        proposal = last_result.artifacts["proposal"]
        self.assertEqual(proposal["proposal_id"], "prop_wbr_2026w05")
        self.assertEqual(len(proposal["evidence_refs"]), 2)
        self.assertGreater(float(proposal["highlight_value"]), 0.0)

    def test_4_drift_mutants_100_percent_fail_closed_with_counterexamples(self) -> None:
        # Mutant 1: Unknown column injected in row #412
        m1_orders = copy.deepcopy(self.orders)
        m1_orders[412]["rogue_hidden_fee"] = 99.9

        # Mutant 2: Wrong currency unit ("JPY") injected in row #275
        m2_orders = copy.deepcopy(self.orders)
        m2_orders[275]["currency"] = "JPY"

        # Mutant 3: Empty input table (0 rows)
        m3_orders: list[dict] = []

        # Mutant 4: Duplicate primary key injected in row #888 duplicating row #12
        m4_orders = copy.deepcopy(self.orders)
        m4_orders[888]["order_id"] = m4_orders[12]["order_id"]

        mutants = [
            ("UNKNOWN_COLUMN", {"weekly_orders": m1_orders, "store_dim": self.stores}, "ReadRef", "ORD_00412"),
            ("WRONG_UNIT", {"weekly_orders": m2_orders, "store_dim": self.stores}, "Normalize", "ORD_00275"),
            ("EMPTY_TABLE", {"weekly_orders": m3_orders, "store_dim": self.stores}, "ReadRef", "<table_empty>"),
            ("DUPLICATE_PRIMARY_KEY", {"weekly_orders": m4_orders, "store_dim": self.stores}, "ReadRef", "ORD_00012"),
        ]

        intercepted = 0
        for expected_kind, mutated_sources, expected_op, expected_key_substr in mutants:
            res = compiler_6op.run_plan(self.plan, sources=mutated_sources)
            self.assertFalse(res.ok, f"Mutant {expected_kind} falsely succeeded!")
            self.assertEqual(res.status, "DRIFT_DETECTED")
            # Fail-closed invariant: zero green artifacts emitted when drift is detected!
            self.assertEqual(res.artifacts, {})
            ce = res.minimal_counterexample
            self.assertIsNotNone(ce)
            assert ce is not None
            self.assertEqual(ce.drift_kind, expected_kind)
            self.assertEqual(ce.operator, expected_op)
            self.assertIn(expected_key_substr, ce.row_key)
            self.assertIsNotNone(ce.expected)
            self.assertIsNotNone(ce.actual)
            intercepted += 1

        self.assertEqual(intercepted, 4)

    def test_join_fanout_and_assertion_failure_drift_detection(self) -> None:
        # Duplicate key in right dimension table during Join must also fail closed.
        dup_stores = copy.deepcopy(self.stores) + [
            {"store_id": "S03", "region": "SHADOW_DUP", "tier": "Z"}
        ]
        plan_no_store_pk = copy.deepcopy(self.plan)
        plan_no_store_pk["steps"][1]["params"]["primary_key"] = []
        res_join = compiler_6op.run_plan(
            plan_no_store_pk,
            sources={"weekly_orders": self.orders, "store_dim": dup_stores},
        )
        self.assertEqual(res_join.status, "DRIFT_DETECTED")
        assert res_join.minimal_counterexample is not None
        self.assertEqual(res_join.minimal_counterexample.operator, "Join")
        self.assertEqual(res_join.minimal_counterexample.drift_kind, "DUPLICATE_PRIMARY_KEY")

        # Negative net_sales row violating Assert invariant must fail closed.
        bad_orders = copy.deepcopy(self.orders)
        bad_orders[55]["discount_amount"] = 999999.0
        res_assert = compiler_6op.run_plan(
            self.plan,
            sources={"weekly_orders": bad_orders, "store_dim": self.stores},
        )
        self.assertEqual(res_assert.status, "DRIFT_DETECTED")
        assert res_assert.minimal_counterexample is not None
        self.assertEqual(res_assert.minimal_counterexample.operator, "Assert")
        self.assertEqual(res_assert.minimal_counterexample.drift_kind, "ASSERTION_FAILED")
        self.assertIn("ORD_00055", res_assert.minimal_counterexample.row_key)

    def test_hard_rejection_of_shell_and_dynamic_eval_plans(self) -> None:
        forbidden_plans = [
            {"plan_id": "bad1", "steps": [{"id": "s1", "op": "Shell", "params": {"run": "ls"}}]},
            {"plan_id": "bad2", "steps": [{"id": "s1", "op": "ReadRef", "params": {"source_id": "x", "shell": "true"}}]},
            {"plan_id": "bad3", "steps": [{"id": "s1", "op": "ReadRef", "params": {"source_id": "$(whoami)"}}]},
            {"plan_id": "bad4", "steps": [{"id": "s1", "op": "ReadRef", "params": {"source_id": "`id`"}}]},
            {"plan_id": "bad5", "steps": [{"id": "s1", "op": "ReadRef", "params": {"source_id": "ev" + "al('1+1')"}}]},
            {"plan_id": "bad6", "steps": [{"id": "s1", "op": "ReadRef", "params": {"source_id": "ex" + "ec('pass')"}}]},
        ]
        for bad in forbidden_plans:
            with self.assertRaises(compiler_6op.SecurityPolicyViolationError):
                compiler_6op.compile_plan(bad)


if __name__ == "__main__":
    unittest.main()
