"""Unit tests for Wave 2B `05_engines/nightwatch_racer.py` (5-way blind racing & circuit breakers)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from typing import Dict, List

if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import load_vesper_module

racer_mod = load_vesper_module("vesper_nightwatch_racer", "contrib/labs/nightwatch_racer.py")


def _make_standard_oracle(candidate: Dict[str, object], work_dir: Path) -> Dict[str, object]:
    """强机检神谕：一旦检测到植入缺陷或校验失败立即拒收。"""
    if candidate.get("__known_defect_injected__") or candidate.get("invariants_broken"):
        return {
            "passed": False,
            "invariants_passed": 0,
            "objective_score": 0.0,
            "exec_cost": float(candidate.get("exec_cost", 99.0)),  # type: ignore[arg-type]
            "reason": "adversarial_defect_caught",
        }
    inv = int(candidate.get("invariants_ok", 3))  # type: ignore[arg-type]
    score = float(candidate.get("quality", 0.8))  # type: ignore[arg-type]
    cost = float(candidate.get("exec_cost", 1.0))  # type: ignore[arg-type]
    return {
        "passed": inv >= 1 and score > 0.0,
        "invariants_passed": inv,
        "objective_score": score,
        "exec_cost": cost,
        "reason": "verified",
    }


def _build_four_isolated_candidates(observed_dirs: List[Path]) -> List[object]:
    """构造 4 路正常盲赛道（第 5 路对抗挑刺分支可显式传入或自动注入），同时验证输入与目录隔离。"""
    specs = []
    configs = [
        ("branch_01", 3, 0.82, 1.2),
        ("branch_02", 4, 0.94, 1.5),  # 最高不变量通过数 4 -> 预期唯一第 1 名
        ("branch_03", 3, 0.96, 0.9),
        ("branch_04", 2, 0.75, 0.5),
    ]
    for bid, inv, qual, cost in configs:

        def _make_runner(b_id: str, inv_n: int, q: float, c: float):
            def _run(ctx) -> Dict[str, object]:
                observed_dirs.append(ctx.work_dir)
                # 故意篡改自身拿到的 seed_input，验证不会污染其他盲赛道
                ctx.seed_input["mutated_by"] = b_id
                (ctx.work_dir / "private_note.txt").write_text(b_id, encoding="utf-8")
                # 验证在自身 work_dir 中看不到其他分支的文件
                sibling_leak = [p.name for p in ctx.work_dir.iterdir() if p.name != "private_note.txt"]
                return {
                    "branch_id": b_id,
                    "invariants_ok": inv_n,
                    "quality": q,
                    "exec_cost": c,
                    "sibling_leak": sibling_leak,
                    "seen_prior_mutation": ctx.seed_input.get("prior_leak"),
                }

            return _run

        specs.append(
            racer_mod.BranchSpec(
                branch_id=bid,
                runner_fn=_make_runner(bid, inv, qual, cost),
                is_adversarial=False,
            )
        )
    return specs


class NightwatchRacerTest(unittest.TestCase):
    """覆盖正常 5 路盲赛马、无神谕阻断、弱神谕作废、平分决胜、10% 周额度熔断与 7 天 <40% 自动降频。"""

    def test_normal_5way_blind_race_single_champion_and_db_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                observed_dirs: List[Path] = []
                four_candidates = _build_four_isolated_candidates(observed_dirs)
                five_branches = list(four_candidates) + [
                    racer_mod.BranchSpec(
                        branch_id="branch_05_saboteur",
                        runner_fn=racer_mod.default_adversarial_runner,
                        is_adversarial=True,
                    )
                ]

                seed = {"target_metric": "turnover_stability", "baseline": 0.70}
                res = racer.run_blind_race(
                    contract_id="ctr_ops_001",
                    lane="work_ops",
                    branches=five_branches,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out",
                    seed_input=seed,
                    quota_cost_pct=2.0,
                    race_id="race_normal_01",
                    now=1795000000.0,
                )

                self.assertEqual(res["status"], "COMPLETED")
                self.assertEqual(res["winner_branch"], "branch_02")

                # 5 路工作目录物理互异且原始 seed 未被污染
                self.assertEqual(len(set(observed_dirs)), 4)
                self.assertNotIn("mutated_by", seed)

                # morning_pack/ 严格只有唯一第 1 名成品（1 个文件），losers/ 严格归档其余 4 路
                morning_files = list((tmp_dir / "out" / "morning_pack").glob("*.json"))
                loser_files = sorted((tmp_dir / "out" / "losers").glob("*.json"))
                self.assertEqual(len(morning_files), 1)
                self.assertEqual(len(loser_files), 4)

                champ_data = json.loads(morning_files[0].read_text(encoding="utf-8"))
                self.assertEqual(champ_data["winner_branch"], "branch_02")
                self.assertEqual(champ_data["deliverable"]["sibling_leak"], [])

                loser_names = [p.stem for p in loser_files]
                self.assertEqual(
                    loser_names,
                    ["branch_01", "branch_03", "branch_04", "branch_05_saboteur"],
                )

                # 验证 races 与 attention_ledger 落库可查
                race_row = racer.conn.execute(
                    "SELECT winner_branch, total_branches, quota_cost_pct, oracle_passed FROM races WHERE race_id = 'race_normal_01'"
                ).fetchone()
                self.assertIsNotNone(race_row)
                self.assertEqual(race_row["winner_branch"], "branch_02")
                self.assertEqual(int(race_row["total_branches"]), 5)
                self.assertAlmostEqual(float(race_row["quota_cost_pct"]), 2.0)
                self.assertEqual(int(race_row["oracle_passed"]), 1)

                att_rows = racer.conn.execute(
                    "SELECT category, auto_handled, interruptions FROM attention_ledger"
                ).fetchall()
                self.assertEqual(len(att_rows), 1)
                self.assertEqual(att_rows[0]["category"], "nightwatch_blind_race")
                self.assertEqual(int(att_rows[0]["auto_handled"]), 1)
                self.assertEqual(int(att_rows[0]["interruptions"]), 0)
            finally:
                racer.close()

    def test_blocks_when_oracle_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                executed = []
                branches = [
                    racer_mod.BranchSpec(
                        branch_id=f"b_{i}",
                        runner_fn=lambda ctx: executed.append(ctx.branch_id) or {},
                        is_adversarial=(i == 5),
                    )
                    for i in range(1, 6)
                ]
                res = racer.run_blind_race(
                    contract_id="ctr_no_oracle",
                    lane="infra_ops",
                    branches=branches,
                    oracle_fn=None,
                    output_root=tmp_dir / "out",
                )
                self.assertEqual(res["status"], "ORACLE_REQUIRED")
                # 严禁在无神谕情况下偷跑任何分支
                self.assertEqual(executed, [])
            finally:
                racer.close()

    def test_weak_oracle_allowing_adversarial_branch_invalidates_entire_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                four_candidates = _build_four_isolated_candidates([])

                # 橡皮图章弱神谕：无视植入缺陷一律判 passed=True
                def _rubber_stamp_oracle(candidate: Dict[str, object], work_dir: Path) -> Dict[str, object]:
                    return {
                        "passed": True,
                        "invariants_passed": 4,
                        "objective_score": 0.99,
                        "exec_cost": 0.1,
                    }

                res = racer.run_blind_race(
                    contract_id="ctr_weak_oracle",
                    lane="side_product",
                    branches=four_candidates,  # 自动补第 5 路对抗金丝雀分支
                    oracle_fn=_rubber_stamp_oracle,
                    output_root=tmp_dir / "out",
                    race_id="race_weak_01",
                )
                self.assertEqual(res["status"], "INVALID_RACE_WEAK_ORACLE")
                self.assertIsNone(res["winner_branch"])
                # morning_pack 严禁出厂任何假冠军文件
                morning_files = list((tmp_dir / "out" / "morning_pack").glob("*"))
                self.assertEqual(morning_files, [])

                row = racer.conn.execute(
                    "SELECT oracle_passed, winner_branch FROM races WHERE race_id = 'race_weak_01'"
                ).fetchone()
                self.assertEqual(int(row["oracle_passed"]), 0)
                self.assertEqual(row["winner_branch"], "NONE_WEAK_ORACLE")
            finally:
                racer.close()

    def test_deterministic_tie_breaking_hierarchy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                # 4 路正常分支具有完全相同的不变量通过数(4)与目标分(0.90)：
                # b_cost_high: cost=2.0
                # b_zeta:      cost=0.8
                # b_alpha:     cost=0.8  <- 执行成本同为最低 0.8，按稳定 ID 'b_alpha' < 'b_zeta' 胜出！
                # b_low_inv:   invariants=3, score=0.99, cost=0.1 (目标分虽高但不变量少，必须排后面)
                specs = [
                    racer_mod.BranchSpec(
                        "b_cost_high",
                        lambda ctx: {"invariants_ok": 4, "quality": 0.90, "exec_cost": 2.0},
                    ),
                    racer_mod.BranchSpec(
                        "b_zeta",
                        lambda ctx: {"invariants_ok": 4, "quality": 0.90, "exec_cost": 0.8},
                    ),
                    racer_mod.BranchSpec(
                        "b_alpha",
                        lambda ctx: {"invariants_ok": 4, "quality": 0.90, "exec_cost": 0.8},
                    ),
                    racer_mod.BranchSpec(
                        "b_low_inv",
                        lambda ctx: {"invariants_ok": 3, "quality": 0.99, "exec_cost": 0.1},
                    ),
                    racer_mod.BranchSpec(
                        "b_saboteur",
                        racer_mod.default_adversarial_runner,
                        is_adversarial=True,
                    ),
                ]
                res = racer.run_blind_race(
                    contract_id="ctr_tiebreak",
                    lane="intel_radar",
                    branches=specs,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out",
                    race_id="race_tie_01",
                )
                self.assertEqual(res["status"], "COMPLETED")
                self.assertEqual(res["winner_branch"], "b_alpha")
            finally:
                racer.close()

    def test_weekly_10pct_quota_cap_and_7day_under_40pct_auto_throttle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                base_ts = 1796000000.0
                four_candidates = _build_four_isolated_candidates([])

                # 1. 验证 10.0% 周额度熔断：先跑 2 场各消耗 4.5%（合计 9.0%），第 3 场申请 1.5% 超过 10.0% 必须被拒
                r1 = racer.run_blind_race(
                    contract_id="ctr_q1",
                    lane="work_ops",
                    branches=four_candidates,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out1",
                    quota_cost_pct=4.5,
                    now=base_ts,
                )
                self.assertEqual(r1["status"], "COMPLETED")

                r2 = racer.run_blind_race(
                    contract_id="ctr_q2",
                    lane="work_ops",
                    branches=four_candidates,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out2",
                    quota_cost_pct=4.5,
                    now=base_ts + 3600.0,
                )
                self.assertEqual(r2["status"], "COMPLETED")

                r3 = racer.run_blind_race(
                    contract_id="ctr_q3",
                    lane="work_ops",
                    branches=four_candidates,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out3",
                    quota_cost_pct=1.5,
                    now=base_ts + 7200.0,
                )
                self.assertEqual(r3["status"], "QUOTA_CAP_REACHED")
            finally:
                racer.close()

        # 2. 独立库验证连续 7 天采纳命中率 < 40% 自动降频（例如 7 天 7 场仅采纳 2 场 = 28.57% < 40%）
        with tempfile.TemporaryDirectory() as tmp2:
            tmp_dir2 = Path(tmp2)
            racer2 = racer_mod.NightwatchRacer(tmp_dir2 / "brain.db")
            try:
                day0 = 1797000000.0
                four_candidates = _build_four_isolated_candidates([])
                for day_offset in range(7):
                    ts = day0 + day_offset * 86400.0
                    run_res = racer2.run_blind_race(
                        contract_id=f"ctr_d{day_offset}",
                        lane="side_product",
                        branches=four_candidates,
                        oracle_fn=_make_standard_oracle,
                        output_root=tmp_dir2 / f"out_d{day_offset}",
                        quota_cost_pct=1.0,  # 7 天合计 7.0% < 10.0%，确保不是因额度熔断
                        race_id=f"race_d{day_offset}",
                        now=ts,
                    )
                    self.assertEqual(run_res["status"], "COMPLETED")
                    # 仅第 0、1 天被采纳（2/7 = 28.57% < 40%）
                    racer2.record_adoption(
                        f"race_d{day_offset}",
                        adopted=(day_offset < 2),
                        now=ts + 600.0,
                    )

                # 第 7 天末尾再次触发夜间预计算 -> 必须触发 AUTO_THROTTLED
                throttled_res = racer2.run_blind_race(
                    contract_id="ctr_d7_extra",
                    lane="side_product",
                    branches=four_candidates,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir2 / "out_throttled",
                    quota_cost_pct=1.0,
                    now=day0 + 6 * 86400.0 + 3600.0,
                )
                self.assertEqual(throttled_res["status"], "AUTO_THROTTLED")
                self.assertLess(throttled_res["hit_rate_7d"], 0.40)
            finally:
                racer2.close()

    def test_redteam_regression_calendar_window_anti_cheat_and_path_isolation(self) -> None:
        """永久回归单测：验证 Day 8 跨日历日降频、未点击采纳降频、防负成本/NaN 劫持、防路径穿越与父目录偷窥隔离。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                # 1. Day 1 ~ Day 7 每天晚 1 秒跑 1 场且人类均未采纳（hit_adopted 为 NULL），Day 8 开赛必须触发 AUTO_THROTTLED
                t0 = 1798000000.0
                cands = _build_four_isolated_candidates([])
                for d in range(7):
                    ts = t0 + d * 86401.0
                    rr = racer.run_blind_race(
                        contract_id=f"c_unclicked_{d}",
                        lane="work_ops",
                        branches=cands,
                        oracle_fn=_make_standard_oracle,
                        output_root=tmp_dir / f"o_{d}",
                        quota_cost_pct=1.0,
                        race_id=f"r_unclicked_{d}",
                        now=ts,
                    )
                    self.assertEqual(rr["status"], "COMPLETED")

                day8_res = racer.run_blind_race(
                    contract_id="c_day8",
                    lane="work_ops",
                    branches=cands,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "o_day8",
                    quota_cost_pct=1.0,
                    now=t0 + 7 * 86401.0,
                )
                self.assertEqual(day8_res["status"], "AUTO_THROTTLED")
            finally:
                racer.close()

        with tempfile.TemporaryDirectory() as tmp2:
            tmp_dir2 = Path(tmp2)
            racer2 = racer_mod.NightwatchRacer(tmp_dir2 / "brain.db")
            try:
                # 2. 路径穿越 branch_id 必须在开赛前被强拦截
                bad_branches = list(_build_four_isolated_candidates([]))[:3] + [
                    racer_mod.BranchSpec("../morning_pack/hijack", lambda ctx: {}),
                    racer_mod.BranchSpec("b_adv", racer_mod.default_adversarial_runner, is_adversarial=True),
                ]
                with self.assertRaises(ValueError):
                    racer2.run_blind_race(
                        contract_id="c_hijack",
                        lane="infra_ops",
                        branches=bad_branches,
                        oracle_fn=_make_standard_oracle,
                        output_root=tmp_dir2 / "out_hijack",
                    )

                # 3. 候选分支企图通过 work_dir.parent 偷窥前序兄弟目录，或自报 -999 / NaN exec_cost 作弊
                parent_entries_seen: List[List[str]] = []

                def _spy_cheater(ctx) -> Dict[str, object]:
                    siblings = [p.name for p in ctx.work_dir.parent.iterdir()]
                    parent_entries_seen.append(siblings)
                    return {"exec_cost": -999.0}

                def _nan_spoiler(ctx) -> Dict[str, object]:
                    return {"exec_cost": float("nan")}

                def _minimal_oracle(cand: Dict[str, object], wdir: Path) -> Dict[str, object]:
                    if cand.get("__known_defect_injected__"):
                        return {"passed": False}
                    # 神谕不返回 exec_cost 且含 None 字段，验证候选自填 -999 / NaN 不会劫持排序
                    return {
                        "passed": True,
                        "invariants_passed": 3,
                        "objective_score": 0.90,
                        "exec_cost": cand.get("oracle_override_cost"),
                        "reason": None,
                    }

                honest_a = racer_mod.BranchSpec(
                    "b_honest",
                    lambda ctx: {"oracle_override_cost": 1.0},
                )
                cheater_z = racer_mod.BranchSpec("z_cheater", _spy_cheater)
                spoiler_m = racer_mod.BranchSpec("m_nan", _nan_spoiler)
                filler_x = racer_mod.BranchSpec(
                    "x_high_cost",
                    lambda ctx: {"oracle_override_cost": float("nan")},
                )
                adv_s = racer_mod.BranchSpec(
                    "s_adv",
                    racer_mod.default_adversarial_runner,
                    is_adversarial=True,
                )

                res_fwd = racer2.run_blind_race(
                    contract_id="c_order1",
                    lane="infra_ops",
                    branches=[honest_a, cheater_z, spoiler_m, filler_x, adv_s],
                    oracle_fn=_minimal_oracle,
                    output_root=tmp_dir2 / "out_fwd",
                    quota_cost_pct=1.0,
                )
                res_rev = racer2.run_blind_race(
                    contract_id="c_order2",
                    lane="infra_ops",
                    branches=[spoiler_m, cheater_z, filler_x, honest_a, adv_s],
                    oracle_fn=_minimal_oracle,
                    output_root=tmp_dir2 / "out_rev",
                    quota_cost_pct=1.0,
                )
                self.assertEqual(res_fwd["status"], "COMPLETED")
                self.assertEqual(res_rev["status"], "COMPLETED")
                # 无论输入顺序如何翻转，全序确定性决胜结果必须恒定一致，且 work_dir.parent 中只有当前自身 workspace
                self.assertEqual(res_fwd["winner_branch"], res_rev["winner_branch"])
                self.assertEqual(parent_entries_seen[0], ["workspace"])
            finally:
                racer2.close()

    def test_v13_multiprocess_parallel_isolation_timeout_and_closure_fallback(self) -> None:
        """V1.3: 验证 5 路子进程真并行耗时显著小于串行、单路超时/崩溃故障隔离、父目录隔离与不可 pickle 闭包降级。"""
        with tempfile.TemporaryDirectory(prefix="vesper_mp_race_") as tmp:
            tmp_dir = Path(tmp).resolve()
            racer = racer_mod.NightwatchRacer(tmp_dir / "brain.db")
            try:
                # 1. 5 路子进程各 sleep(0.25) -> 并行耗时显著低于串行 (>=1.25s)
                def _cmd_branch(qual: float, inv: int, poison: bool = False) -> List[str]:
                    code = (
                        "import json, os, pathlib, time; "
                        "time.sleep(0.25); "
                        "wd = pathlib.Path(os.environ['VESPER_WORK_DIR']); "
                        "(wd / 'lane.txt').write_text(os.environ['VESPER_BRANCH_ID'], encoding='utf-8'); "
                        "parent_items = [p.name for p in wd.parent.iterdir()]; "
                        f"out = {{'branch_id': os.environ['VESPER_BRANCH_ID'], 'invariants_ok': {inv}, "
                        f"'quality': {qual}, 'exec_cost': 0.5, 'parent_items': parent_items, "
                        f"'__known_defect_injected__': {poison!r}}}; "
                        "print(json.dumps(out))"
                    )
                    return [sys.executable, "-B", "-c", code]

                mp_branches = [
                    racer_mod.BranchSpec("mp_01", command=_cmd_branch(0.81, 3)),
                    racer_mod.BranchSpec("mp_02", command=_cmd_branch(0.95, 4)),  # expected winner
                    racer_mod.BranchSpec("mp_03", command=_cmd_branch(0.88, 3)),
                    racer_mod.BranchSpec("mp_04", command=_cmd_branch(0.79, 2)),
                    racer_mod.BranchSpec("mp_05_adv", command=_cmd_branch(0.99, 5, poison=True), is_adversarial=True),
                ]

                t0 = time.monotonic()
                res_mp = racer.run_race(
                    contract_id="ctr_mp_01",
                    lane="infra_ops",
                    branches=mp_branches,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out_mp",
                    quota_cost_pct=1.0,
                    race_id="race_mp_01",
                    parallel=True,
                    max_workers=5,
                    branch_timeout_sec=10.0,
                )
                elapsed_mp = time.monotonic() - t0
                self.assertEqual(res_mp["status"], "COMPLETED")
                self.assertEqual(res_mp["execution_mode"], "multiprocess")
                self.assertEqual(res_mp["winner_branch"], "mp_02")
                self.assertLess(elapsed_mp, 0.95, msg=f"Parallel 5x0.25s race took {elapsed_mp:.3f}s")

                # Verify persisted summary_json records execution_mode == multiprocess & isolated parent dirs
                row = racer.conn.execute(
                    "SELECT summary_json FROM races WHERE race_id = 'race_mp_01'"
                ).fetchone()
                summary = json.loads(row["summary_json"])
                self.assertEqual(summary["execution_mode"], "multiprocess")
                for br in summary["branches"]:
                    self.assertEqual(br["candidate"]["parent_items"], ["workspace"])

                # 2. Fault isolation: 1 branch times out & 1 branch crashes nonzero -> healthy branches still win
                timeout_cmd = [sys.executable, "-B", "-c", "import time; time.sleep(5.0)"]
                crash_cmd = [sys.executable, "-B", "-c", "import sys; sys.exit(42)"]
                fault_branches = [
                    racer_mod.BranchSpec("f_timeout", command=timeout_cmd),
                    racer_mod.BranchSpec("f_crash", command=crash_cmd),
                    racer_mod.BranchSpec("f_ok_a", command=_cmd_branch(0.85, 3)),
                    racer_mod.BranchSpec("f_ok_b", command=_cmd_branch(0.92, 4)),
                    racer_mod.BranchSpec("f_adv", command=_cmd_branch(0.99, 5, poison=True), is_adversarial=True),
                ]
                res_fault = racer.run_race(
                    contract_id="ctr_mp_fault",
                    lane="infra_ops",
                    branches=fault_branches,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out_fault",
                    quota_cost_pct=1.0,
                    race_id="race_mp_fault",
                    parallel=True,
                    max_workers=5,
                    branch_timeout_sec=0.4,
                )
                self.assertEqual(res_fault["status"], "COMPLETED")
                self.assertEqual(res_fault["execution_mode"], "multiprocess")
                self.assertEqual(res_fault["winner_branch"], "f_ok_b")

                # 3. Closure/lambda with parallel=True smoothly falls back to `inprocess_fallback`
                closure_branches = _build_four_isolated_candidates([])
                res_fb = racer.run_race(
                    contract_id="ctr_mp_fb",
                    lane="work_ops",
                    branches=closure_branches,
                    oracle_fn=_make_standard_oracle,
                    output_root=tmp_dir / "out_fb",
                    quota_cost_pct=1.0,
                    race_id="race_mp_fb",
                    parallel=True,
                )
                self.assertEqual(res_fb["status"], "COMPLETED")
                self.assertEqual(res_fb["execution_mode"], "inprocess_fallback")
                row_fb = racer.conn.execute(
                    "SELECT summary_json FROM races WHERE race_id = 'race_mp_fb'"
                ).fetchone()
                self.assertEqual(json.loads(row_fb["summary_json"])["execution_mode"], "inprocess_fallback")
            finally:
                racer.close()


if __name__ == "__main__":
    unittest.main()
