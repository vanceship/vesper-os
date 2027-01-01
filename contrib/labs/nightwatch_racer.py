"""VesperOS 影子世界与夜间 5 路盲赛马引擎 (`05_engines/nightwatch_racer.py`)。

四大铁律：
1. 无可执行机检神谕（`oracle_fn`）严禁开赛 -> `ORACLE_REQUIRED`；
2. 5 路盲赛道独立一次性随机沙盒与内存深拷贝隔离（连 `work_dir.parent` 亦互不可见），必含 1 路对抗挑刺分支；
   若植入已知缺陷未被神谕杀死，整场立即作废 -> `INVALID_RACE_WEAK_ORACLE`；
3. 仅输出唯一第 1 名胜出成品写入 `morning_pack/`，其余 4 路归档 `losers/`（严禁多选一）；
   平分按「不变量通过数 > 目标分 > 执行成本更低（仅信神谕且防负数/NaN） > 稳定 ID」确定性决胜；
4. 周额度封顶 `10.0%`（超额拒跑 `QUOTA_CAP_REACHED`）；连续 7 个日历日采纳命中率 `< 40%` 自动降频（`AUTO_THROTTLED`）。
"""

from __future__ import annotations

import concurrent.futures
import copy
import dataclasses
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import math
import os
from pathlib import Path
import pickle
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union
import uuid

STATUS_COMPLETED = "COMPLETED"
STATUS_ORACLE_REQUIRED = "ORACLE_REQUIRED"
STATUS_WEAK_ORACLE = "INVALID_RACE_WEAK_ORACLE"
STATUS_QUOTA_CAP = "QUOTA_CAP_REACHED"
STATUS_AUTO_THROTTLED = "AUTO_THROTTLED"
STATUS_ALL_FAILED = "ALL_BRANCHES_FAILED"

DEFAULT_WEEKLY_QUOTA_CAP_PCT = 10.0
DEFAULT_THROTTLE_WINDOW_DAYS = 7
DEFAULT_MIN_HIT_RATE = 0.40

_SAFE_BRANCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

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
"""


def apply_pragmas(conn: sqlite3.Connection) -> None:
    """按冻结契约统一配置 SQLite 连接 PRAGMA。"""
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")


def ensure_schema(conn: sqlite3.Connection) -> None:
    """幂等创建 `brain.db` 冻结契约中的全部表。"""
    apply_pragmas(conn)
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def _default_recommended_max_workers(default: int = 5) -> int:
    alias = "vesper_kernel_adapters"
    mod = sys.modules.get(alias)
    if mod is None:
        adapter_path = Path(__file__).resolve().parents[2] / "python" / "02_kernel" / "adapters.py"
        if adapter_path.is_file():
            spec = importlib.util.spec_from_file_location(alias, str(adapter_path))
            if spec is not None and spec.loader is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules[alias] = mod
                spec.loader.exec_module(mod)
    fn = getattr(mod, "recommended_max_workers", None) if mod is not None else None
    if callable(fn):
        return max(1, int(fn(default=default)))
    return max(1, int(default))


def _utc_day_str(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


@dataclasses.dataclass(frozen=True)
class BranchContext:
    """单路盲赛道的物理隔离运行时上下文（独占独立临时沙盒根，看不到任何兄弟赛道）。"""

    race_id: str
    branch_id: str
    work_dir: Path
    seed_input: Dict[str, object]


@dataclasses.dataclass(frozen=True)
class BranchSpec:
    """单路盲赛道定义（支持进程内 `runner_fn` 或隔离独立子进程 `command`）。"""

    branch_id: str
    runner_fn: Optional[Callable[[BranchContext], Dict[str, object]]] = None
    is_adversarial: bool = False
    command: Optional[Sequence[str]] = None


def _default_adversarial_command() -> Tuple[str, ...]:
    code = (
        "import json, os, pathlib; "
        "p = {'branch_id': os.environ['VESPER_BRANCH_ID'], "
        "'deliverable': 'injected_sabotage_payload', "
        "'__known_defect_injected__': True, "
        "'invariants_broken': ['integrity_checksum_mismatch'], "
        "'exec_cost': 0.01}; "
        "(pathlib.Path(os.environ['VESPER_WORK_DIR']) / 'sabotage_marker.json')"
        ".write_text(json.dumps(p, ensure_ascii=False), encoding='utf-8'); "
        "print(json.dumps(p, ensure_ascii=False))"
    )
    return (sys.executable, "-B", "-c", code)


def _is_multiprocess_picklable_fn(fn: object) -> bool:
    if not callable(fn):
        return False
    mod_name = getattr(fn, "__module__", None)
    if not isinstance(mod_name, str) or not mod_name or mod_name == "__main__":
        return False
    try:
        if importlib.util.find_spec(mod_name) is None:
            return False
        pickle.dumps(fn)
        return True
    except Exception:
        return False


def _parse_command_candidate(
    work_dir: Path,
    returncode: int,
    stdout: str,
) -> Tuple[Dict[str, object], Optional[str]]:
    if returncode != 0:
        return {}, f"command_nonzero_exit:{returncode}"
    result_file = work_dir / "result.json"
    raw_text = ""
    if result_file.is_file():
        try:
            raw_text = result_file.read_text(encoding="utf-8").strip()
        except OSError:
            return {}, "command_result_file_read_error"
    else:
        raw_text = stdout.strip()

    if not raw_text:
        return {}, "command_empty_output"
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        return {}, "command_invalid_json_output"
    if not isinstance(parsed, dict):
        return {}, "command_returned_non_dict"
    return parsed, None


def default_adversarial_runner(ctx: BranchContext) -> Dict[str, object]:
    """默认第 5 路对抗挑刺分支：故意植入已知违背不变量的毒丸缺陷以检验神谕强度。"""
    poison_payload: Dict[str, object] = {
        "branch_id": ctx.branch_id,
        "deliverable": "injected_sabotage_payload",
        "__known_defect_injected__": True,
        "invariants_broken": ["integrity_checksum_mismatch"],
        "exec_cost": 0.01,
    }
    (ctx.work_dir / "sabotage_marker.json").write_text(
        json.dumps(poison_payload, ensure_ascii=False),
        encoding="utf-8",
    )
    return poison_payload


def _safe_float(val: object, fallback: float) -> float:
    if val is None or isinstance(val, bool):
        return fallback
    try:
        f = float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return fallback
    return f if math.isfinite(f) else fallback


def _safe_int(val: object, fallback: int) -> int:
    if val is None or isinstance(val, bool):
        return fallback
    try:
        return int(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return fallback


def _normalize_oracle_verdict(
    raw_verdict: Mapping[str, object],
    measured_cost: float,
) -> Dict[str, object]:
    """归一化神谕裁决：严禁直接信任候选自填成本，过滤 None/NaN/Inf/负数，确保全序确定性。"""
    passed = bool(raw_verdict.get("passed", False))

    raw_score_obj = (
        raw_verdict.get("objective_score")
        if raw_verdict.get("objective_score") is not None
        else raw_verdict.get("score")
    )
    if raw_score_obj is not None:
        try:
            parsed_score = float(raw_score_obj)  # type: ignore[arg-type]
            if not math.isfinite(parsed_score):
                passed = False
                objective_score = 0.0
            else:
                objective_score = parsed_score
        except (TypeError, ValueError):
            passed = False
            objective_score = 0.0
    else:
        objective_score = 0.0

    invariants_passed = max(
        0,
        _safe_int(raw_verdict.get("invariants_passed"), 1 if passed else 0),
    )

    # 仅接受神谕自身核定返回的有限非负 exec_cost，否则使用实测墙钟耗时（绝不读取候选自填值防作弊）
    raw_cost_obj = raw_verdict.get("exec_cost")
    if raw_cost_obj is not None:
        try:
            c_val = float(raw_cost_obj)  # type: ignore[arg-type]
            exec_cost = max(0.0, c_val) if math.isfinite(c_val) else 1e12
        except (TypeError, ValueError):
            exec_cost = 1e12
    else:
        exec_cost = max(0.0, measured_cost)

    reason_raw = raw_verdict.get("reason")
    reason = str(reason_raw) if reason_raw is not None else ("ok" if passed else "rejected")

    return {
        "passed": passed,
        "invariants_passed": invariants_passed,
        "objective_score": objective_score,
        "exec_cost": exec_cost,
        "reason": reason,
    }


def deterministic_rank_key(branch_record: Mapping[str, object]) -> Tuple[int, float, float, str]:
    """平分确定性决胜键：不变量通过数(降序) > 目标分(降序) > 执行成本(升序) > 稳定 ID(升序)。"""
    verdict: Mapping[str, object] = branch_record["verdict"]  # type: ignore[assignment]
    inv = _safe_int(verdict.get("invariants_passed"), 0)
    score = _safe_float(verdict.get("objective_score"), 0.0)
    cost = max(0.0, _safe_float(verdict.get("exec_cost"), 1e12))
    return (-inv, -score, cost, str(branch_record["branch_id"]))


class NightwatchRacer:
    """夜间影子世界 5 路盲赛马调度器。"""

    def __init__(
        self,
        db_target: Union[str, Path, sqlite3.Connection],
        *,
        weekly_quota_cap_pct: float = DEFAULT_WEEKLY_QUOTA_CAP_PCT,
        throttle_window_days: int = DEFAULT_THROTTLE_WINDOW_DAYS,
        min_hit_rate: float = DEFAULT_MIN_HIT_RATE,
    ) -> None:
        if isinstance(db_target, sqlite3.Connection):
            self._conn = db_target
            self._owns_conn = False
        else:
            self._conn = sqlite3.connect(str(db_target))
            self._owns_conn = True
        self._conn.row_factory = sqlite3.Row
        ensure_schema(self._conn)
        self.weekly_quota_cap_pct = float(weekly_quota_cap_pct)
        self.throttle_window_days = int(throttle_window_days)
        self.min_hit_rate = float(min_hit_rate)

    @property
    def conn(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        if self._owns_conn:
            self._conn.close()

    def _log_attention(
        self,
        *,
        category: str,
        human_seconds: float,
        interruptions: int,
        auto_handled: int,
        note: str,
        now: float,
    ) -> str:
        entry_id = f"att_{uuid.uuid4().hex[:12]}"
        self._conn.execute(
            """
            INSERT INTO attention_ledger (
                entry_id, day_str, category, human_seconds,
                interruptions, auto_handled, note, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                _utc_day_str(now),
                category,
                float(human_seconds),
                int(interruptions),
                int(auto_handled),
                note,
                float(now),
            ),
        )
        return entry_id

    def get_weekly_quota_used(self, now: Optional[float] = None) -> float:
        """统计过去 7 天滚动窗口内已消耗的周额度百分比。"""
        ref_now = float(now if now is not None else time.time())
        window_start = ref_now - 7.0 * 86400.0
        row = self._conn.execute(
            "SELECT COALESCE(SUM(quota_cost_pct), 0.0) FROM races WHERE created_at >= ? AND created_at <= ?",
            (window_start, ref_now),
        ).fetchone()
        return round(float(row[0]), 6)

    def check_7day_hit_rate_throttle(self, now: Optional[float] = None) -> Tuple[bool, float, int]:
        """检查连续 7 个日历日（含今日窗口或刚结束的前 7 个完整日历日窗口）采纳命中率是否 `< 40%`。"""
        ref_now = float(now if now is not None else time.time())
        lookback_start = ref_now - float(self.throttle_window_days + 2) * 86400.0
        rows = self._conn.execute(
            """
            SELECT COALESCE(hit_adopted, 0) AS adopted_flag, created_at
            FROM races
            WHERE oracle_passed = 1
              AND created_at >= ?
              AND created_at <= ?
            ORDER BY created_at ASC
            """,
            (lookback_start, ref_now),
        ).fetchall()

        if not rows:
            return False, 1.0, 0

        by_day: Dict[str, List[int]] = {}
        for r in rows:
            d_str = _utc_day_str(float(r["created_at"]))
            by_day.setdefault(d_str, []).append(int(r["adopted_flag"]))

        ref_date = datetime.fromtimestamp(ref_now, tz=timezone.utc).date()
        w_days = self.throttle_window_days

        # 依次检查：① 包含今日的连续 7 个日历日 [D-(W-1)..D]；② 刚结束的连续 7 个完整日历日 [D-W..D-1]
        candidate_windows = [
            [(ref_date - timedelta(days=offset)).strftime("%Y-%m-%d") for offset in range(w_days - 1, -1, -1)],
            [(ref_date - timedelta(days=offset)).strftime("%Y-%m-%d") for offset in range(w_days, 0, -1)],
        ]

        best_active = 0
        best_rate = 1.0
        for day_seq in candidate_windows:
            present_days = [d for d in day_seq if d in by_day]
            if len(present_days) > best_active:
                best_active = len(present_days)
            if len(present_days) == w_days:
                outcomes = [flag for d in day_seq for flag in by_day[d]]
                rate = (sum(outcomes) / len(outcomes)) if outcomes else 1.0
                if rate < self.min_hit_rate:
                    return True, round(rate, 4), w_days
                best_rate = round(rate, 4)

        return False, best_rate, best_active

    def record_adoption(
        self,
        race_id: str,
        adopted: bool,
        *,
        human_seconds: float = 12.0,
        now: Optional[float] = None,
    ) -> None:
        """回写晨间人类对唯一推荐成品的采纳结果，并记入注意力账本。"""
        ref_now = float(now if now is not None else time.time())
        self._conn.execute(
            "UPDATE races SET hit_adopted = ? WHERE race_id = ?",
            (1 if adopted else 0, race_id),
        )
        self._log_attention(
            category="morning_pack_decision",
            human_seconds=human_seconds,
            interruptions=0,
            auto_handled=0,
            note=f"race={race_id} adopted={int(adopted)}",
            now=ref_now,
        )
        self._conn.commit()

    def _prepare_five_branches(
        self,
        branches: Sequence[BranchSpec],
    ) -> List[BranchSpec]:
        """校验或补齐严格 5 路盲赛道（强校验安全 `branch_id` 防路径穿越，必含至少 1 路对抗挑刺分支）。"""
        specs = list(branches)
        if len(specs) == 4 and not any(b.is_adversarial for b in specs):
            all_cmd = all(b.command is not None and b.runner_fn is None for b in specs)
            if all_cmd:
                specs.append(
                    BranchSpec(
                        branch_id="branch_05_adversarial",
                        runner_fn=None,
                        is_adversarial=True,
                        command=_default_adversarial_command(),
                    )
                )
            else:
                specs.append(
                    BranchSpec(
                        branch_id="branch_05_adversarial",
                        runner_fn=default_adversarial_runner,
                        is_adversarial=True,
                    )
                )

        if len(specs) != 5:
            raise ValueError(f"盲赛马必须严格为 5 路分支（4 路候选 + 1 路对抗），收到 {len(specs)} 路")

        ids: List[str] = []
        for b in specs:
            if not isinstance(b.branch_id, str) or not _SAFE_BRANCH_ID_RE.match(b.branch_id):
                raise ValueError(f"非法 branch_id（严禁路径分隔符或 .. 穿越）: {b.branch_id!r}")
            if b.runner_fn is None and not b.command:
                raise ValueError(f"赛道 {b.branch_id!r} 必须提供 runner_fn 或 command")
            ids.append(b.branch_id)

        if len(set(ids)) != 5:
            raise ValueError(f"5 路赛道 branch_id 必须唯一: {ids}")

        adv_count = sum(1 for b in specs if b.is_adversarial)
        if adv_count < 1:
            raise ValueError("5 路盲赛道必须包含至少 1 路对抗挑刺分支 (is_adversarial=True)")
        return specs

    def run_blind_race(
        self,
        *,
        contract_id: str,
        lane: str,
        branches: Sequence[BranchSpec],
        oracle_fn: Optional[Callable[[Dict[str, object], Path], Mapping[str, object]]],
        output_root: Union[str, Path],
        seed_input: Optional[Mapping[str, object]] = None,
        quota_cost_pct: float = 1.5,
        race_id: Optional[str] = None,
        now: Optional[float] = None,
        parallel: bool = False,
        max_workers: Optional[int] = None,
        branch_timeout_sec: float = 30.0,
    ) -> Dict[str, object]:
        """在独立临时影子沙盒中执行 5 路盲赛马并裁决唯一胜出成品（支持真多进程并行隔离）。"""
        ref_now = float(now if now is not None else time.time())
        rid = race_id or f"race_{uuid.uuid4().hex[:12]}"

        # 铁律 1：无可执行机检神谕严禁开赛
        if oracle_fn is None or not callable(oracle_fn):
            self._log_attention(
                category="nightwatch_blocked_no_oracle",
                human_seconds=0.0,
                interruptions=0,
                auto_handled=1,
                note=f"contract={contract_id} blocked: ORACLE_REQUIRED",
                now=ref_now,
            )
            self._conn.commit()
            return {
                "race_id": rid,
                "status": STATUS_ORACLE_REQUIRED,
                "winner_branch": None,
                "morning_pack_path": None,
                "loser_paths": [],
            }

        if not math.isfinite(quota_cost_pct) or quota_cost_pct < 0:
            raise ValueError("quota_cost_pct 必须为非负有限数")
        if not math.isfinite(branch_timeout_sec) or branch_timeout_sec <= 0:
            raise ValueError("branch_timeout_sec 必须为正有限数")

        # 铁律 4a：周额度 10.0% 封顶熔断
        used_pct = self.get_weekly_quota_used(now=ref_now)
        if used_pct + quota_cost_pct > self.weekly_quota_cap_pct + 1e-9:
            self._log_attention(
                category="nightwatch_quota_circuit_breaker",
                human_seconds=0.0,
                interruptions=0,
                auto_handled=1,
                note=f"used={used_pct:.2f}% + cost={quota_cost_pct:.2f}% > cap={self.weekly_quota_cap_pct:.2f}%",
                now=ref_now,
            )
            self._conn.commit()
            return {
                "race_id": rid,
                "status": STATUS_QUOTA_CAP,
                "used_weekly_pct": used_pct,
                "quota_cap_pct": self.weekly_quota_cap_pct,
                "winner_branch": None,
            }

        # 铁律 4b：连续 7 个日历日采纳命中率 < 40% 自动降频
        throttled, hit_rate, active_days = self.check_7day_hit_rate_throttle(now=ref_now)
        if throttled:
            self._log_attention(
                category="nightwatch_auto_throttled",
                human_seconds=0.0,
                interruptions=0,
                auto_handled=1,
                note=f"7d_hit_rate={hit_rate:.2%} across {active_days} days < {self.min_hit_rate:.0%}",
                now=ref_now,
            )
            self._conn.commit()
            return {
                "race_id": rid,
                "status": STATUS_AUTO_THROTTLED,
                "hit_rate_7d": hit_rate,
                "active_days": active_days,
                "winner_branch": None,
            }

        five_specs = self._prepare_five_branches(branches)

        out_dir = Path(output_root).resolve()
        morning_dir = out_dir / "morning_pack"
        losers_dir = out_dir / "losers"

        if morning_dir.exists():
            shutil.rmtree(morning_dir)
        if losers_dir.exists():
            shutil.rmtree(losers_dir)
        morning_dir.mkdir(parents=True, exist_ok=True)
        losers_dir.mkdir(parents=True, exist_ok=True)

        base_payload = dict(seed_input) if seed_input is not None else {}
        base_payload_json = json.dumps(base_payload, ensure_ascii=False)

        can_multiprocess = False
        if parallel:
            can_multiprocess = all(
                (spec.command is not None)
                or (spec.runner_fn is not None and _is_multiprocess_picklable_fn(spec.runner_fn))
                for spec in five_specs
            )

        if parallel and can_multiprocess:
            execution_mode = "multiprocess"
        elif parallel:
            execution_mode = "inprocess_fallback"
        else:
            execution_mode = "serial"

        branch_records: List[Dict[str, object]] = []

        def _evaluate_candidate_with_oracle(
            spec: BranchSpec,
            b_dir: Path,
            candidate_output: Dict[str, object],
            branch_err: Optional[str],
            elapsed_cost: float,
        ) -> Dict[str, object]:
            if branch_err is not None:
                verdict: Dict[str, object] = {
                    "passed": False,
                    "invariants_passed": 0,
                    "objective_score": 0.0,
                    "exec_cost": 1e12,
                    "reason": branch_err,
                }
            else:
                try:
                    raw_verdict = oracle_fn(copy.deepcopy(candidate_output), b_dir)
                    verdict = _normalize_oracle_verdict(raw_verdict, elapsed_cost)
                except Exception as exc:  # noqa: BLE001
                    verdict = {
                        "passed": False,
                        "invariants_passed": 0,
                        "objective_score": 0.0,
                        "exec_cost": 1e12,
                        "reason": f"oracle_exception:{type(exc).__name__}",
                    }
            return {
                "branch_id": spec.branch_id,
                "is_adversarial": spec.is_adversarial,
                "candidate": candidate_output,
                "verdict": verdict,
            }

        def _build_branch_env(spec: BranchSpec, b_dir: Path) -> Dict[str, str]:
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["VESPER_BRANCH_ID"] = spec.branch_id
            env["VESPER_RACE_ID"] = rid
            env["VESPER_WORK_DIR"] = str(b_dir)
            env["VESPER_INPUT_JSON"] = base_payload_json
            return env

        if execution_mode == "multiprocess":
            # 铁律 2：5 路分支各自独占独立临时父目录，使用 ProcessPoolExecutor 真正并行运行
            temp_parents: List[Path] = []
            work_dirs: List[Path] = []
            try:
                for _ in five_specs:
                    parent_p = Path(tempfile.mkdtemp(prefix="vesper_blind_lane_")).resolve()
                    b_dir = parent_p / "workspace"
                    b_dir.mkdir(parents=True, exist_ok=True)
                    temp_parents.append(parent_p)
                    work_dirs.append(b_dir)

                effective_workers = (
                    _default_recommended_max_workers(default=5)
                    if max_workers is None
                    else int(max_workers)
                )
                worker_cap = max(1, min(effective_workers, len(five_specs)))
                # Each lane gets its own single-worker pool: a crashing lane (BrokenProcessPool)
                # cannot poison sibling lanes, and a hung lane's worker is SIGKILLed on timeout
                # instead of blocking pool shutdown forever.
                lane_jobs = list(zip(five_specs, work_dirs))
                for chunk_start in range(0, len(lane_jobs), worker_cap):
                    chunk = lane_jobs[chunk_start : chunk_start + worker_cap]
                    lane_pools: List[concurrent.futures.ProcessPoolExecutor] = []
                    futures: List[Tuple[BranchSpec, Path, float, concurrent.futures.Future]] = []
                    try:
                        for spec, b_dir in chunk:
                            pool = concurrent.futures.ProcessPoolExecutor(max_workers=1)
                            lane_pools.append(pool)
                            t_start = time.monotonic()
                            if spec.command is not None:
                                fut = pool.submit(
                                    subprocess.run,
                                    [str(part) for part in spec.command],
                                    cwd=str(b_dir),
                                    env=_build_branch_env(spec, b_dir),
                                    capture_output=True,
                                    text=True,
                                    timeout=float(branch_timeout_sec),
                                    check=False,
                                )
                            else:
                                assert spec.runner_fn is not None
                                isolated_ctx = BranchContext(
                                    race_id=rid,
                                    branch_id=spec.branch_id,
                                    work_dir=b_dir,
                                    seed_input=copy.deepcopy(base_payload),
                                )
                                fut = pool.submit(spec.runner_fn, isolated_ctx)
                            futures.append((spec, b_dir, t_start, fut))

                        lane_deadline = time.monotonic() + float(branch_timeout_sec) + 5.0
                        for spec, b_dir, t_start, fut in futures:
                            candidate_output: Dict[str, object] = {}
                            branch_err: Optional[str] = None
                            try:
                                raw_res = fut.result(timeout=max(0.0, lane_deadline - time.monotonic()))
                                if spec.command is not None:
                                    candidate_output, branch_err = _parse_command_candidate(
                                        b_dir,
                                        int(raw_res.returncode),
                                        str(raw_res.stdout or ""),
                                    )
                                else:
                                    if isinstance(raw_res, dict):
                                        candidate_output = raw_res
                                    else:
                                        branch_err = "runner_returned_non_dict"
                            except (subprocess.TimeoutExpired, concurrent.futures.TimeoutError):
                                branch_err = "branch_timeout"
                            except Exception as exc:  # noqa: BLE001
                                branch_err = f"runner_exception:{type(exc).__name__}"

                            elapsed_cost = round(max(0.001, time.monotonic() - t_start), 6)
                            branch_records.append(
                                _evaluate_candidate_with_oracle(
                                    spec, b_dir, candidate_output, branch_err, elapsed_cost
                                )
                            )
                    finally:
                        for idx, pool in enumerate(lane_pools):
                            lane_fut = futures[idx][3] if idx < len(futures) else None
                            if lane_fut is None or not lane_fut.done():
                                for proc in list((getattr(pool, "_processes", None) or {}).values()):
                                    try:
                                        if proc.is_alive():
                                            proc.kill()
                                    except Exception:  # noqa: BLE001
                                        pass
                            pool.shutdown(wait=True, cancel_futures=True)
            finally:
                for p in temp_parents:
                    shutil.rmtree(p, ignore_errors=True)
        else:
            # 串行或不可 pickle 闭包降级模式：每路分支独占独立临时父目录，跑完即销毁
            for spec in five_specs:
                with tempfile.TemporaryDirectory(prefix="vesper_blind_lane_") as isolated_parent:
                    b_dir = Path(isolated_parent).resolve() / "workspace"
                    b_dir.mkdir(parents=True, exist_ok=True)
                    t_start = time.monotonic()
                    candidate_output = {}
                    branch_err = None
                    try:
                        if spec.command is not None:
                            proc = subprocess.run(
                                [str(part) for part in spec.command],
                                cwd=str(b_dir),
                                env=_build_branch_env(spec, b_dir),
                                capture_output=True,
                                text=True,
                                timeout=float(branch_timeout_sec),
                                check=False,
                            )
                            candidate_output, branch_err = _parse_command_candidate(
                                b_dir,
                                int(proc.returncode),
                                str(proc.stdout or ""),
                            )
                        else:
                            assert spec.runner_fn is not None
                            isolated_ctx = BranchContext(
                                race_id=rid,
                                branch_id=spec.branch_id,
                                work_dir=b_dir,
                                seed_input=copy.deepcopy(base_payload),
                            )
                            raw_out = spec.runner_fn(isolated_ctx)
                            if isinstance(raw_out, dict):
                                candidate_output = raw_out
                            else:
                                branch_err = "runner_returned_non_dict"
                    except subprocess.TimeoutExpired:
                        branch_err = "branch_timeout"
                    except Exception as exc:  # noqa: BLE001
                        branch_err = f"runner_exception:{type(exc).__name__}"

                    elapsed_cost = round(max(0.001, time.monotonic() - t_start), 6)
                    branch_records.append(
                        _evaluate_candidate_with_oracle(
                            spec, b_dir, candidate_output, branch_err, elapsed_cost
                        )
                    )

        # 检查对抗挑刺金丝雀分支：若任何对抗分支未被神谕杀死，整场立即作废！
        adversarial_leaked = [
            rec
            for rec in branch_records
            if bool(rec["is_adversarial"]) and bool(rec["verdict"]["passed"])  # type: ignore[index]
        ]
        if adversarial_leaked:
            summary_obj = {
                "status": STATUS_WEAK_ORACLE,
                "execution_mode": execution_mode,
                "leaked_adversarial_branches": [r["branch_id"] for r in adversarial_leaked],
                "branches": branch_records,
            }
            self._conn.execute(
                """
                INSERT INTO races (
                    race_id, contract_id, lane, winner_branch, winner_score,
                    total_branches, quota_cost_pct, oracle_passed, hit_adopted,
                    summary_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    rid,
                    contract_id,
                    lane,
                    "NONE_WEAK_ORACLE",
                    0.0,
                    5,
                    float(quota_cost_pct),
                    0,
                    json.dumps(summary_obj, ensure_ascii=False),
                    ref_now,
                ),
            )
            self._log_attention(
                category="nightwatch_weak_oracle_aborted",
                human_seconds=0.0,
                interruptions=0,
                auto_handled=1,
                note=f"race={rid} aborted: adversarial branch survived oracle",
                now=ref_now,
            )
            self._conn.commit()
            return {
                "race_id": rid,
                "status": STATUS_WEAK_ORACLE,
                "execution_mode": execution_mode,
                "winner_branch": None,
                "morning_pack_path": None,
                "loser_paths": [],
            }

        qualified = [
            rec
            for rec in branch_records
            if not bool(rec["is_adversarial"]) and bool(rec["verdict"]["passed"])  # type: ignore[index]
        ]

        if not qualified:
            loser_paths: List[str] = []
            for rec in branch_records:
                lp = (losers_dir / f"{rec['branch_id']}.json").resolve()
                if lp.parent != losers_dir:
                    raise ValueError("检测到非法败者归档路径穿越")
                lp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
                loser_paths.append(str(lp))

            summary_obj = {
                "status": STATUS_ALL_FAILED,
                "execution_mode": execution_mode,
                "branches": branch_records,
            }
            self._conn.execute(
                """
                INSERT INTO races (
                    race_id, contract_id, lane, winner_branch, winner_score,
                    total_branches, quota_cost_pct, oracle_passed, hit_adopted,
                    summary_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    rid,
                    contract_id,
                    lane,
                    "NONE_ALL_FAILED",
                    0.0,
                    5,
                    float(quota_cost_pct),
                    0,
                    json.dumps(summary_obj, ensure_ascii=False),
                    ref_now,
                ),
            )
            self._log_attention(
                category="nightwatch_all_failed",
                human_seconds=0.0,
                interruptions=0,
                auto_handled=1,
                note=f"race={rid} all candidate branches rejected by oracle",
                now=ref_now,
            )
            self._conn.commit()
            return {
                "race_id": rid,
                "status": STATUS_ALL_FAILED,
                "execution_mode": execution_mode,
                "winner_branch": None,
                "morning_pack_path": None,
                "loser_paths": loser_paths,
            }

        # 铁律 3：平分确定性决胜，仅唯一第 1 名写入 morning_pack/，其余 4 路归档 losers/
        qualified.sort(key=deterministic_rank_key)
        champion = qualified[0]
        champion_id = str(champion["branch_id"])
        champion_score = float(champion["verdict"]["objective_score"])  # type: ignore[index]

        champion_file = morning_dir / "winner_deliverable.json"
        champion_bundle = {
            "race_id": rid,
            "contract_id": contract_id,
            "lane": lane,
            "execution_mode": execution_mode,
            "winner_branch": champion_id,
            "verdict": champion["verdict"],
            "deliverable": champion["candidate"],
        }
        champion_file.write_text(
            json.dumps(champion_bundle, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        loser_paths = []
        for rec in branch_records:
            if str(rec["branch_id"]) == champion_id:
                continue
            lp = (losers_dir / f"{rec['branch_id']}.json").resolve()
            if lp.parent != losers_dir:
                raise ValueError("检测到非法败者归档路径穿越")
            lp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            loser_paths.append(str(lp))

        summary_obj = {
            "status": STATUS_COMPLETED,
            "execution_mode": execution_mode,
            "winner_branch": champion_id,
            "ranking_order": [str(r["branch_id"]) for r in qualified],
            "branches": branch_records,
        }
        self._conn.execute(
            """
            INSERT INTO races (
                race_id, contract_id, lane, winner_branch, winner_score,
                total_branches, quota_cost_pct, oracle_passed, hit_adopted,
                summary_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                rid,
                contract_id,
                lane,
                champion_id,
                champion_score,
                5,
                float(quota_cost_pct),
                1,
                json.dumps(summary_obj, ensure_ascii=False),
                ref_now,
            ),
        )
        self._log_attention(
            category="nightwatch_blind_race",
            human_seconds=0.0,
            interruptions=0,
            auto_handled=1,
            note=f"race={rid} winner={champion_id} score={champion_score:.3f} mode={execution_mode}",
            now=ref_now,
        )
        self._conn.commit()

        return {
            "race_id": rid,
            "status": STATUS_COMPLETED,
            "execution_mode": execution_mode,
            "winner_branch": champion_id,
            "winner_score": champion_score,
            "morning_pack_path": str(champion_file),
            "loser_paths": loser_paths,
        }

    run_race = run_blind_race
