#!/usr/bin/env python3
"""VesperOS unified CLI entry point (`vesper.py`).

100% Python stdlib implementation with a standalone dynamic module loader
(zero `tests/` dependencies), providing a single CLI across all layers:
  1.  `status`           - 5-layer module readiness, `brain.db` 6-table counts, active undo snapshots, `kill_all` state, and `privacy_lint` status
  2.  `init-db`          - Idempotently initialize SQLite WAL `brain.db`
  3.  `index-atoms`      - Incrementally index a local Markdown atoms directory (read-only)
  4.  `intent`           - Compile an intent capsule, recall top-3 atoms (<=600 B), record contract/attention entries, and render a 7-line decision card
  5.  `undo`             - 10-minute instant rollback journal (`snapshot | restore | list | expire`)
  6.  `arbitrate`        - 4-gate isolated `git worktree` constructive self-healing arbiter
  7.  `nightwatch-demo`  - Synthetic end-to-end 5-layer walkthrough with per-step timings and offline HTML cockpit
  8.  `doctor`           - One-shot health check (`privacy_lint`, SQLite FTS5, `redline_guard`, `escalation_triage`, kernel engines, and adapter probes)
  9.  `privacy-lint`     - Day-0 zero-privacy scan gate
  10. `triage`           - G7 human-attention firewall routing and 24h sanitized audit summary
  11. `compile-rules`    - Compile thin multi-client rule shells & role cards from single-source JSON, or verify 1-byte drift
  12. `scan-cache-bench` - Run the SQLite WAL content-addressed incremental scan cache 1,000-file benchmark
  13. `event-tick`       - Run a single zero-LLM-idle event kernel tick (cooldown, dedupe, batching, <=500 B wake payload)
  14. `sign-envelope`    - Offline cryptographic signing for G6 unlock envelopes (`hmac-sha256` / `ssh-ed25519`)
  15. `install-hooks`    - Generate or safely merge Antigravity / Claude Code red-line hook configurations
  16. `emit-timer`       - Render `launchd` (`.plist`) or `systemd` (`.service` + `.timer`) zero-idle scheduler templates
  17. `jit`              - JIT incremental crystallizer (`observe | promote | check | deopt | run | status`)
  18. `tournament`       - APFS CoW offline 2-write 2-oracle tournament arena (`run | immunity-list | immunity-add`)
  19. `evolve`           - Self-evolution guard & morning digest (`verify-receipt | check-diff | breaker-status | breaker-record | digest`)
  20. `install-shims`    - Generate fail-closed POSIX command shims routing PATH-resolved commands through `redline_guard.py`
  21. `rules`            - Zero-LLM prompt-to-code rule scanner, compiler, AST mutation gate, transactional apply, drift verifier, and savings reporter (`scan | compile | mutate | verify | gate | report | hash-slice | init-spec | apply`)
  22. `policy`           - Validate user-defined protected_paths.json policy files (`validate`)
  23. `activate`         - Transactionally activate VesperOS PATH shims, shell profile block, live probe, and state file
  24. `deactivate`       - Idempotently remove VesperOS-managed shims, verified profile block, and state file
  25. `xray`             - 10-second zero-write Context X-Ray receipt (disk static, optional session telemetry, share-safe SVG card)
  26. `slim`             - 100% lossless memory offloader with SHA-256 conservation proof and conflict-safe atomic undo (`memory | undo | status`)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import uuid

REPO_ROOT = Path(__file__).resolve().parent.parent
__version__ = "2.1.0"

CORE_6_TABLES: Tuple[str, ...] = (
    "events",
    "contracts",
    "facts",
    "atoms",
    "races",
    "attention_ledger",
)

LAYER_MANIFEST: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "L1_cockpit",
        "Cockpit (Experimental)",
        (
            "04_cockpit/intent_compiler.py",
            "04_cockpit/decision_card.py",
            "04_cockpit/cockpit_ui.py",
        ),
    ),
    (
        "L2_isolated_lanes",
        "Isolated Lanes & Engines (Experimental)",
        (
            "05_engines/knowledge_graph.py",
            "05_engines/nightwatch_racer.py",
            "05_engines/jit_crystallizer.py",
            "05_engines/tournament_arena.py",
            "05_engines/rule_crystallizer.py",
            "05_engines/_rule_lexicon.py",
            "05_engines/mutation_tester.py",
            "06_playbooks/README.md",
            "06_playbooks/prompt_to_code_extraction.md",
            "07_context/__init__.py",
            "07_context/context_xray.py",
            "07_context/memory_slimmer.py",
        ),
    ),
    (
        "L3_self_healing_guards",
        "Safety Guardrails & Arbitration",
        (
            "03_guards/privacy_lint.py",
            "03_guards/heal_arbiter.py",
            "03_guards/undo_journal.py",
            "03_guards/escalation_triage.py",
            "03_guards/evolution_guard.py",
            "03_guards/redline_guard.py",
            "03_guards/_redline_ast.py",
            "03_guards/_redline_crypto.py",
            "03_guards/_redline_g3.py",
            "03_guards/_redline_g8.py",
            "03_guards/_redline_policy.py",
            "03_guards/_redline_prompt_budget.py",
            "03_guards/_redline_write_targets.py",
            "03_guards/activation_manager.py",
            "03_guards/hardening_manager.py",
            "03_guards/shim_generator.py",
            "03_guards/redline_guard_hooks.json",
        ),
    ),
    (
        "L4_event_bus_contracts",
        "Event Kernel & Contracts",
        (
            "01_contracts/envelope.schema.json",
            "01_contracts/finding.schema.json",
            "01_contracts/undo.schema.json",
            "01_contracts/triage.schema.json",
            "01_contracts/constitution.schema.json",
            "01_contracts/jit_receipt.schema.json",
            "01_contracts/council.schema.json",
            "01_contracts/hook_protocol.schema.json",
            "01_contracts/protected_paths.schema.json",
            "01_contracts/rule_ledger.schema.json",
            "02_kernel/adapters.py",
            "02_kernel/brain_db.py",
            "02_kernel/compiler_6op.py",
            "02_kernel/constitution_compiler.py",
            "02_kernel/fast_scan_cache.py",
            "02_kernel/event_kernel.py",
            "02_kernel/_cli_handlers.py",
            "02_kernel/ledger_spine.py",
            "02_kernel/output_pager.py",
        ),
    ),
    (
        "L5_physical_constitution",
        "Dual-Layer Red-Line Rule Source",
        (
            "00_constitution/redlines.json",
        ),
    ),
)


def load_vesper_module(module_alias: str, rel_path: str) -> ModuleType:
    """从 `REPO_ROOT / rel_path` 动态加载纯标准库模块并注册至 `sys.modules`（零 `tests/` 依赖）。"""
    if module_alias in sys.modules:
        return sys.modules[module_alias]

    target = (REPO_ROOT / rel_path).resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Module file not found: {target}")

    spec = importlib.util.spec_from_file_location(module_alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {target}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = module
    spec.loader.exec_module(module)
    return module


def _resolve_state_dir(explicit_dir: Optional[Path]) -> Path:
    if explicit_dir is not None:
        return Path(explicit_dir).expanduser().resolve()
    env_dir = os.environ.get("VESPER_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path(tempfile.gettempdir()) / "vesper-os-state").resolve()


def _utc_now_iso(ts: Optional[float] = None) -> str:
    ref = time.time() if ts is None else ts
    return datetime.fromtimestamp(ref, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_day_str(ts: Optional[float] = None) -> str:
    ref = time.time() if ts is None else ts
    return datetime.fromtimestamp(ref, tz=timezone.utc).strftime("%Y-%m-%d")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _emit_output(payload: Any, *, as_json: bool, plain_text: Optional[str] = None) -> None:
    if as_json or plain_text is None:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(plain_text)


def _sanitize_card_fragment(raw: str, max_len: int = 90) -> str:
    """清洗动态拼入决策卡的短语，防止用户输入中的省略号、占位词或选择题句式破坏唯一推荐卡结构。"""
    dc_mod = load_vesper_module("vesper_decision_card", "04_cockpit/decision_card.py")
    text = re.sub(r"[\r\n\t]+", " ", str(raw)).strip()
    text = re.sub(r"\.{3,}", "…", text)
    text = re.sub(r"…{2,}", "…", text)
    text = dc_mod._HALF_BAKED_RE.sub("已标记项", text)
    for pat in dc_mod._MULTIPLE_CHOICE_PATTERNS:
        if pat.search(text):
            text = "已收敛为单一受控目标"
            break
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text or "默认受控目标"


def _detect_kill_all(state_dir: Path) -> Tuple[bool, List[str]]:
    candidates = (
        state_dir / "KILL_ALL.flag",
        state_dir / "undo_journal" / "KILL_ALL.flag",
        state_dir / ".vesper_journal" / "KILL_ALL.flag",
        REPO_ROOT / ".vesper_journal" / "KILL_ALL.flag",
    )
    active_paths = [str(p) for p in candidates if p.exists()]
    return (len(active_paths) > 0), active_paths


def _query_db_counts_readonly(db_path: Path) -> Tuple[bool, Dict[str, int], Dict[str, int]]:
    zero_core = {tbl: 0 for tbl in CORE_6_TABLES}
    zero_aux = {"atom_edges": 0, "atoms_fts": 0}
    if not db_path.exists():
        return False, zero_core, zero_aux
    if not db_path.is_file():
        raise OSError(f"Expected a database file: {db_path}")

    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)
    try:
        existing_tables = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
            ).fetchall()
        }
        core_counts: Dict[str, int] = {}
        for tbl in CORE_6_TABLES:
            if tbl in existing_tables:
                core_counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            else:
                core_counts[tbl] = 0

        aux_counts: Dict[str, int] = {}
        for aux_tbl in ("atom_edges", "atoms_fts"):
            if aux_tbl in existing_tables:
                aux_counts[aux_tbl] = int(
                    conn.execute(f"SELECT COUNT(*) FROM {aux_tbl}").fetchone()[0]
                )
            else:
                aux_counts[aux_tbl] = 0

        initialized = all(tbl in existing_tables for tbl in CORE_6_TABLES)
        return initialized, core_counts, aux_counts
    finally:
        conn.close()


# =============================================================================
# 1. `status`
# =============================================================================


def cmd_status(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    privacy_lint = load_vesper_module("vesper_privacy_lint", "03_guards/privacy_lint.py")

    layers_report: List[Dict[str, Any]] = []
    all_layers_ready = True
    for layer_id, label, rel_files in LAYER_MANIFEST:
        missing: List[str] = []
        for rel in rel_files:
            fpath = REPO_ROOT / rel
            if not fpath.is_file():
                missing.append(rel)
            elif rel.endswith(".py"):
                try:
                    load_vesper_module(f"vesper_probe_{Path(rel).stem}", rel)
                except Exception as exc:
                    missing.append(f"{rel} (load_error: {type(exc).__name__})")
        ready = len(missing) == 0
        if not ready:
            all_layers_ready = False
        layers_report.append(
            {
                "layer_id": layer_id,
                "label": label,
                "ready": ready,
                "module_count": len(rel_files),
                "missing": missing,
            }
        )

    db_path = state_dir / "brain.db"
    db_initialized, table_counts, aux_counts = _query_db_counts_readonly(db_path)

    journal_manifest = state_dir / "undo_journal" / "manifest.json"
    now_ts = time.time()
    total_snapshots = 0
    active_snapshots = 0
    if journal_manifest.exists():
        entries = json.loads(journal_manifest.read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            raise ValueError("Undo journal manifest must contain a JSON list")
        total_snapshots = len(entries)
        for entry in entries:
            expires_at = entry.get("expires_at") if isinstance(entry, Mapping) else None
            if (isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
                    or not math.isfinite(expires_at)):
                raise ValueError("Undo journal manifest contains an invalid expires_at value")
            active_snapshots += int(expires_at >= now_ts)

    kill_all_active, kill_flag_paths = _detect_kill_all(state_dir)
    priv_report = privacy_lint.scan_repository(REPO_ROOT).to_dict()

    overall_ok = bool(all_layers_ready and priv_report["ok"] and not kill_all_active)
    result = {
        "ok": overall_ok,
        "state_dir": str(state_dir),
        "all_layers_ready": all_layers_ready,
        "layers": layers_report,
        "db_path": str(db_path),
        "db_initialized": db_initialized,
        "table_counts": table_counts,
        "graph_auxiliary_counts": aux_counts,
        "active_undo_snapshots": active_snapshots,
        "total_undo_snapshots": total_snapshots,
        "kill_all_active": kill_all_active,
        "kill_flag_paths": kill_flag_paths,
        "privacy_lint": priv_report,
    }

    plain_lines = [
        f"VesperOS Status: {'OK' if overall_ok else 'ATTENTION'}",
        f"  State Dir            : {state_dir}",
        f"  5-Layer Readiness    : {'5/5 READY' if all_layers_ready else 'INCOMPLETE'}",
        f"  brain.db Initialized : {db_initialized} ({table_counts})",
        f"  Active Undo Snapshots: {active_snapshots} (total={total_snapshots})",
        f"  KILL_ALL Active      : {kill_all_active}",
        f"  Privacy Lint         : {'PASS' if priv_report['ok'] else 'FAIL'} "
        f"(scanned={priv_report['scanned_files']}, violations={priv_report['violation_count']})",
    ]
    _emit_output(result, as_json=as_json, plain_text="\n".join(plain_lines))
    return 0 if overall_ok else 1


# =============================================================================
# 2. `init-db`
# =============================================================================


def cmd_init_db(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    brain_db = load_vesper_module("vesper_brain_db", "02_kernel/brain_db.py")
    db_path = Path(args.db).expanduser().resolve() if args.db else (state_dir / "brain.db")

    t0 = time.perf_counter()
    conn = brain_db.connect_db(db_path, initialize=True)
    try:
        jmode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        table_counts = {
            tbl: int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            for tbl in CORE_6_TABLES
        }
    finally:
        conn.close()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    result = {
        "ok": True,
        "db_path": str(db_path),
        "journal_mode": jmode,
        "elapsed_ms": elapsed_ms,
        "table_counts": table_counts,
    }
    _emit_output(
        result,
        as_json=as_json,
        plain_text=f"Initialized brain.db ({jmode}) at {db_path} in {elapsed_ms} ms",
    )
    return 0


# =============================================================================
# 3. `index-atoms`
# =============================================================================


def cmd_index_atoms(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    brain_db = load_vesper_module("vesper_brain_db", "02_kernel/brain_db.py")
    kg_mod = load_vesper_module("vesper_knowledge_graph", "05_engines/knowledge_graph.py")

    atoms_dir = Path(args.dir).expanduser().resolve()
    if not atoms_dir.is_dir():
        err = {"ok": False, "error": f"Atoms directory does not exist: {atoms_dir}"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    db_path = Path(args.db).expanduser().resolve() if args.db else (state_dir / "brain.db")

    t0 = time.perf_counter()
    init_conn = brain_db.connect_db(db_path, initialize=True)
    init_conn.close()

    kg = kg_mod.KnowledgeGraph(db_path)
    try:
        stats = kg.index_markdown_dir(atoms_dir, prune_deleted=not args.no_prune)
    finally:
        kg.close()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    result: Dict[str, Any] = {
        "ok": True,
        "db_path": str(db_path),
        "atoms_dir": str(atoms_dir),
        "elapsed_ms": elapsed_ms,
        **stats,
    }
    plain = (
        f"Indexed {stats['total_atoms']} atoms and {stats['total_edges']} edges "
        f"(+{stats['inserted']} / ~{stats['updated']} / ={stats['unchanged']} / -{stats['pruned']}) "
        f"in {elapsed_ms} ms"
    )
    _emit_output(result, as_json=as_json, plain_text=plain)
    return 0


# =============================================================================
# 4. `intent`
# =============================================================================


def _build_card_from_intent(
    *,
    dc_mod: ModuleType,
    capsule: Mapping[str, Any],
    overall_light: str,
    contract_ids: Sequence[str],
    recalled_atoms: Sequence[Mapping[str, Any]],
    recalled_bytes: int,
    now_ts: float,
) -> Any:
    intents = list(capsule.get("intents") or [])
    cross_lane = bool(capsule.get("cross_lane_violation", False))

    action_summaries: List[str] = []
    ambiguities: List[str] = []
    lanes: List[str] = []
    for item in intents:
        lane = str(item.get("lane", "work_ops"))
        if lane not in lanes:
            lanes.append(lane)
        verb = _sanitize_card_fragment(str(item.get("verb", "execute")), 24)
        obj = _sanitize_card_fragment(str(item.get("object", "目标任务")), 36)
        action_summaries.append(f"[{lane}] {verb}({obj})")
        amb = str(item.get("ambiguity", "")).strip()
        if amb:
            ambiguities.append(_sanitize_card_fragment(amb, 48))

    merged_target = " + ".join(action_summaries)[:80] if action_summaries else "受控单步任务"

    if overall_light == "red":
        rec = f"挂起高危动作并生成哈希锁定授权信封待人工拍板：{merged_target}"
        counterfactual = "若跳过红灯门禁自动放行，将触碰不可逆外部副作用或跨车道敏感数据外泄边界"
        red_verdict = (
            "RED 红灯阻断（检测到跨车道敏感外流违规，强制人工终审）"
            if cross_lane
            else "RED 红灯阻断（触碰红灯 5 线宪法核，未获信封签发前零执行）"
        )
        one_click = f"核验合同 {contract_ids[0]} 的锁定哈希后单点批准放行或触发全局急停"
    elif overall_light == "yellow":
        rec = f"在 10 分钟 APFS 瞬时撤回快照保护下本地执行：{merged_target}"
        counterfactual = "若不先行产出本地可逆草稿，后续人工复核将缺少确定性基线对照"
        red_verdict = "YELLOW 黄灯受控（纯本地可逆写操作，零外部发送，已开启撤回保护）"
        one_click = f"确认采纳合同 {contract_ids[0]} 的唯一推荐执行计划（10 分钟内可一键撤回）"
    else:
        rec = f"以零副作用只读快照模式立即执行：{merged_target}"
        counterfactual = "若延迟拉取最新只读状态，下游盘点与告警判断将停留在旧快照"
        red_verdict = "GREEN 绿灯放行（100% 纯只读查询与核验，零状态写入与零外发）"
        one_click = f"直接审阅合同 {contract_ids[0]} 的只读汇总结果并归档注意力账本"

    scope_line = (
        f"车道 {','.join(lanes) or 'work_ops'}｜快照 {_utc_now_iso(now_ts)}｜"
        f"召回 {len(recalled_atoms)} 条知识原子（{recalled_bytes}B <= 600B）"
    )
    atom_ids = [ _sanitize_card_fragment(str(a.get("id", "")), 32) for a in recalled_atoms if a.get("id") ]
    atom_ref = ",".join(atom_ids) if atom_ids else "none(当前库无匹配原子)"
    evidence_line = f"contracts={','.join(contract_ids)}｜atoms={atom_ref}"
    unverified_line = (
        "；".join(dict.fromkeys(ambiguities))
        if ambiguities
        else "无未决歧义项（本地契约 Schema 与红灯不变量已完成离线校验）"
    )

    return dc_mod.DecisionCard(
        recommendation=rec,
        counterfactual=counterfactual,
        scope_as_of=scope_line,
        evidence_ptr=evidence_line,
        unverified=unverified_line,
        red_light_verdict=red_verdict,
        one_click_action=one_click,
    )


def cmd_intent(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    brain_db = load_vesper_module("vesper_brain_db", "02_kernel/brain_db.py")
    ic_mod = load_vesper_module("vesper_intent_compiler", "04_cockpit/intent_compiler.py")
    dc_mod = load_vesper_module("vesper_decision_card", "04_cockpit/decision_card.py")
    kg_mod = load_vesper_module("vesper_knowledge_graph", "05_engines/knowledge_graph.py")

    utterance = str(args.utterance or "").strip()
    if not utterance:
        err = {"ok": False, "error": "Intent utterance must be non-empty"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    t_total = time.perf_counter()
    now_ts = time.time()

    capsule = ic_mod.compile_intent(utterance)
    intents: List[Dict[str, Any]] = list(capsule["intents"])
    if not intents:
        intents = [
            {
                "verb": "clarify_or_preview",
                "object": _sanitize_card_fragment(utterance, 32),
                "lane": "work_ops",
                "risk_light": "yellow",
                "invariants": ["undo_journal_10min_ttl", "zero_external_send"],
                "ambiguity": "口令仅含语气词或标点，保守归入黄灯待澄清",
                "recipe_id": "rcp_work_ops_reversible_draft",
            }
        ]
        capsule = {
            "raw_text": utterance,
            "intents": intents,
            "cross_lane_violation": False,
        }

    lights = [str(it["risk_light"]) for it in intents]
    if capsule["cross_lane_violation"] or "red" in lights:
        overall_light = "red"
    elif "yellow" in lights:
        overall_light = "yellow"
    else:
        overall_light = "green"

    primary_lane = str(intents[0]["lane"])
    db_path = state_dir / "brain.db"
    conn = brain_db.connect_db(db_path, initialize=True)
    try:
        kg = kg_mod.KnowledgeGraph(conn)
        t_recall = time.perf_counter()
        recalled_atoms = kg.recall_for_intent(
            utterance,
            lane=primary_lane,
            max_items=3,
            max_bytes=600,
        )
        recall_ms = round((time.perf_counter() - t_recall) * 1000.0, 3)
        recalled_bytes = len(json.dumps(recalled_atoms, ensure_ascii=False).encode("utf-8"))

        contract_ids: List[str] = []
        for idx, item in enumerate(intents):
            cid = f"ctr_{int(now_ts * 1000)}_{uuid.uuid4().hex[:8]}_{idx + 1}"
            light = str(item["risk_light"])
            c_status = (
                "HOLD_REDLINE"
                if light == "red"
                else ("PREVIEW_READY" if light == "yellow" else "AUTO_EXECUTABLE")
            )
            brain_db.upsert_contract(
                conn,
                contract_id=cid,
                lane=str(item["lane"]),
                desired_state=f"{item['verb']}:{item['object']}",
                risk_light=light,
                status=c_status,
                invariants=list(item["invariants"]),
                oracle={"recipe_id": item["recipe_id"]},
                payload={
                    "raw_utterance": utterance,
                    "ambiguity": item["ambiguity"],
                    "recalled_atom_ids": [str(a["id"]) for a in recalled_atoms],
                },
                now=now_ts,
            )
            brain_db.append_event(
                conn,
                tenant="local",
                lane=str(item["lane"]),
                subject_id=cid,
                kind="INTENT_COMPILED",
                dedup_key=f"dedup_{cid}_compiled",
                payload_ref=f"contracts/{cid}",
                causation={"source": "vesper_cli_intent", "risk_light": light},
                created_at=now_ts,
            )
            contract_ids.append(cid)

        att_row = brain_db.record_attention(
            conn,
            day_str=_utc_day_str(now_ts),
            category="intent_compilation",
            human_seconds=15.0 if overall_light == "red" else 5.0,
            interruptions=1 if overall_light == "red" else 0,
            auto_handled=0 if overall_light == "red" else len(intents),
            note=f"contracts={','.join(contract_ids)} light={overall_light}",
            created_at=now_ts,
        )
    finally:
        conn.close()

    card = _build_card_from_intent(
        dc_mod=dc_mod,
        capsule=capsule,
        overall_light=overall_light,
        contract_ids=contract_ids,
        recalled_atoms=recalled_atoms,
        recalled_bytes=recalled_bytes,
        now_ts=now_ts,
    )
    card_text = dc_mod.render_decision_card(card)

    speech_info: Optional[Dict[str, Any]] = None
    if args.speak or args.audio_out:
        audio_target = (
            Path(args.audio_out).expanduser().resolve()
            if args.audio_out
            else (state_dir / "intent_brief.aiff")
        )
        speech_info = dc_mod.synthesize_card_speech(card, audio_target)

    total_ms = round((time.perf_counter() - t_total) * 1000.0, 3)
    result = {
        "ok": True,
        "db_path": str(db_path),
        "elapsed_ms": total_ms,
        "overall_risk_light": overall_light,
        "capsule": capsule,
        "contract_ids": contract_ids,
        "attention_entry_id": att_row["entry_id"],
        "recall_elapsed_ms": recall_ms,
        "recalled_utf8_bytes": recalled_bytes,
        "recalled_atoms": [
            {
                "id": a["id"],
                "domain": a["domain"],
                "score": a["score"],
            }
            for a in recalled_atoms
        ],
        "decision_card_lines": card.to_lines(),
        "decision_card_text": card_text,
        "speech": speech_info,
    }
    _emit_output(result, as_json=as_json, plain_text=card_text)
    return 0


# =============================================================================
# 5. `undo`
# =============================================================================


def cmd_undo(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    uj_mod = load_vesper_module("vesper_undo_journal", "03_guards/undo_journal.py")
    raw_journal = getattr(args, "leaf_journal", None) or getattr(args, "journal", None)
    journal_dir = (
        Path(raw_journal).expanduser().resolve()
        if raw_journal
        else (state_dir / "undo_journal")
    )
    journal = uj_mod.UndoJournal(journal_dir)
    act = args.undo_action

    try:
        if act == "snapshot":
            raw_target = args.target or args.target_pos
            if not raw_target:
                raise ValueError("Missing snapshot target path (pass --target <path>)")
            res = journal.snapshot(Path(raw_target).expanduser().resolve(), ttl_seconds=args.ttl)
            res["ok"] = True
            plain = f"Snapshot {res['action_id']} -> {res['target_path']} ({res['clone_mode']})"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0

        if act == "restore":
            aid = args.action_id or args.action_id_pos
            if not aid:
                raise ValueError("Missing action_id (pass --action-id <id>)")
            res = journal.restore(str(aid), force=args.force)
            res["ok"] = True
            plain = f"Restored {res['action_id']} -> {res['target_path']} (sha256={res['restored_sha256']})"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0

        if act == "list":
            now_ts = time.time()
            raw_entries = journal.list_entries()
            enriched: List[Dict[str, Any]] = []
            active_cnt = 0
            for item in raw_entries:
                rem = round(float(item["expires_at"]) - now_ts, 3)
                is_active = rem >= 0.0
                if is_active:
                    active_cnt += 1
                enriched.append(
                    {
                        **item,
                        "remaining_seconds": max(0.0, rem),
                        "expired": not is_active,
                    }
                )
            res = {
                "ok": True,
                "journal_dir": str(journal_dir),
                "total_count": len(enriched),
                "active_count": active_cnt,
                "entries": enriched,
            }
            plain = f"UndoJournal ({journal_dir}): {active_cnt} active / {len(enriched)} total"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0

        if act == "expire":
            res = journal.expire()
            res["ok"] = True
            plain = (
                f"Expired {res['expired_count']} snapshots "
                f"(remaining={res['remaining_count']})"
            )
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0

        if act == "tombstone-remove":
            res = journal.tombstone_remove(
                Path(args.target).expanduser(),
                ephemeral_roots=args.ephemeral_root,
                reason=args.reason,
                ttl_days=args.ttl_days,
            )
            res["ok"] = True
            _emit_output(res, as_json=as_json, plain_text=f"Tombstoned {res['tombstone_id']} -> {res['vault_rel']}")
            return 0

        if act == "tombstone-restore":
            res = journal.tombstone_restore(str(args.tombstone_id))
            res["ok"] = True
            _emit_output(res, as_json=as_json, plain_text=f"Tombstone {res['tombstone_id']}: {res['status']}")
            return 0

        if act == "tombstone-list":
            entries = journal.tombstone_list(include_inactive=bool(args.include_inactive))
            res = {"ok": True, "count": len(entries), "entries": entries}
            _emit_output(res, as_json=as_json, plain_text=f"Tombstones ({journal_dir}): {len(entries)} entries")
            return 0

        if act == "tombstone-prune":
            res = journal.tombstone_prune()
            res["ok"] = True
            _emit_output(res, as_json=as_json, plain_text=f"Pruned {res['pruned_count']} expired tombstones")
            return 0

        raise ValueError(f"Unknown undo action: {act!r}")
    except uj_mod.TombstoneError as exc:
        err = {"ok": False, "error_code": exc.error_code, "error": str(exc), "error_type": type(exc).__name__, **exc.details}
        _emit_output(err, as_json=as_json, plain_text=f"error: {exc}")
        return 1
    except Exception as exc:
        err = {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        _emit_output(err, as_json=as_json, plain_text=f"error: {exc}")
        return 1


# =============================================================================
# 6. `arbitrate`
# =============================================================================


def cmd_arbitrate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    ha_mod = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")

    repo_dir = Path(args.repo).expanduser().resolve()
    raw_spec = str(args.finding).strip()

    try:
        if raw_spec.startswith("{"):
            payload = json.loads(raw_spec)
            base_dir = repo_dir
        else:
            f_path = Path(raw_spec).expanduser().resolve()
            if not f_path.is_file():
                err = {"ok": False, "error": f"Finding JSON file not found: {f_path}"}
                _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
                return 2
            payload = json.loads(f_path.read_text(encoding="utf-8"))
            base_dir = f_path.parent
    except json.JSONDecodeError as exc:
        err = {"ok": False, "error": f"Invalid finding JSON: {exc}"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    if args.sandbox_no_net:
        eff_no_net: Optional[bool] = True
    elif args.allow_network:
        eff_no_net = False
    else:
        eff_no_net = None

    unattended_opt: Optional[bool]
    if args.mode == "unattended":
        unattended_opt = True
    elif args.mode == "interactive":
        unattended_opt = False
    else:
        unattended_opt = None

    runner = ha_mod.resolve_sandbox_runner(args.runner)
    arbiter = ha_mod.HealArbiter(
        repo_dir=repo_dir,
        sandbox_no_net=eff_no_net,
        runner_adapter=runner,
        sandbox_fallback_policy=args.sandbox_fallback,
        unattended=unattended_opt,
        immutable_paths=args.immutable_paths,
    )
    decision = arbiter.evaluate(
        payload,
        base_ref=args.base_ref,
        finding_base_dir=base_dir,
    )
    out_dict = decision.to_dict()
    out_dict["ok"] = decision.verdict == "ADOPTED"
    plain = (
        f"{decision.finding_id}: {decision.verdict} ({decision.reason}) "
        f"sha256={decision.patch_sha256 or 'none'}"
    )
    if decision.diagnostics and decision.diagnostics.get("hint"):
        plain = f"{plain}\n  hint: {decision.diagnostics['hint']}"
    _emit_output(out_dict, as_json=as_json, plain_text=plain)
    return 0 if decision.verdict == "ADOPTED" else 1


# =============================================================================
# 7. `nightwatch-demo`
# =============================================================================


def _write_synthetic_demo_atoms(atoms_dir: Path) -> None:
    atoms_dir.mkdir(parents=True, exist_ok=True)
    specs = (
        (
            "SYN-ATOM-001",
            "周报净销与售罄口径统一规范",
            "work_ops",
            "high",
            "[supports:SYN-ATOM-002]",
            "汇总运营周报指标时，金额必须统一换算为标准元单位并剔除测试单，售罄率分母固定采用总进货量。",
        ),
        (
            "SYN-ATOM-002",
            "本地复盘草稿十分钟瞬时撤回保护",
            "work_ops",
            "high",
            "[related_to:SYN-ATOM-004]",
            "一切本地周报与配置复盘草稿落盘前必须先建立 APFS 写时复制撤回快照，确保十分钟内零损秒级回滚。",
        ),
        (
            "SYN-ATOM-003",
            "建设性自愈四关隔离裁决铁律",
            "infra_ops",
            "high",
            "[]",
            "不带复现红灯与补丁验证的问题不算问题；所有自动修补必须通过基线必败、补丁转绿、回归全绿与回退重现四关。",
        ),
        (
            "SYN-ATOM-004",
            "夜间盲赛马唯一推荐拒绝选择题",
            "work_ops",
            "high",
            "[]",
            "夜间五路盲赛马必须包含一路对抗金丝雀分支检验神谕强度，淘汰其余四路后晨间仅呈递唯一第一名成品。",
        ),
        (
            "SYN-ATOM-005",
            "红灯五线零自主外发物理边界",
            "public_content",
            "verified",
            "[]",
            "严禁任何未经人工签发哈希锁定授权信封的对外发布、群发、付款或跨车道原始表外流动作。",
        ),
    )
    for aid, title, domain, conf, rels, body in specs:
        content = (
            f"---\n"
            f"id: {aid}\n"
            f"title: {title}\n"
            f"domain: {domain}\n"
            f"type: rule\n"
            f"confidence: {conf}\n"
            f"relations: {rels}\n"
            f"---\n"
            f"{body}\n"
        )
        (atoms_dir / f"{aid}.md").write_text(content, encoding="utf-8")


def _run_synthetic_heal_arbiter_demo(ha_mod: ModuleType, adapters_mod: ModuleType) -> Dict[str, Any]:
    """在一次性临时合成 Git 仓中执行真实 4 关建设性自愈仲裁，并在退出时 100% 物理销毁临时仓。"""
    temp_repo_holder: Optional[Path] = None
    with tempfile.TemporaryDirectory(prefix="vesper_synth_git_") as tmp_root:
        root_path = Path(tmp_root).resolve()
        repo_dir = root_path / "demo_repo"
        repo_dir.mkdir(parents=True, exist_ok=True)
        temp_repo_holder = repo_dir

        def _git_init(args_seq: Sequence[str]) -> None:
            subprocess.run(
                ["git", *args_seq],
                cwd=str(repo_dir),
                check=True,
                capture_output=True,
                text=True,
            )

        _git_init(["init", "-q"])
        _git_init(["config", "user.name", "vesper-demo"])
        _git_init(["config", "user.email", "demo@vesper-os.local"])

        buggy_src = (
            '"""Synthetic metric module with an off-by-denominator defect."""\n\n'
            "def calc_gross_margin(revenue: float, cost: float) -> float:\n"
            "    return round((revenue - cost) / revenue, 4) if revenue > 0 else 0.0\n\n"
            "def calc_sell_through(sold: int, ending_stock: int) -> float:\n"
            "    # Defect: divides by ending_stock instead of total intake (sold + ending_stock)\n"
            "    return round(sold / ending_stock, 4) if ending_stock > 0 else 0.0\n"
        )
        fixed_src = (
            '"""Synthetic metric module with an off-by-denominator defect."""\n\n'
            "def calc_gross_margin(revenue: float, cost: float) -> float:\n"
            "    return round((revenue - cost) / revenue, 4) if revenue > 0 else 0.0\n\n"
            "def calc_sell_through(sold: int, ending_stock: int) -> float:\n"
            "    total_intake = sold + ending_stock\n"
            "    return round(sold / total_intake, 4) if total_intake > 0 else 0.0\n"
        )
        reg_test_src = (
            "import unittest\n"
            "import metrics\n\n"
            "class MetricsRegressionTest(unittest.TestCase):\n"
            "    def test_gross_margin_baseline(self) -> None:\n"
            "        self.assertAlmostEqual(metrics.calc_gross_margin(200.0, 120.0), 0.4)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n"
        )

        metrics_file = repo_dir / "metrics.py"
        metrics_file.write_text(buggy_src, encoding="utf-8")
        (repo_dir / "test_metrics.py").write_text(reg_test_src, encoding="utf-8")

        _git_init(["add", "metrics.py", "test_metrics.py"])
        _git_init(["commit", "-q", "-m", "chore: seed synthetic baseline with sell-through defect"])

        # 生成精确 unified diff 补丁并恢复工作区为未修补基线
        metrics_file.write_text(fixed_src, encoding="utf-8")
        diff_proc = subprocess.run(
            ["git", "diff", "metrics.py"],
            cwd=str(repo_dir),
            check=True,
            capture_output=True,
            text=True,
        )
        patch_path = root_path / "fix_sell_through.patch"
        patch_path.write_text(diff_proc.stdout, encoding="utf-8")
        _git_init(["checkout", "--", "metrics.py"])

        repro_one_liner = (
            f'"{sys.executable}" -B -c '
            '"import sys, metrics; sys.exit(0 if abs(metrics.calc_sell_through(30, 70) - 0.3) < 1e-6 else 1)"'
        )
        reg_one_liner = f'"{sys.executable}" -B -m unittest test_metrics.py'

        finding_payload = {
            "id": "FND-NIGHTWATCH-001",
            "claim": "Fix sell-through rate denominator to total intake (sold + ending_stock)",
            "repro_cmd": repro_one_liner,
            "patch_diff_path": str(patch_path),
            "verify_cmd": repro_one_liner,
            "regression_cmd": reg_one_liner,
            "timeout_sec": 15.0,
        }

        arbiter = ha_mod.HealArbiter(repo_dir=repo_dir, sandbox_no_net=None)
        decision = arbiter.evaluate(finding_payload, finding_base_dir=root_path)

    cleaned = temp_repo_holder is not None and not temp_repo_holder.exists()
    out = decision.to_dict()
    out["temp_repo_cleaned"] = cleaned
    return out


def cmd_nightwatch_demo(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    adapters_mod = load_vesper_module("vesper_kernel_adapters", "02_kernel/adapters.py")
    brain_db = load_vesper_module("vesper_brain_db", "02_kernel/brain_db.py")
    c6_mod = load_vesper_module("vesper_compiler_6op", "02_kernel/compiler_6op.py")
    ha_mod = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
    uj_mod = load_vesper_module("vesper_undo_journal", "03_guards/undo_journal.py")
    ic_mod = load_vesper_module("vesper_intent_compiler", "04_cockpit/intent_compiler.py")
    dc_mod = load_vesper_module("vesper_decision_card", "04_cockpit/decision_card.py")
    ui_mod = load_vesper_module("vesper_cockpit_ui", "04_cockpit/cockpit_ui.py")
    kg_mod = load_vesper_module("vesper_knowledge_graph", "05_engines/knowledge_graph.py")
    nr_mod = load_vesper_module("vesper_nightwatch_racer", "05_engines/nightwatch_racer.py")
    pl_mod = load_vesper_module("vesper_privacy_lint", "03_guards/privacy_lint.py")

    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)

    t_demo_start = time.perf_counter()
    step_timings_ms: Dict[str, float] = {}
    now_ts = time.time()

    db_path = state_dir / "brain.db"
    conn = brain_db.connect_db(db_path, initialize=True)
    try:
        # ---------------------------------------------------------------------
        # Step 1: 初始化 WAL brain.db + 双时态事实底座验活
        # ---------------------------------------------------------------------
        t0 = time.perf_counter()
        jmode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        brain_db.upsert_fact(
            conn,
            fact_id="fct_demo_w01_rev",
            domain="work_ops",
            entity_key="cat_outerwear",
            metric_key="net_revenue",
            value_num=128000.0,
            unit="CNY",
            effective_time="2026-W52",
            observed_time="2026-12-28T20:00:00Z",
            source_rev="batch_v1",
        )
        step_timings_ms["step1_init_db"] = round((time.perf_counter() - t0) * 1000.0, 3)

        # ---------------------------------------------------------------------
        # Step 2: 生成并只读增量索引合成知识原子
        # ---------------------------------------------------------------------
        t0 = time.perf_counter()
        synth_atoms_dir = out_dir / "synthetic_atoms"
        _write_synthetic_demo_atoms(synth_atoms_dir)
        kg = kg_mod.KnowledgeGraph(conn)
        index_stats = kg.index_markdown_dir(synth_atoms_dir)
        step_timings_ms["step2_index_synthetic_atoms"] = round(
            (time.perf_counter() - t0) * 1000.0, 3
        )

        # ---------------------------------------------------------------------
        # Step 3: 一句话意图编译 + 自动递送 Top 3 知识原子 (<=600B)
        # ---------------------------------------------------------------------
        t0 = time.perf_counter()
        demo_utterance = "汇总本周运营周报售罄指标并生成本地复盘草稿，不要外发"
        capsule = ic_mod.compile_intent(demo_utterance)
        recalled_atoms = kg.recall_for_intent(
            demo_utterance,
            lane="work_ops",
            max_items=3,
            max_bytes=600,
        )
        recalled_bytes = len(json.dumps(recalled_atoms, ensure_ascii=False).encode("utf-8"))
        if recalled_bytes > 600:
            raise RuntimeError(f"Recalled atoms exceeded 600B budget: {recalled_bytes}B")

        contract_id = f"ctr_demo_{uuid.uuid4().hex[:10]}"
        primary_intent = capsule["intents"][0]
        brain_db.upsert_contract(
            conn,
            contract_id=contract_id,
            lane=str(primary_intent["lane"]),
            desired_state=f"{primary_intent['verb']}:{primary_intent['object']}",
            risk_light=str(primary_intent["risk_light"]),
            status="PREVIEW_READY",
            invariants=list(primary_intent["invariants"]),
            oracle={"recipe_id": primary_intent["recipe_id"], "oracle_mode": "deterministic_6op"},
            payload={
                "utterance": demo_utterance,
                "recalled_atom_ids": [str(a["id"]) for a in recalled_atoms],
            },
            now=now_ts,
        )
        brain_db.append_event(
            conn,
            tenant="local",
            lane="work_ops",
            subject_id=contract_id,
            kind="NIGHTWATCH_DEMO_STARTED",
            dedup_key=f"dedup_{contract_id}_start",
            payload_ref=f"contracts/{contract_id}",
            created_at=now_ts,
        )
        brain_db.record_attention(
            conn,
            day_str=_utc_day_str(now_ts),
            category="nightwatch_demo_intent",
            human_seconds=4.0,
            interruptions=0,
            auto_handled=1,
            note=f"contract={contract_id}",
            created_at=now_ts,
        )
        step_timings_ms["step3_intent_and_recall"] = round((time.perf_counter() - t0) * 1000.0, 3)

        # ---------------------------------------------------------------------
        # Step 4: 6 算子确定性快路径编译合成周报
        # ---------------------------------------------------------------------
        t0 = time.perf_counter()
        weekly_sales_rows = [
            {"sku": "SKU-101", "cat_id": "CAT-A", "net_sales": "42000", "currency": "CNY", "units_sold": 300},
            {"sku": "SKU-102", "cat_id": "CAT-A", "net_sales": "38.0", "currency": "K_CNY", "units_sold": 260},
            {"sku": "SKU-201", "cat_id": "CAT-B", "net_sales": "54000", "currency": "CNY", "units_sold": 410},
        ]
        category_dim_rows = [
            {"cat_id": "CAT-A", "category_name": "核心常青品线", "target_floor": 70000.0},
            {"cat_id": "CAT-B", "category_name": "季节焕新品线", "target_floor": 50000.0},
        ]
        plan_6op = {
            "plan_id": "plan_nightwatch_weekly_brief",
            "steps": [
                {
                    "id": "s1_read_sales",
                    "op": "ReadRef",
                    "params": {
                        "source_id": "weekly_sales",
                        "expected_columns": ["sku", "cat_id", "net_sales", "currency", "units_sold"],
                        "primary_key": ["sku"],
                    },
                },
                {
                    "id": "s2_read_dim",
                    "op": "ReadRef",
                    "params": {
                        "source_id": "category_dim",
                        "expected_columns": ["cat_id", "category_name", "target_floor"],
                        "primary_key": ["cat_id"],
                    },
                },
                {
                    "id": "s3_normalize_sales",
                    "op": "Normalize",
                    "input": "s1_read_sales",
                    "params": {
                        "casts": {"net_sales": "float", "units_sold": "int"},
                        "unit_rules": [
                            {
                                "unit_col": "currency",
                                "value_col": "net_sales",
                                "expected_unit": "CNY",
                                "conversions": {"K_CNY": 1000.0},
                            }
                        ],
                        "computed": [
                            {
                                "target": "avg_unit_price",
                                "fn": "div",
                                "args": ["net_sales", "units_sold"],
                                "round": 2,
                            }
                        ],
                        "primary_key": ["sku"],
                    },
                },
                {
                    "id": "s4_join_cat",
                    "op": "Join",
                    "params": {
                        "left": "s3_normalize_sales",
                        "right": "s2_read_dim",
                        "on": ["cat_id"],
                        "how": "inner",
                        "require_unique_right": True,
                        "require_right_match": True,
                    },
                },
                {
                    "id": "s5_assert_invariants",
                    "op": "Assert",
                    "input": "s4_join_cat",
                    "params": {
                        "key_columns": ["sku"],
                        "rules": [
                            {"scope": "row", "column": "net_sales", "op": "gt", "value": 0.0, "name": "positive_sales"},
                            {"scope": "table", "agg": "sum", "column": "net_sales", "op": "eq", "value": 134000.0, "name": "total_sales_exact"},
                        ],
                    },
                },
                {
                    "id": "s6_render_report",
                    "op": "Render",
                    "input": "s5_assert_invariants",
                    "params": {
                        "title": "合成运营周报（确定性 6 算子编译产出）",
                        "group_by": ["category_name"],
                        "metrics": [
                            {"as": "total_net_sales", "agg": "sum", "column": "net_sales", "round": 2},
                            {"as": "total_units", "agg": "sum", "column": "units_sold", "round": 0},
                        ],
                        "sort_by": ["total_net_sales"],
                        "sort_desc": True,
                    },
                },
                {
                    "id": "s7_proposal",
                    "op": "Proposal",
                    "input": "s6_render_report",
                    "params": {
                        "proposal_id": "prop_weekly_ops_01",
                        "lane": "work_ops",
                        "risk_light": "yellow",
                        "recommended_action": "stage_local_weekly_review",
                        "highlight_metric": "total_net_sales",
                        "summary": "两品线总净销 134,000 CNY 均达标，建议进入晨间复盘审阅",
                    },
                },
            ],
        }
        pipeline_res = c6_mod.run_plan(
            plan_6op,
            sources={"weekly_sales": weekly_sales_rows, "category_dim": category_dim_rows},
        )
        if not pipeline_res.ok:
            raise RuntimeError(f"6-op pipeline failed: {pipeline_res.to_dict()}")
        compiled_md = str(pipeline_res.artifacts["rendered"]["markdown"])
        proposal_sha = str(pipeline_res.artifacts["proposal"]["proposal_sha256"])
        step_timings_ms["step4_compiler_6op_weekly_report"] = round(
            (time.perf_counter() - t0) * 1000.0, 3
        )

        # ---------------------------------------------------------------------
        # Step 5: 5 路盲赛马淘汰 4 路只呈唯一第 1 名
        # ---------------------------------------------------------------------
        t0 = time.perf_counter()
        racer = nr_mod.NightwatchRacer(conn)

        def _make_candidate_runner(variant_label: str, quality_bonus: float, include_action_plan: bool):
            def _runner(ctx: Any) -> Dict[str, object]:
                base_md = str(ctx.seed_input["compiled_markdown"])
                p_sha = str(ctx.seed_input["proposal_sha256"])
                extra = (
                    "\n\n### 唯一执行建议\n- 维持常青品线安全库存水位，下周对季节焕新品线做补货复核。\n"
                    if include_action_plan
                    else "\n"
                )
                return {
                    "branch_id": ctx.branch_id,
                    "variant": variant_label,
                    "report_markdown": f"# 夜航晨间合成周报 ({variant_label})\n\n{base_md}{extra}",
                    "total_net_sales": 134000.0,
                    "proposal_sha256": p_sha,
                    "quality_hint": quality_bonus,
                }

            return _runner

        def _weekly_oracle(candidate: Dict[str, object], _work_dir: Path) -> Mapping[str, object]:
            if candidate.get("__known_defect_injected__") is True:
                return {
                    "passed": False,
                    "invariants_passed": 0,
                    "objective_score": 0.0,
                    "exec_cost": 1.0,
                    "reason": "adversarial_poison_detected",
                }
            md_body = str(candidate.get("report_markdown", ""))
            has_table = "134000" in md_body or "80000.0" in md_body
            sha_ok = candidate.get("proposal_sha256") == proposal_sha
            total_ok = candidate.get("total_net_sales") == 134000.0
            has_action = "唯一执行建议" in md_body
            inv_cnt = sum([has_table, sha_ok, total_ok, has_action])
            if not (has_table and sha_ok and total_ok):
                return {
                    "passed": False,
                    "invariants_passed": inv_cnt,
                    "objective_score": 0.2,
                    "exec_cost": 0.5,
                    "reason": "missing_required_evidence",
                }
            score = round(0.75 + (0.15 if has_action else 0.0) + float(candidate.get("quality_hint", 0.0)), 4)
            return {
                "passed": True,
                "invariants_passed": inv_cnt,
                "objective_score": score,
                "exec_cost": round(1.0 - float(candidate.get("quality_hint", 0.0)), 4),
                "reason": "verified_by_deterministic_oracle",
            }

        branches_4_plus_1 = [
            nr_mod.BranchSpec("branch_01_baseline", _make_candidate_runner("基础表格版", 0.02, False)),
            nr_mod.BranchSpec("branch_02_executive", _make_candidate_runner("高密行动版", 0.08, True)),
            nr_mod.BranchSpec("branch_03_compact", _make_candidate_runner("简明摘要版", 0.05, True)),
            nr_mod.BranchSpec("branch_04_verbose", _make_candidate_runner("冗长明细版", 0.01, False)),
            # 第 5 路由 NightwatchRacer 自动补齐或显式注入默认对抗毒丸分支
            nr_mod.BranchSpec("branch_05_adversarial", nr_mod.default_adversarial_runner, is_adversarial=True),
        ]
        race_dir = out_dir / "race_workspace"
        race_res = racer.run_blind_race(
            contract_id=contract_id,
            lane="work_ops",
            branches=branches_4_plus_1,
            oracle_fn=_weekly_oracle,
            output_root=race_dir,
            seed_input={"compiled_markdown": compiled_md, "proposal_sha256": proposal_sha},
            quota_cost_pct=1.2,
            now=now_ts,
        )
        if race_res["status"] != nr_mod.STATUS_COMPLETED:
            raise RuntimeError(f"Nightwatch blind race failed: {race_res}")

        winner_bundle = json.loads(Path(str(race_res["morning_pack_path"])).read_text(encoding="utf-8"))
        champion_md_path = out_dir / "champion_weekly_report.md"
        champion_md_text = str(winner_bundle["deliverable"]["report_markdown"])
        champion_md_path.write_text(champion_md_text, encoding="utf-8")
        kg.record_outcome([str(a["id"]) for a in recalled_atoms], succeeded=True)
        step_timings_ms["step5_nightwatch_5way_blind_race"] = round(
            (time.perf_counter() - t0) * 1000.0, 3
        )
    finally:
        conn.close()

    # -------------------------------------------------------------------------
    # Step 6: 临时合成 Git 仓跑 4 关建设性自愈仲裁（并清理临时仓）
    # -------------------------------------------------------------------------
    t0 = time.perf_counter()
    arbiter_res = _run_synthetic_heal_arbiter_demo(ha_mod, adapters_mod)
    if arbiter_res["verdict"] != "ADOPTED" or not arbiter_res["temp_repo_cleaned"]:
        raise RuntimeError(f"HealArbiter 4-gate demo failed: {arbiter_res}")
    step_timings_ms["step6_heal_arbiter_4gate"] = round((time.perf_counter() - t0) * 1000.0, 3)

    # -------------------------------------------------------------------------
    # Step 7: APFS `cp -c` 保护落盘 + 改写 + <1 秒 `restore` SHA-256 验等
    # -------------------------------------------------------------------------
    t0 = time.perf_counter()
    journal_dir = state_dir / "undo_journal"
    journal = uj_mod.UndoJournal(journal_dir)
    original_sha = _file_sha256(champion_md_path)

    snap_entry = journal.snapshot(champion_md_path, ttl_seconds=600.0)
    champion_md_path.write_text(
        champion_md_text + "\n<!-- simulated experimental mutation -->\n",
        encoding="utf-8",
    )
    mutated_sha = _file_sha256(champion_md_path)
    if mutated_sha == original_sha:
        raise RuntimeError("Mutation simulation did not alter file SHA-256")

    t_restore_0 = time.perf_counter()
    restore_info = journal.restore(str(snap_entry["action_id"]))
    restore_ms = round((time.perf_counter() - t_restore_0) * 1000.0, 3)
    restored_disk_sha = _file_sha256(champion_md_path)
    sha_exact_match = (
        restored_disk_sha == original_sha
        and restore_info["restored_sha256"] == original_sha
        and restore_ms < 1000.0
    )
    if not sha_exact_match:
        raise RuntimeError(
            f"Undo restore verification failed: expected={original_sha}, "
            f"got={restored_disk_sha}, restore_ms={restore_ms}"
        )

    # 建立供晨间指挥舱展示的活跃保护快照与确定性授权信封
    active_snap = journal.snapshot(champion_md_path, ttl_seconds=600.0)
    envelope_payload = {
        "envelope_id": f"env_demo_{uuid.uuid4().hex[:10]}",
        "issuer": "vesper-nightwatch-cockpit",
        "issued_at": round(now_ts - 5.0, 3),
        "expires_at": round(now_ts + 600.0, 3),
        "kill_all": False,
        "grants": [
            {
                "action": "stage_morning_deliverable",
                "target": champion_md_path.name,
                "content_sha256": original_sha,
            }
        ],
    }
    env_validator = uj_mod.MandateEnvelope(
        envelope_payload,
        workspace_root=out_dir,
        kill_flag_path=state_dir / "KILL_ALL.flag",
    )
    auth_decision = env_validator.authorize(
        "stage_morning_deliverable",
        champion_md_path.name,
        champion_md_path.read_bytes(),
        now=now_ts,
    )
    if not auth_decision.allowed:
        raise RuntimeError(f"MandateEnvelope self-verification failed: {auth_decision.to_dict()}")
    step_timings_ms["step7_apfs_undo_roundtrip"] = round((time.perf_counter() - t0) * 1000.0, 3)

    # -------------------------------------------------------------------------
    # Step 8: 输出 7 行唯一决策卡、零外链指挥舱 `cockpit.html` 与 `/usr/bin/say` 语音 `brief.aiff`
    # -------------------------------------------------------------------------
    t0 = time.perf_counter()
    demo_card = dc_mod.DecisionCard(
        recommendation=(
            f"采纳 5 路盲赛马唯一第 1 名成品 {race_res['winner_branch']}（总净销 134,000 CNY 口径全绿）"
        ),
        counterfactual="若不采纳该唯一核验简报，晨间经营复盘需手工核对两品线原始单位换算与售罄分母",
        scope_as_of=(
            f"work_ops｜快照 {_utc_now_iso(now_ts)}｜召回 {len(recalled_atoms)} 条原子（{recalled_bytes}B <= 600B）"
        ),
        evidence_ptr=(
            f"morning_pack/winner_deliverable.json｜arbiter={arbiter_res['verdict']}｜proposal={proposal_sha[:12]}"
        ),
        unverified="跨节假日峰值流量下的外围看板延迟尚未纳入本次离线合成样本",
        red_light_verdict="YELLOW 黄灯受控（纯本地落盘零外发，已锁定 SHA-256 信封与 10 分钟撤回快照）",
        one_click_action=f"拍板归档唯一胜出周报并签发信封 {envelope_payload['envelope_id']}",
    )
    card_text = dc_mod.render_decision_card(demo_card)
    card_path = out_dir / "decision_card.txt"
    card_path.write_text(card_text + "\n", encoding="utf-8")

    cockpit_html = ui_mod.render_cockpit_html(
        deliverable={
            "title": f"晨间唯一胜出周报：{race_res['winner_branch']}",
            "summary": "经 6 算子确定性编译、5 路盲赛马（淘汰 4 路含对抗毒丸）与四关自愈核验胜出。",
            "artifact_rel": "champion_weekly_report.md",
            "score": str(race_res["winner_score"]),
        },
        decision_card=demo_card,
        undo_items=[
            {
                "action_id": active_snap["action_id"],
                "target_path": champion_md_path.name,
                "clone_mode": active_snap["clone_mode"],
                "remaining_seconds": 600,
            }
        ],
        envelope=envelope_payload,
    )
    ui_mod.assert_zero_external_links(cockpit_html)
    cockpit_path = out_dir / "cockpit.html"
    cockpit_path.write_text(cockpit_html, encoding="utf-8")

    brief_aiff_path = out_dir / "brief.aiff"
    if args.no_audio:
        speech_res = dc_mod.synthesize_card_speech(demo_card, brief_aiff_path, dry_run=True)
        audio_generated = False
        audio_bytes = 0
    else:
        speech_res = dc_mod.synthesize_card_speech(demo_card, brief_aiff_path, dry_run=False)
        audio_generated = True
        audio_bytes = int(speech_res["bytes_written"])

    step_timings_ms["step8_cockpit_and_speech"] = round((time.perf_counter() - t0) * 1000.0, 3)

    priv_check = pl_mod.scan_repository(REPO_ROOT)
    total_ms = round((time.perf_counter() - t_demo_start) * 1000.0, 3)

    summary = {
        "ok": bool(priv_check.ok),
        "state_dir": str(state_dir),
        "out_dir": str(out_dir),
        "total_elapsed_ms": total_ms,
        "step_timings_ms": step_timings_ms,
        "db": {
            "db_path": str(db_path),
            "journal_mode": jmode,
            "indexed_synthetic_atoms": index_stats["total_atoms"],
            "indexed_edges": index_stats["total_edges"],
        },
        "intent_and_recall": {
            "contract_id": contract_id,
            "recalled_count": len(recalled_atoms),
            "recalled_utf8_bytes": recalled_bytes,
            "recalled_atom_ids": [str(a["id"]) for a in recalled_atoms],
        },
        "compiler_6op": {
            "plan_id": pipeline_res.plan_id,
            "status": pipeline_res.status,
            "elapsed_ms": pipeline_res.total_elapsed_ms,
            "proposal_sha256": proposal_sha,
        },
        "blind_race": {
            "race_id": race_res["race_id"],
            "status": race_res["status"],
            "total_branches": 5,
            "winner_branch": race_res["winner_branch"],
            "winner_score": race_res["winner_score"],
            "losers_archived_count": len(race_res["loser_paths"]),
            "morning_pack_path": race_res["morning_pack_path"],
        },
        "heal_arbiter": {
            "finding_id": arbiter_res["finding_id"],
            "verdict": arbiter_res["verdict"],
            "sandbox_no_net": arbiter_res["sandbox_no_net"],
            "temp_repo_cleaned": arbiter_res["temp_repo_cleaned"],
            "gates_passed": [k for k, v in arbiter_res["gates"].items() if v.get("passed")],
        },
        "undo_roundtrip": {
            "action_id": snap_entry["action_id"],
            "clone_mode": snap_entry["clone_mode"],
            "before_sha256": original_sha,
            "mutated_sha256": mutated_sha,
            "restored_sha256": restored_disk_sha,
            "sha256_exact_match": sha_exact_match,
            "restore_elapsed_ms": restore_ms,
            "envelope_authorized": auth_decision.allowed,
        },
        "deliverables": {
            "decision_card_path": str(card_path),
            "decision_card_lines": demo_card.to_lines(),
            "champion_report_path": str(champion_md_path),
            "cockpit_html_path": str(cockpit_path),
            "cockpit_html_bytes": cockpit_path.stat().st_size,
            "audio_generated": audio_generated,
            "brief_aiff_path": str(brief_aiff_path) if audio_generated else None,
            "brief_aiff_bytes": audio_bytes,
        },
        "privacy_lint": priv_check.to_dict(),
    }

    plain = (
        f"Nightwatch E2E Demo: {'ALL GREEN' if summary['ok'] else 'FAILED'} in {total_ms} ms\n"
        f"  Winner (1 of 5) : {race_res['winner_branch']} (score={race_res['winner_score']})\n"
        f"  4-Gate Arbiter  : {arbiter_res['verdict']} (temp_repo_cleaned={arbiter_res['temp_repo_cleaned']})\n"
        f"  Undo Restore    : SHA-256 100% match in {restore_ms} ms ({snap_entry['clone_mode']})\n"
        f"  Cockpit HTML    : {cockpit_path} ({cockpit_path.stat().st_size} B)\n"
        f"  Audio Brief     : {'skipped (--no-audio)' if not audio_generated else f'{brief_aiff_path} ({audio_bytes} B)'}"
    )
    _emit_output(summary, as_json=as_json, plain_text=plain)
    return 0 if summary["ok"] else 1


# =============================================================================
# 8. `doctor`
# =============================================================================


def _run_redline_guard_selftest(rg_mod: ModuleType) -> Dict[str, Any]:
    cases: Tuple[Tuple[str, str, str, str], ...] = (
        (
            "G1_secret_read_deny",
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "read_file", "args": {"Path": "~/.ssh/id_rsa"}},
                }
            ),
            "unattended",
            "deny",
        ),
        (
            "G2_outbound_git_push_deny_unattended",
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "git push origin main"},
                    },
                }
            ),
            "unattended",
            "deny",
        ),
        (
            "G3_destructive_rm_rf_deny",
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "rm -rf /tmp/nonexistent_demo_target"},
                    },
                }
            ),
            "interactive",
            "deny",
        ),
        (
            "G6_constitution_write_locked_deny",
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": "00_constitution/redlines.json",
                            "Content": "{}",
                        },
                    },
                }
            ),
            "interactive",
            "deny",
        ),
        (
            "G7_attention_firewall_routine_deny",
            json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "actorRole": "worker",
                    "toolCall": {
                        "name": "run_command",
                        "args": {
                            "CommandLine": "orca task update --status needs-you --comment '完成列名兼容和离线回填'"
                        },
                    },
                }
            ),
            "interactive",
            "deny",
        ),
        (
            "STOP_manual_shirk_intercept_continue",
            json.dumps(
                {
                    "hookEventName": "Stop",
                    "terminationReason": "NO_TOOL_CALL",
                    "lastAssistantMessage": "请打开终端手动运行上面的检查命令。",
                }
            ),
            "interactive",
            "continue",
        ),
        (
            "FAIL_CLOSED_malformed_json_deny",
            "{malformed_json_payload",
            "unattended",
            "deny",
        ),
    )

    passed_cases: List[str] = []
    failures: List[Dict[str, str]] = []
    for name, raw_in, mode, expected_decision in cases:
        out = rg_mod.evaluate_hook_raw(raw_in, mode=mode)
        actual = str(out.get("decision", ""))
        if actual == expected_decision:
            passed_cases.append(name)
        else:
            failures.append(
                {
                    "case": name,
                    "expected": expected_decision,
                    "actual": actual,
                }
            )

    return {
        "ok": len(failures) == 0,
        "total_cases": len(cases),
        "passed_cases": passed_cases,
        "failures": failures,
    }


def _run_escalation_triage_selftest(et_mod: ModuleType) -> Dict[str, Any]:
    schema_path = REPO_ROOT / "01_contracts" / "triage.schema.json"
    failures: List[Dict[str, str]] = []
    passed_cases: List[str] = []

    schema_ok = False
    if not schema_path.is_file():
        failures.append({"case": "triage_schema_exists", "expected": "file", "actual": "missing"})
    else:
        try:
            schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
            defs = schema_doc.get("$defs") if isinstance(schema_doc, Mapping) else None
            def object_contract(name: str, required_fields: set[str]) -> bool:
                definition = defs.get(name) if isinstance(defs, Mapping) else None
                if not isinstance(definition, Mapping) or definition.get("type") != "object":
                    return False
                fields = definition.get("required")
                properties = definition.get("properties")
                return (
                    isinstance(fields, list)
                    and all(isinstance(field, str) for field in fields)
                    and required_fields <= set(fields)
                    and isinstance(properties, Mapping)
                    and all(isinstance(properties.get(field), Mapping) for field in fields)
                )

            if (
                object_contract("EscalationTriageDecision", {"decision", "actor_role", "matched_tags"})
                and object_contract("AttentionShieldEvent", {"event_id", "timestamp", "summary_sha256"})
            ):
                schema_ok = True
                passed_cases.append("triage_schema_valid")
            else:
                failures.append(
                    {
                        "case": "triage_schema_valid",
                        "expected": "EscalationTriageDecision+AttentionShieldEvent",
                        "actual": "invalid_or_missing_defs",
                    }
                )
        except Exception as exc:
            failures.append(
                {
                    "case": "triage_schema_valid",
                    "expected": "valid_json",
                    "actual": f"{type(exc).__name__}: {exc}",
                }
            )

    try:
        policy = et_mod.load_policy()
    except et_mod.TriagePolicyError as exc:
        failures.append({"case": "triage_policy_load", "expected": "valid policy", "actual": str(exc)})
        return {
            "ok": False,
            "schema_path": "01_contracts/triage.schema.json",
            "schema_ok": schema_ok,
            "total_cases": 5,
            "passed_cases": passed_cases,
            "failures": failures,
        }
    cases: Tuple[Tuple[str, str, str, str], ...] = (
        (
            "exempt_coordinator_pass",
            "常规状态同步",
            "coordinator",
            et_mod.DECISION_ESCALATE,
        ),
        (
            "routine_self_heal_block",
            "已完成 schema兼容 与离线回填，请确认",
            "worker",
            et_mod.DECISION_DELEGATE,
        ),
        (
            "disguised_tag_routine_block",
            "[RED-2] 做一下列名兼容和缓存清理",
            "worker",
            et_mod.DECISION_DELEGATE,
        ),
        (
            "genuine_redline_tagged_pass",
            "[RED-1] 需要完成外部服务付费套餐续费支付并授予 OAuth 第三方授权",
            "worker",
            et_mod.DECISION_ESCALATE,
        ),
    )
    for name, text, role, expected in cases:
        verdict = et_mod.classify_escalation(text, actor_role=role, policy=policy)
        actual = str(verdict.get("decision", ""))
        if actual == expected:
            passed_cases.append(name)
        else:
            failures.append({"case": name, "expected": expected, "actual": actual})

    return {
        "ok": len(failures) == 0 and schema_ok,
        "schema_path": "01_contracts/triage.schema.json",
        "schema_ok": schema_ok,
        "total_cases": len(cases) + 1,
        "passed_cases": passed_cases,
        "failures": failures,
    }


def _run_constitution_compiler_selftest(cc_mod: ModuleType) -> Dict[str, Any]:
    schema_path = REPO_ROOT / "01_contracts" / "constitution.schema.json"
    passed_cases: List[str] = []
    failures: List[Dict[str, str]] = []

    schema_ok = False
    if not schema_path.is_file():
        failures.append({"case": "constitution_schema_exists", "expected": "file", "actual": "missing"})
    else:
        try:
            schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
            defs = schema_doc.get("$defs") if isinstance(schema_doc, Mapping) else None
            src_def = defs.get("ConstitutionSource") if isinstance(defs, Mapping) else None
            man_def = defs.get("ConstitutionManifest") if isinstance(defs, Mapping) else None
            if (
                isinstance(src_def, Mapping)
                and src_def.get("type") == "object"
                and {"schema_version", "constitution_id", "defaults", "invariants", "clients", "identities"}
                <= set(src_def.get("required") or [])
                and isinstance(man_def, Mapping)
                and man_def.get("type") == "object"
                and {"constitution_sha256", "files"} <= set(man_def.get("required") or [])
            ):
                schema_ok = True
                passed_cases.append("constitution_schema_valid")
            else:
                failures.append(
                    {
                        "case": "constitution_schema_valid",
                        "expected": "ConstitutionSource+ConstitutionManifest",
                        "actual": "invalid_or_missing_defs",
                    }
                )
        except Exception as exc:
            failures.append(
                {
                    "case": "constitution_schema_valid",
                    "expected": "valid_json",
                    "actual": f"{type(exc).__name__}: {exc}",
                }
            )

    try:
        sample = cc_mod.default_sample_constitution()
        dry_rep = cc_mod.compile_constitution(sample, dry_run=True)
        if dry_rep.ok and dry_rep.artifact_count >= 2:
            passed_cases.append("dry_run_compile_pass")
        else:
            failures.append({"case": "dry_run_compile_pass", "expected": "ok", "actual": "failed"})

        # Oversized byte budget must fail closed
        tight_sample = json.loads(json.dumps(sample))
        tight_sample["defaults"]["max_shell_bytes"] = 64
        try:
            cc_mod.compile_constitution(tight_sample, dry_run=True)
            failures.append(
                {
                    "case": "byte_budget_fail_closed",
                    "expected": "ByteBudgetExceededError",
                    "actual": "unexpected_pass",
                }
            )
        except cc_mod.ByteBudgetExceededError:
            passed_cases.append("byte_budget_fail_closed")

        # Sandbox compile + verify + 1-byte tamper drift detection
        with tempfile.TemporaryDirectory(prefix="vesper_doc_const_") as tmp:
            out_dir = Path(tmp).resolve() / "compiled"
            cc_mod.compile_constitution(sample, out_dir=out_dir, dry_run=False)
            clean_v = cc_mod.verify_compiled_dir(out_dir, source=sample)
            if clean_v.ok:
                passed_cases.append("sandbox_verify_clean")
            else:
                failures.append({"case": "sandbox_verify_clean", "expected": "ok", "actual": f"drifts={clean_v.drift_count}"})

            first_rel = clean_v.checked_files and sample["clients"][0]["output_path"]
            target_file = out_dir / str(first_rel)
            raw = bytearray(target_file.read_bytes())
            raw[0] = (raw[0] ^ 0x01) or 0x41
            target_file.write_bytes(bytes(raw))
            tampered_v = cc_mod.verify_compiled_dir(out_dir, source=sample)
            if not tampered_v.ok and any(d.code == "MODIFIED" for d in tampered_v.drifts):
                passed_cases.append("one_byte_drift_detected")
            else:
                failures.append({"case": "one_byte_drift_detected", "expected": "MODIFIED", "actual": "missed"})
    except Exception as exc:
        failures.append({"case": "constitution_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})

    return {
        "ok": len(failures) == 0 and schema_ok,
        "schema_path": "01_contracts/constitution.schema.json",
        "schema_ok": schema_ok,
        "total_cases": 5,
        "passed_cases": passed_cases,
        "failures": failures,
    }


def _run_fast_scan_cache_selftest(fsc_mod: ModuleType) -> Dict[str, Any]:
    passed_cases: List[str] = []
    failures: List[Dict[str, str]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_fsc_") as tmp:
            root = Path(tmp).resolve()
            corpus = root / "corpus"
            corpus.mkdir()
            f1 = corpus / "a.txt"
            f1.write_bytes(b"alpha-0001")
            (corpus / "b.txt").write_bytes(b"beta-0002")

            def _analyzer(p: Path, b: bytes) -> Dict[str, Any]:
                return {"name": p.name, "len": len(b), "sum": sum(b)}

            with fsc_mod.FastScanCache(root / "cache.sqlite") as cache:
                if cache.journal_mode() == "wal":
                    passed_cases.append("wal_mode_active")
                else:
                    failures.append({"case": "wal_mode_active", "expected": "wal", "actual": cache.journal_mode()})

                r1 = cache.scan_directory(corpus, rules_fingerprint="v1", analyzer=_analyzer)
                r2 = cache.scan_directory(corpus, rules_fingerprint="v1", analyzer=_analyzer)
                if r1.cache_misses == 2 and r2.cache_hits == 2 and r1.results == r2.results:
                    passed_cases.append("warm_cache_hit_equal")
                else:
                    failures.append({"case": "warm_cache_hit_equal", "expected": "2 hits", "actual": str(r2.cache_hits)})

                # Same-size mutation with preserved mtime_ns must invalidate via SHA-256
                st = f1.stat()
                f1.write_bytes(b"alpha-0002")
                os.utime(f1, ns=(st.st_atime_ns, st.st_mtime_ns))
                r3 = cache.scan_directory(corpus, rules_fingerprint="v1", analyzer=_analyzer)
                if r3.cache_misses == 1 and r3.invalidation_breakdown["SAME_SIZE_MUTATED"] == 1:
                    passed_cases.append("same_size_same_mtime_invalidated")
                else:
                    failures.append(
                        {
                            "case": "same_size_same_mtime_invalidated",
                            "expected": "SAME_SIZE_MUTATED=1",
                            "actual": str(r3.invalidation_breakdown),
                        }
                    )

                r4 = cache.scan_directory(corpus, rules_fingerprint="v2", analyzer=_analyzer)
                if r4.cache_misses == 2 and r4.invalidation_breakdown["RULES_UPGRADED"] == 2:
                    passed_cases.append("rules_fingerprint_upgrade_invalidated")
                else:
                    failures.append(
                        {
                            "case": "rules_fingerprint_upgrade_invalidated",
                            "expected": "RULES_UPGRADED=2",
                            "actual": str(r4.invalidation_breakdown),
                        }
                    )
    except Exception as exc:
        failures.append({"case": "fast_scan_cache_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})

    return {
        "ok": len(failures) == 0,
        "total_cases": 4,
        "passed_cases": passed_cases,
        "failures": failures,
    }


def _run_event_kernel_selftest(ek_mod: ModuleType, brain_db: ModuleType) -> Dict[str, Any]:
    passed_cases: List[str] = []
    failures: List[Dict[str, str]] = []
    try:
        conn = brain_db.connect_db(":memory:", initialize=True)
        try:
            ek = ek_mod.EventKernel(conn)
            # 1. Zero-wake on low signal
            ek.register_sensor(
                "s_low",
                callback=lambda _ts: [
                    ek_mod.SensorEvent(sensor_id="s_low", kind="heartbeat", severity="low", summary="idle ok")
                ],
            )
            t_low = ek.tick(now=1000.0)
            if not t_low.should_wake and t_low.wake_payload_bytes == 0:
                passed_cases.append("zero_wake_on_low_signal")
            else:
                failures.append({"case": "zero_wake_on_low_signal", "expected": "should_wake=False", "actual": str(t_low.should_wake)})

            # 2. High-signal bounded <= 500B wake + dedupe
            huge_msg = "高信号警报：" + ("数据漂移检查异常" * 80)
            ek.register_sensor(
                "s_high",
                callback=lambda _ts: [
                    ek_mod.SensorEvent(
                        sensor_id="s_high",
                        kind="drift",
                        severity="high",
                        summary=huge_msg,
                        pointer_ref="file://manifest.json",
                        fingerprint="fp_doc_probe_01",
                    )
                ],
                dedupe_window_sec=120.0,
            )
            t_hi = ek.tick(now=1005.0, max_wake_bytes=500)
            if t_hi.should_wake and 0 < t_hi.wake_payload_bytes <= 500 and t_hi.truncated:
                passed_cases.append("high_signal_bounded_500b")
            else:
                failures.append(
                    {
                        "case": "high_signal_bounded_500b",
                        "expected": "wake<=500B truncated",
                        "actual": f"wake={t_hi.should_wake} bytes={t_hi.wake_payload_bytes}",
                    }
                )

            t_dup = ek.tick(now=1010.0, max_wake_bytes=500)
            if not t_dup.should_wake and t_dup.deduped_count == 1:
                passed_cases.append("dedupe_suppressed_duplicate")
            else:
                failures.append({"case": "dedupe_suppressed_duplicate", "expected": "deduped=1", "actual": str(t_dup.deduped_count)})

            # 3. Existing core 6 tables remain intact
            existing_tables = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')").fetchall()
            }
            if set(CORE_6_TABLES).issubset(existing_tables):
                passed_cases.append("brain_db_core6_compatible")
            else:
                failures.append({"case": "brain_db_core6_compatible", "expected": "core6", "actual": "missing_table"})
        finally:
            conn.close()
    except Exception as exc:
        failures.append({"case": "event_kernel_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})

    return {
        "ok": len(failures) == 0,
        "total_cases": 4,
        "passed_cases": passed_cases,
        "failures": failures,
    }


def cmd_doctor(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    adapters_mod = load_vesper_module("vesper_kernel_adapters", "02_kernel/adapters.py")
    brain_db = load_vesper_module("vesper_brain_db", "02_kernel/brain_db.py")
    cc_mod = load_vesper_module("vesper_constitution_compiler", "02_kernel/constitution_compiler.py")
    fsc_mod = load_vesper_module("vesper_fast_scan_cache", "02_kernel/fast_scan_cache.py")
    ek_mod = load_vesper_module("vesper_event_kernel", "02_kernel/event_kernel.py")
    pl_mod = load_vesper_module("vesper_privacy_lint", "03_guards/privacy_lint.py")
    et_mod = load_vesper_module("vesper_escalation_triage", "03_guards/escalation_triage.py")
    rg_mod = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
    uj_mod = load_vesper_module("vesper_undo_journal", "03_guards/undo_journal.py")
    eg_mod = load_vesper_module("vesper_evolution_guard", "03_guards/evolution_guard.py")
    kg_mod = load_vesper_module("vesper_knowledge_graph", "05_engines/knowledge_graph.py")
    jit_mod = load_vesper_module("vesper_jit_crystallizer", "05_engines/jit_crystallizer.py")
    arena_mod = load_vesper_module("vesper_tournament_arena", "05_engines/tournament_arena.py")

    t0 = time.perf_counter()

    # 1. Privacy Lint Check
    priv_report = pl_mod.scan_repository(REPO_ROOT).to_dict()

    # 2. SQLite + FTS5 In-Memory Self-Check
    fts_ok = False
    fts_detail = ""
    try:
        mem_conn = brain_db.connect_db(":memory:", initialize=True)
        try:
            kg = kg_mod.KnowledgeGraph(mem_conn)
            kg.upsert_atom(
                atom_id="DOC-FTS-01",
                title="离线检索自检原子",
                domain="infra_ops",
                atom_type="rule",
                confidence="high",
                body="验证 SQLite FTS5 二字切片索引与安全布尔检索正常命中。",
                source_path="doctor_probe.md",
            )
            hits = kg.recall_for_intent("离线检索自检", lane="infra_ops", max_items=3, max_bytes=600)
            fts_ok = len(hits) == 1 and hits[0]["id"] == "DOC-FTS-01"
            fts_detail = f"sqlite={sqlite3.sqlite_version}, hits={len(hits)}"
        finally:
            mem_conn.close()
    except Exception as exc:
        fts_ok = False
        fts_detail = f"{type(exc).__name__}: {exc}"

    # 3. Redline Guard Offline Core Attack Self-Test
    rg_report = _run_redline_guard_selftest(rg_mod)

    # 4. Escalation Triage (G7) & Schema Self-Test
    triage_report = _run_escalation_triage_selftest(et_mod)

    # 5. V1.2 Kernel Self-Tests (Constitution Compiler, Fast Scan Cache, Event Kernel)
    const_report = _run_constitution_compiler_selftest(cc_mod)
    scan_cache_report = _run_fast_scan_cache_selftest(fsc_mod)
    event_kernel_report = _run_event_kernel_selftest(ek_mod, brain_db)

    # 5b. V1.4 Self-Tests (JIT Crystallizer, Tournament Arena, Evolution Guard, Tombstone Guard)
    jit_report = jit_mod.run_doctor_check(REPO_ROOT)
    arena_report = arena_mod.run_doctor_check(REPO_ROOT)
    evolution_report = eg_mod.run_doctor_check(REPO_ROOT)
    tombstone_report = uj_mod.run_tombstone_doctor_check()

    # 6. Adapter & Platform Runtime Probes (`git`, `say`, `sandbox-exec`, `bwrap`, `jj`, `srt`, cgroup/host memory)
    git_bin = shutil.which("git")
    say_bin = "/usr/bin/say" if Path("/usr/bin/say").is_file() else shutil.which("say")
    sb_runner = adapters_mod.MacOsSandboxExecRunner()
    sb_bin_exists = sys.platform == "darwin" and sb_runner.SANDBOX_BIN.is_file()
    sb_usable = sb_runner.is_no_network_supported()

    bwrap_runner = adapters_mod.BubblewrapSandboxRunner()
    bwrap_bin = bwrap_runner._resolve_binary()
    bwrap_usable = bwrap_runner.is_no_network_supported()

    default_runner = adapters_mod.default_sandbox_runner()
    default_runner_usable = (
        sb_usable
        if isinstance(default_runner, adapters_mod.MacOsSandboxExecRunner)
        else (
            bwrap_usable
            if isinstance(default_runner, adapters_mod.BubblewrapSandboxRunner)
            else default_runner.is_no_network_supported()
        )
    )
    cgroup_mem = adapters_mod.read_container_memory_limit_bytes()
    host_mem = adapters_mod.read_host_memory_bytes()
    rec_workers = adapters_mod.recommended_max_workers()

    jj_adapter = adapters_mod.JjVcsUndoAdapter()
    srt_adapter = adapters_mod.SrtSandboxRunnerAdapter()

    adapters_report = {
        "git": {
            "available": git_bin is not None,
            "required": True,
            "binary": git_bin,
        },
        "say": {
            "available": say_bin is not None,
            "required": sys.platform == "darwin",
            "binary": say_bin,
        },
        "sandbox-exec": {
            "available": sb_usable,
            "binary_present": sb_bin_exists,
            "usable_in_current_env": sb_usable,
            "required": False,
            "binary": str(sb_runner.SANDBOX_BIN) if sb_bin_exists else None,
        },
        "bwrap": {
            "available": bwrap_usable,
            "binary_present": bwrap_bin is not None,
            "usable_in_current_env": bwrap_usable,
            "live_probe": bwrap_usable,
            "required": False,
            "binary": bwrap_bin,
        },
        "jj": {
            "available": jj_adapter.is_available(),
            "required": False,
            "status": "experimental_reserved",
            "binary": shutil.which(jj_adapter.jj_binary),
        },
        "srt": {
            "available": srt_adapter.is_available(),
            "required": False,
            "status": "ready_optional",
            "binary": srt_adapter._resolve_binary(),
        },
    }
    runtime_env_report = {
        "platform": sys.platform,
        "default_sandbox_runner": type(default_runner).__name__,
        "sandbox_no_net_supported": default_runner_usable,
        "bwrap_available": bwrap_bin is not None,
        "bwrap_live_probe": bwrap_usable,
        "cgroup_memory_limit_bytes": cgroup_mem,
        "host_memory_bytes": host_mem,
        "recommended_max_workers": rec_workers,
    }

    am_mod = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")
    pol_mod = load_vesper_module("vesper_redline_policy", "03_guards/_redline_policy.py")
    g8_mod = load_vesper_module("vesper_redline_g8", "03_guards/_redline_g8.py")
    cwd_now = os.getcwd()
    act_report = am_mod.inspect_activation_status(
        state_file=getattr(args, "state_file", None),
        cwd=cwd_now,
    )
    redlines_check = pol_mod.inspect_redlines_config(cwd=cwd_now)
    custom_pol_doc, _ = pol_mod.load_custom_protected_policy({}, cwd_now)
    g8_ledger_path, g8_explicit = g8_mod.resolve_rule_ledger_path(custom_pol_doc, cwd_now)
    g8_health = g8_mod.inspect_ledger_g8_health(g8_ledger_path, explicit=g8_explicit)
    pending_unenforced = {
        "count": g8_health["pending_count"],
        "rules": g8_health["pending_unenforced_rules"],
        "ledger_path": g8_health["ledger_path"],
        "warning": g8_health["warning"] if g8_health["pending_count"] > 0 else None,
    }

    require_active = bool(
        getattr(args, "require_active", False)
        or os.environ.get("VESPER_REQUIRE_ACTIVE", "").strip() == "1"
    )
    activation_status = act_report["activation_status"]
    protection_level = act_report["protection_level"]
    coverage = act_report["coverage"]
    boundary_note = act_report["boundary_note"]
    warnings = list(act_report["warnings"])
    if not redlines_check["ok"]:
        warnings.append(f"WARN: redlines.json issue ({redlines_check['status']}): {redlines_check['detail']}")
    if g8_health.get("warning"):
        warnings.append(g8_health["warning"])

    required_adapters_ok = all(
        info["available"] for info in adapters_report.values() if info.get("required")
    )
    core_ok = bool(
        priv_report["ok"]
        and fts_ok
        and rg_report["ok"]
        and triage_report["ok"]
        and const_report["ok"]
        and scan_cache_report["ok"]
        and event_kernel_report["ok"]
        and jit_report["ok"]
        and arena_report["ok"]
        and evolution_report["ok"]
        and tombstone_report["ok"]
        and redlines_check["ok"]
        and required_adapters_ok
    )
    require_active_failed = bool(require_active and activation_status != "ACTIVE")
    overall_ok = bool(core_ok and not require_active_failed)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    result: Dict[str, Any] = {
        "ok": overall_ok,
        "elapsed_ms": elapsed_ms,
        "activation_status": activation_status,
        "protection_level": protection_level,
        "state_file": act_report["state_file"],
        "state_source": act_report["state_source"],
        "boundary_note": boundary_note,
        "pending_unenforced_rules": pending_unenforced,
        "coverage": coverage,
        "warnings": warnings,
        "checks": {
            "privacy_lint": priv_report,
            "sqlite_fts5": {"ok": fts_ok, "detail": fts_detail},
            "redline_guard": rg_report,
            "escalation_triage": triage_report,
            "constitution_compiler": const_report,
            "fast_scan_cache": scan_cache_report,
            "event_kernel": event_kernel_report,
            "jit_crystallizer": jit_report,
            "tournament_arena": arena_report,
            "evolution_guard": evolution_report,
            "undo_tombstone": tombstone_report,
            "redlines_config": redlines_check,
            "g8_ledger": g8_health,
            "adapters": adapters_report,
            "runtime_environment": runtime_env_report,
        },
    }
    if require_active_failed:
        result["failure_reason"] = (
            f"Active protection required (--require-active / VESPER_REQUIRE_ACTIVE=1) "
            f"but activation_status is {activation_status}."
        )

    plain_lines = [
        f"VesperOS Doctor: {'ALL GREEN' if overall_ok else 'FAILED'} ({elapsed_ms} ms)",
        f"  [1]  privacy_lint         : {'PASS' if priv_report['ok'] else 'FAIL'} ({priv_report['scanned_files']} files, {priv_report['violation_count']} violations)",
        f"  [2]  sqlite_fts5          : {'PASS' if fts_ok else 'FAIL'} ({fts_detail})",
        f"  [3]  redline_guard        : {'PASS' if rg_report['ok'] else 'FAIL'} ({len(rg_report['passed_cases'])}/{rg_report['total_cases']} attacks blocked)",
        f"  [4]  escalation_triage    : {'PASS' if triage_report['ok'] else 'FAIL'} ({len(triage_report['passed_cases'])}/{triage_report['total_cases']} checks passed)",
        f"  [5]  constitution_compiler: {'PASS' if const_report['ok'] else 'FAIL'} ({len(const_report['passed_cases'])}/{const_report['total_cases']} checks passed)",
        f"  [6]  fast_scan_cache      : {'PASS' if scan_cache_report['ok'] else 'FAIL'} ({len(scan_cache_report['passed_cases'])}/{scan_cache_report['total_cases']} checks passed)",
        f"  [7]  event_kernel         : {'PASS' if event_kernel_report['ok'] else 'FAIL'} ({len(event_kernel_report['passed_cases'])}/{event_kernel_report['total_cases']} checks passed)",
        f"  [8]  jit_crystallizer     : {'PASS' if jit_report['ok'] else 'FAIL'} ({len(jit_report['passed_cases'])}/{jit_report['total_cases']} checks passed)",
        f"  [9]  tournament_arena     : {'PASS' if arena_report['ok'] else 'FAIL'} ({len(arena_report['passed_cases'])}/{arena_report['total_cases']} checks passed)",
        f"  [10] evolution_guard      : {'PASS' if evolution_report['ok'] else 'FAIL'} ({len(evolution_report['passed_cases'])}/{evolution_report['total_cases']} checks passed)",
        f"  [11] undo_tombstone       : {'PASS' if tombstone_report['ok'] else 'FAIL'} ({len(tombstone_report['passed_cases'])}/{tombstone_report['total_cases']} checks passed)",
        "  [12] adapters             : "
        + ", ".join(
            f"{name}={'yes' if info['available'] else 'no(optional)' if not info['required'] else 'MISSING'}"
            for name, info in adapters_report.items()
        ),
        f"  [13] activation           : {activation_status} (level={protection_level}, source={act_report['state_source']}, shims={coverage['shims_active_in_path']}/{coverage['shims_configured']})",
    ]
    for w in warnings:
        plain_lines.append(f"  {w}")
    if require_active_failed:
        plain_lines.append(f"  ERROR: {result['failure_reason']}")
    _emit_output(result, as_json=as_json, plain_text="\n".join(plain_lines))
    if require_active_failed:
        return 2
    return 0 if overall_ok else 1


# =============================================================================
# 10. `triage`
# =============================================================================


def cmd_triage(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    et_mod = load_vesper_module("vesper_escalation_triage", "03_guards/escalation_triage.py")

    has_text = args.text is not None
    has_audit_summary = args.audit_summary is not None
    if not has_text and not has_audit_summary:
        err = {
            "ok": False,
            "error": "Provide --text to classify an escalation or --audit-summary to summarize audit events.",
            "error_type": "ArgumentError",
        }
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    decision_dict: Optional[Dict[str, Any]] = None
    audit_record: Optional[Dict[str, Any]] = None
    summary_dict: Optional[Dict[str, Any]] = None

    if has_text:
        policy = et_mod.load_policy(policy_path=args.policy)
        decision_dict = et_mod.classify_escalation(
            str(args.text),
            actor_role=str(args.role or "worker"),
            policy=policy,
        )
        if args.audit_log is not None:
            audit_record = et_mod.append_audit_event(
                Path(args.audit_log).expanduser().resolve(),
                decision_dict,
                raw_text_for_hash=str(args.text),
                source="vesper_cli_triage",
            )

    if has_audit_summary:
        if args.audit_summary == "__DEFAULT__":
            audit_path = state_dir / "triage_audit.jsonl"
        else:
            audit_path = Path(args.audit_summary).expanduser().resolve()
        summary_dict = et_mod.summarize_audit_events(
            audit_path,
            since_hours=float(args.since_hours),
        )

    if has_text and not has_audit_summary:
        result: Dict[str, Any] = {"ok": True, **decision_dict}  # type: ignore[arg-type]
        if audit_record is not None:
            result["audit_event"] = audit_record
        plain = (
            f"G7 Triage [{decision_dict['decision']}] role={decision_dict['actor_role']} "
            f"reason={decision_dict['reason_code']}: {decision_dict['reason']}"
        )
        _emit_output(result, as_json=as_json, plain_text=plain)
        return 0

    if has_audit_summary and not has_text:
        result = {"ok": True, **summary_dict}  # type: ignore[arg-type]
        _emit_output(result, as_json=as_json, plain_text=summary_dict["summary_text"])  # type: ignore[index]
        return 0

    result = {
        "ok": True,
        "triage": decision_dict,
        "audit_summary": summary_dict,
    }
    if audit_record is not None:
        result["audit_event"] = audit_record
    plain = f"{decision_dict['decision']} ({decision_dict['reason_code']}) | {summary_dict['summary_text']}"  # type: ignore[index]
    _emit_output(result, as_json=as_json, plain_text=plain)
    return 0


# =============================================================================
# 9. `privacy-lint`
# =============================================================================


def cmd_privacy_lint(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    pl_mod = load_vesper_module("vesper_privacy_lint", "03_guards/privacy_lint.py")
    scan_root = Path(args.root).expanduser().resolve() if args.root else REPO_ROOT
    if not scan_root.exists():
        err = {"ok": False, "error": f"Scan root does not exist: {scan_root.name}"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    try:
        plain_terms: List[str] = []
        for bfile in args.blocklist_file:
            plain_terms.extend(pl_mod.load_plain_blocklist(bfile))
        sha_hashes = set()
        for sha_spec in args.blocklist_sha256:
            sha_hashes.update(pl_mod.load_sha256_blocklist(sha_spec))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err = {"ok": False, "error": f"Failed to load blocklist: {exc}"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    report = pl_mod.scan_repository(
        root=scan_root,
        plain_terms_lower=plain_terms,
        sha256_hashes=sha_hashes if sha_hashes else None,
    )
    if as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        if report.ok:
            print(f"Privacy lint PASS ({report.scanned_files} files scanned, 0 violations)")
        else:
            for violation in report.violations:
                print(violation.format_line())
    return 0 if report.ok else 1


# =============================================================================
# 11. `compile-rules`
# =============================================================================


def cmd_compile_rules(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    cc_mod = load_vesper_module("vesper_constitution_compiler", "02_kernel/constitution_compiler.py")

    try:
        if args.verify is not None:
            src_arg: Any = None
            if args.source is not None:
                src_arg = Path(args.source).expanduser().resolve()
            elif args.sample:
                src_arg = cc_mod.default_sample_constitution()
            vrep = cc_mod.verify_compiled_dir(args.verify, source=src_arg)
            plain = (
                f"Compile-Rules Verify PASS ({vrep.checked_files} files, 0 drifts)"
                if vrep.ok
                else f"Compile-Rules Verify FAIL ({vrep.drift_count} drifts)"
            )
            _emit_output(vrep.to_dict(), as_json=as_json, plain_text=plain)
            return 0 if vrep.ok else 1

        if args.source is not None:
            src: Any = Path(args.source).expanduser().resolve()
        elif args.sample:
            src = cc_mod.default_sample_constitution()
        else:
            err = {
                "ok": False,
                "error": "Provide --source <constitution.json>, --sample, or --verify <compiled_dir>.",
                "error_type": "ArgumentError",
            }
            _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
            return 2

        rep = cc_mod.compile_constitution(
            src,
            out_dir=args.out,
            dry_run=bool(args.dry_run),
        )
        mode = "DRY-RUN" if rep.dry_run else f"WRITTEN -> {rep.out_dir}"
        plain = (
            f"Compile-Rules OK ({mode}): {rep.artifact_count} artifacts, "
            f"{rep.total_bytes} B, sha={rep.constitution_sha256[:12]}"
        )
        _emit_output(rep.to_dict(), as_json=as_json, plain_text=plain)
        return 0
    except (cc_mod.ConstitutionError, json.JSONDecodeError, OSError) as exc:
        err = {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        _emit_output(err, as_json=as_json, plain_text=f"error: {exc}")
        return 1


# =============================================================================
# 12. `scan-cache-bench`
# =============================================================================


def cmd_scan_cache_bench(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    fsc_mod = load_vesper_module("vesper_fast_scan_cache", "02_kernel/fast_scan_cache.py")
    if not math.isfinite(args.min_speedup) or args.min_speedup < 0:
        raise ValueError("--min-speedup must be finite and >= 0")
    rep = fsc_mod.benchmark(
        n_files=int(args.files),
        rounds=int(args.rounds),
        verify_content_hash=not bool(args.no_content_hash),
        min_speedup=float(args.min_speedup),
    )
    plain = (
        f"Scan-Cache Bench ({rep['n_files']} files, {rep['rounds']} rounds): "
        f"cold={rep['cold_median_ms']}ms, warm={rep['warm_median_ms']}ms, "
        f"speedup={rep['speedup_median']}x (target>={rep['min_speedup_target']}x), "
        f"equal={rep['output_100pct_equal']}, probes={rep['invalidation_probes_ok']}"
    )
    _emit_output(rep, as_json=as_json, plain_text=plain)
    return 0 if rep["ok"] else 1


# =============================================================================
# 13. `event-tick`
# =============================================================================


def cmd_event_tick(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    ek_mod = load_vesper_module("vesper_event_kernel", "02_kernel/event_kernel.py")
    db_path = Path(args.db).expanduser().resolve() if args.db else (state_dir / "brain.db")

    with ek_mod.EventKernel(db_path) as kernel:
        if args.hooks is not None:
            hooks_path = Path(args.hooks).expanduser().resolve()
            hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
            kernel.register_hooks_from_config(hooks_data)

        if args.events_json is not None:
            raw_spec = str(args.events_json).strip()
            if raw_spec.startswith(("{", "[")):
                injected = json.loads(raw_spec)
            else:
                injected = json.loads(Path(raw_spec).expanduser().resolve().read_text(encoding="utf-8"))
            injected_list = injected if isinstance(injected, list) else [injected]
            kernel.register_sensor(
                "cli_injected",
                callback=lambda _ts: injected_list,
                cooldown_sec=float(args.cooldown_sec),
                dedupe_window_sec=float(args.dedupe_window_sec),
            )

        if args.hooks is None and args.events_json is None:
            # Built-in deterministic read-only health sensor: zero-wake when healthy.
            def _builtin_health_sensor(_ts: float) -> List[Any]:
                events: List[Any] = []
                kill_active, kill_paths = _detect_kill_all(state_dir)
                if kill_active:
                    events.append(
                        ek_mod.SensorEvent(
                            sensor_id="builtin_health",
                            kind="kill_all_flag",
                            severity="critical",
                            summary="KILL_ALL flag active in runtime state directory",
                            pointer_ref=Path(kill_paths[0]).name,
                        )
                    )
                else:
                    events.append(
                        ek_mod.SensorEvent(
                            sensor_id="builtin_health",
                            kind="heartbeat",
                            severity="low",
                            summary="Kernel health normal",
                            pointer_ref="kernel://status",
                        )
                    )
                return events

            kernel.register_sensor(
                "builtin_health",
                callback=_builtin_health_sensor,
                cooldown_sec=float(args.cooldown_sec),
                dedupe_window_sec=float(args.dedupe_window_sec),
            )

        tick_res = kernel.tick(
            now=args.now,
            batch_window_sec=float(args.batch_window),
            max_wake_bytes=int(args.max_wake_bytes),
            force_flush=bool(args.force_flush),
        )
        payload = {
            "ok": True,
            "db_path": str(db_path),
            **tick_res.to_dict(),
            "state": kernel.get_state_summary(),
        }

    plain = (
        f"Event-Tick: should_wake={tick_res.should_wake} "
        f"bytes={tick_res.wake_payload_bytes}/{tick_res.max_wake_bytes} "
        f"woken={tick_res.woken_count} pending={tick_res.pending_batch_count} "
        f"deduped={tick_res.deduped_count}"
    )
    _emit_output(payload, as_json=as_json, plain_text=plain)
    return 0


# =============================================================================
# 14. `sign-envelope`
# =============================================================================


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp_", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def cmd_sign_envelope(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    rg_mod = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
    in_path = Path(args.input).expanduser().resolve()
    if not in_path.is_file():
        err = {"ok": False, "error": f"Input envelope JSON not found: {in_path}"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 2

    try:
        raw_obj = json.loads(in_path.read_text(encoding="utf-8"))
        signed = rg_mod.sign_envelope(
            raw_obj,
            alg=args.alg,
            key_id=args.key_id,
            key_file=args.key_file,
            nonce=args.nonce,
        )
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        err = {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
        _emit_output(err, as_json=as_json, plain_text=f"error: {exc}")
        return 1

    signed_json = json.dumps(signed, ensure_ascii=False, indent=2) + "\n"
    if args.output is not None:
        out_path = Path(args.output).expanduser().resolve()
        _atomic_write_text(out_path, signed_json)
        meta = {
            "ok": True,
            "output_path": str(out_path),
            "envelope_id": signed.get("envelope_id"),
            "sig_alg": signed.get("sig_alg"),
            "key_id": signed.get("key_id"),
            "nonce": signed.get("nonce"),
        }
        _emit_output(
            meta,
            as_json=as_json,
            plain_text=f"Signed envelope ({meta['sig_alg']}, key_id={meta['key_id']}) -> {out_path}",
        )
        return 0

    # No --output specified: emit signed envelope JSON directly (never echoes secret key material).
    sys.stdout.write(signed_json)
    sys.stdout.flush()
    return 0


# =============================================================================
# 15. `install-hooks`
# =============================================================================


def _build_hooks_config(
    *,
    client: str,
    protocol: str,
    mode: Optional[str],
    guard_path: Path,
    python_bin: str,
) -> Dict[str, Any]:
    eff_protocol = client if protocol == "auto" else protocol
    py_q = shlex.quote(python_bin)
    guard_q = shlex.quote(str(guard_path))
    mode_suffix = f" --mode {mode}" if mode else ""

    def _cmd(event_name: str) -> str:
        return (
            f"PYTHONDONTWRITEBYTECODE=1 {py_q} -B -S {guard_q} "
            f"--protocol {eff_protocol} --event {event_name}{mode_suffix}"
        )

    if client == "antigravity":
        return {
            "vesper-redline-guard": {
                "enabled": True,
                "PreToolUse": [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _cmd("PreToolUse"),
                                "timeout": 10,
                            }
                        ],
                    }
                ],
                "PreInvocation": [
                    {
                        "type": "command",
                        "command": _cmd("PreInvocation"),
                        "timeout": 5,
                    }
                ],
                "Stop": [
                    {
                        "type": "command",
                        "command": _cmd("Stop"),
                        "timeout": 5,
                    }
                ],
            }
        }

    if client == "generic":
        return {
            "protocol": "generic",
            "schema_version": "1.0",
            "guard": "vesper-redline-guard",
            "events": {
                "PreToolUse": {
                    "type": "command",
                    "command": _cmd("PreToolUse"),
                    "timeout": 10,
                },
                "Stop": {
                    "type": "command",
                    "command": _cmd("Stop"),
                    "timeout": 5,
                },
                "PreInvocation": {
                    "type": "command",
                    "command": _cmd("PreInvocation"),
                    "timeout": 5,
                },
            },
        }

    # client == "claude-code"
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": _cmd("PreToolUse"),
                            "timeout": 10,
                        }
                    ],
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": _cmd("Stop"),
                            "timeout": 5,
                        }
                    ],
                }
            ],
            "UserPromptSubmit": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": _cmd("UserPromptSubmit"),
                            "timeout": 5,
                        }
                    ],
                }
            ],
        }
    }


def _is_vesper_hook_entry(entry: Any) -> bool:
    if not isinstance(entry, Mapping):
        return False
    hooks_list = entry.get("hooks")
    if isinstance(hooks_list, list):
        for h in hooks_list:
            if isinstance(h, Mapping) and "redline_guard.py" in str(h.get("command", "")):
                return True
    if "redline_guard.py" in str(entry.get("command", "")):
        return True
    return False


def cmd_install_hooks(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    guard_path = (REPO_ROOT / "03_guards" / "redline_guard.py").resolve()
    if not guard_path.is_file():
        err = {"ok": False, "error": f"redline_guard.py not found at {guard_path}"}
        _emit_output(err, as_json=as_json, plain_text=f"error: {err['error']}")
        return 1

    generated = _build_hooks_config(
        client=args.client,
        protocol=args.protocol,
        mode=args.mode,
        guard_path=guard_path,
        python_bin=sys.executable,
    )

    # Never touch ~/.gemini/ or ~/.claude/ automatically; without --output, behave as --dry-run.
    if args.dry_run or args.output is None:
        sys.stdout.write(json.dumps(generated, ensure_ascii=False, indent=2) + "\n")
        sys.stdout.flush()
        return 0

    out_path = Path(args.output).expanduser().resolve()
    merged: Dict[str, Any]
    if out_path.exists():
        raw_existing = json.loads(out_path.read_text(encoding="utf-8"))
        if not isinstance(raw_existing, dict):
            raise ValueError(f"Existing hooks config must be a JSON object: {out_path}")
        merged = dict(raw_existing)
        if args.client == "generic":
            if raw_existing and raw_existing.get("protocol") != "generic":
                raise ValueError(
                    f"Refusing to overwrite non-generic hook config at {out_path}; "
                    "pass a dedicated file path or use --dry-run."
                )
            merged = dict(raw_existing)
            merged.update(generated)
        elif args.client == "antigravity":
            merged["vesper-redline-guard"] = generated["vesper-redline-guard"]
        else:
            existing_hooks = merged.get("hooks")
            if existing_hooks is None:
                existing_hooks = {}
            if not isinstance(existing_hooks, dict):
                raise ValueError("Existing 'hooks' field must be a JSON object")
            new_hooks = dict(existing_hooks)
            for ev_name, ev_entries in generated["hooks"].items():
                prev_list = new_hooks.get(ev_name)
                if prev_list is None:
                    prev_list = []
                if not isinstance(prev_list, list):
                    raise ValueError(f"Existing hooks.{ev_name} must be a JSON list")
                preserved = [item for item in prev_list if not _is_vesper_hook_entry(item)]
                new_hooks[ev_name] = [*preserved, *ev_entries]
            merged["hooks"] = new_hooks
    else:
        merged = generated

    _atomic_write_text(out_path, json.dumps(merged, ensure_ascii=False, indent=2) + "\n")
    res = {
        "ok": True,
        "client": args.client,
        "output_path": str(out_path),
        "guard_path": str(guard_path),
        "merged": True,
    }
    _emit_output(
        res,
        as_json=as_json,
        plain_text=f"Installed {args.client} VesperOS hooks -> {out_path}",
    )
    return 0


# =============================================================================
# 16. `emit-timer`
# =============================================================================


def cmd_emit_timer(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    ek_mod = load_vesper_module("vesper_event_kernel", "02_kernel/event_kernel.py")
    vesper_script = (REPO_ROOT / "vesper.py").resolve()
    target = args.target
    interval = int(args.interval)
    default_label = "local.vesper.event-tick" if target == "launchd" else "vesper-event-tick"
    label = str(args.label).strip() if args.label else default_label

    if target == "launchd":
        plist_xml = ek_mod.render_launchd_plist(
            label=label,
            interval_sec=interval,
            state_dir=state_dir,
            python_executable=sys.executable,
            vesper_script=vesper_script,
        )
        if args.output is not None:
            out_path = Path(args.output).expanduser().resolve()
            _atomic_write_text(out_path, plist_xml)
            payload = {
                "ok": True,
                "target": "launchd",
                "label": label,
                "interval_sec": interval,
                "output_path": str(out_path),
            }
            _emit_output(payload, as_json=as_json, plain_text=f"Wrote launchd plist -> {out_path}")
            return 0
        if as_json:
            _emit_output(
                {
                    "ok": True,
                    "target": "launchd",
                    "label": label,
                    "interval_sec": interval,
                    "plist": plist_xml,
                },
                as_json=True,
            )
        else:
            sys.stdout.write(plist_xml)
            sys.stdout.flush()
        return 0

    # target == "systemd"
    units = ek_mod.render_systemd_units(
        label=label,
        interval_sec=interval,
        state_dir=state_dir,
        python_executable=sys.executable,
        vesper_script=vesper_script,
    )
    if args.output is not None:
        out_dir = Path(args.output).expanduser().resolve()
        if out_dir.exists() and not out_dir.is_dir():
            raise NotADirectoryError(f"--output for systemd must be a directory: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)
        svc_path = out_dir / units["service_filename"]
        tmr_path = out_dir / units["timer_filename"]
        _atomic_write_text(svc_path, units["service"])
        _atomic_write_text(tmr_path, units["timer"])
        payload = {
            "ok": True,
            "target": "systemd",
            "label": label,
            "interval_sec": interval,
            "service_path": str(svc_path),
            "timer_path": str(tmr_path),
        }
        _emit_output(
            payload,
            as_json=as_json,
            plain_text=f"Wrote systemd units -> {svc_path} & {tmr_path}",
        )
        return 0

    if as_json:
        _emit_output(
            {
                "ok": True,
                "target": "systemd",
                "label": label,
                "interval_sec": interval,
                **units,
            },
            as_json=True,
        )
    else:
        combined = (
            f"# --- {units['service_filename']} ---\n{units['service']}\n"
            f"# --- {units['timer_filename']} ---\n{units['timer']}"
        )
        sys.stdout.write(combined)
        sys.stdout.flush()
    return 0


# =============================================================================
# 17. `jit`, 18. `tournament`, 19. `evolve` (Thin Standalone Module Dispatch)
# =============================================================================

# Subcommands whose success output is always JSON: their errors must be JSON too.
_ALWAYS_JSON_SUBCMDS = frozenset({"jit", "tournament", "evolve"})


def cmd_jit(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    jit_mod = load_vesper_module("vesper_jit_crystallizer", "05_engines/jit_crystallizer.py")
    raw_db = getattr(args, "leaf_db", None) or getattr(args, "db", None)
    db_path = Path(raw_db).expanduser() if raw_db else (state_dir / "jit_crystallizer.sqlite")
    act = args.jit_action
    with jit_mod.JitCrystallizer(db_path) as jit:
        if act == "observe":
            res = jit.observe(
                task_key=args.task_key, input_hash=args.input_hash,
                operator_version=args.operator_version, rule_version=args.rule_version,
                tool_path=args.tool_path, output_sha256=args.output_sha256,
                output_path=args.output_path, ttl_seconds=args.ttl, min_successes=args.min_successes,
            )
            rc = 0
        elif act == "promote":
            res = jit.promote(
                task_key=args.task_key, tool_path=args.tool_path,
                output_sha256=args.output_sha256, output_path=args.output_path,
                min_successes=args.min_successes, ttl_seconds=args.ttl,
            )
            rc = 0
        elif act == "check":
            res = jit.check(
                task_key=args.task_key, input_hash=args.input_hash,
                operator_version=args.operator_version, rule_version=args.rule_version,
                output_path=args.output_path,
            )
            rc = 0 if res["decision"] == jit_mod.DECISION_REUSE else 1
        elif act == "deopt":
            res = jit.record_failure(
                task_key=args.task_key, reason_code=args.reason_code,
                reason=args.reason, input_hash=args.input_hash,
                immunity_bank_path=args.immunity_bank,
            )
            rc = 0
        elif act == "run":
            res = jit.run_or_deopt(
                task_key=args.task_key, input_hash=args.input_hash,
                operator_version=args.operator_version, rule_version=args.rule_version,
                tool_args=args.tool_arg, expected_json_keys=args.expect_key,
                output_path=args.output_path, timeout_sec=args.timeout,
                immunity_bank_path=args.immunity_bank,
            )
            rc = 0 if res["decision"] == jit_mod.DECISION_EXECUTED else 1
        else:
            res = jit.status(task_key=args.task_key)
            rc = 0
    _emit_output(res, as_json=True)
    return rc


def cmd_tournament(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    arena_mod = load_vesper_module("vesper_tournament_arena", "05_engines/tournament_arena.py")
    act = args.tournament_action
    if act == "run":
        spec = json.loads(Path(args.spec).expanduser().read_text(encoding="utf-8"))
        arena = arena_mod.TournamentArena(timeout_sec=args.timeout)
        res = arena.run_tournament(
            candidates=spec.get("candidates") or [],
            oracles=spec.get("oracles") or [],
            immunity_bank_path=args.immunity_bank or spec.get("immunity_bank_path"),
            base_dir=args.base_dir or spec.get("base_dir"),
        )
        _emit_output(res, as_json=True)
        return 0 if res["status"] == "WINNER_SELECTED" else 1
    bank_path = Path(args.bank).expanduser() if args.bank else (state_dir / "immunity_bank.jsonl")
    bank = arena_mod.ImmunityBank(bank_path)
    if act == "immunity-list":
        seeds = bank.list_seeds()
        _emit_output(
            {
                "ok": True,
                "bank": str(bank_path),
                "count": len(seeds),
                "corrupt_lines": int(getattr(bank, "last_corrupt_lines", 0)),
                "seeds": seeds,
            },
            as_json=True,
        )
        return 0
    code_text = Path(args.test_file).expanduser().read_text(encoding="utf-8") if args.test_file else None
    cmd_val = json.loads(args.command_json) if args.command_json else None
    sid, added = bank.add_seed(oracle_id=args.oracle_id, summary=args.summary, test_code=code_text, command=cmd_val)
    _emit_output({"ok": True, "seed_id": sid, "added_new": added}, as_json=True)
    return 0


def cmd_evolve(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    eg_mod = load_vesper_module("vesper_evolution_guard", "03_guards/evolution_guard.py")
    act = args.evolve_action
    default_db = state_dir / "evolution_guard.sqlite"
    if act == "verify-receipt":
        data = json.loads(Path(args.receipt).expanduser().read_text(encoding="utf-8"))
        res = eg_mod.verify_council_receipt(data, expected_source_sha256=args.expected_source_sha256, min_vendor_families=args.min_vendors)
        _emit_output(res, as_json=True)
        return 0 if res["allowed"] else 1
    if act == "check-diff":
        diff_map = json.loads(Path(args.diff_json).expanduser().read_text(encoding="utf-8"))
        env_obj = json.loads(Path(args.unlock_envelope).expanduser().read_text(encoding="utf-8")) if args.unlock_envelope else None
        nonce_db = Path(args.nonce_db).expanduser() if args.nonce_db else default_db
        res = eg_mod.check_diff_paths(diff_map, unlock_envelope=env_obj, nonce_db_path=nonce_db)
        _emit_output(res, as_json=True)
        return 0 if res["allowed"] else 1
    if act == "breaker-status":
        db_p = Path(args.db).expanduser() if args.db else default_db
        with eg_mod.EvolutionCircuitBreaker(db_p) as cb:
            res = cb.check_status(args.target, args.change_class)
        _emit_output(res, as_json=True)
        return 0 if res["allowed"] else 1
    if act == "breaker-record":
        db_p = Path(args.db).expanduser() if args.db else default_db
        with eg_mod.EvolutionCircuitBreaker(db_p) as cb:
            res = cb.record_failure(args.target, args.change_class, reason=args.reason, cooldown_seconds=args.cooldown) if args.outcome == "failure" else cb.record_success(args.target, args.change_class)
        _emit_output(res, as_json=True)
        return 0 if res["allowed"] else 1
    raw = json.loads(Path(args.input).expanduser().read_text(encoding="utf-8")) if args.input else {}
    res = eg_mod.generate_morning_digest(
        crystallized_count=int(raw.get("crystallized_count", args.crystallized)),
        tournament_wins=int(raw.get("tournament_wins", args.wins)),
        estimated_tokens_saved=int(raw.get("estimated_tokens_saved", args.tokens_saved)),
        estimated_seconds_saved=float(raw.get("estimated_seconds_saved", args.seconds_saved)),
        silenced_failures=int(raw.get("silenced_failures", args.silenced)),
        circuit_broken_count=int(raw.get("circuit_broken_count", args.circuit_broken)),
        red_escalations=raw.get("red_escalations"),
    )
    _emit_output(res, as_json=as_json, plain_text=res["markdown"])
    return 0


# =============================================================================
# 20. `install-shims` & 21. `rules`
# =============================================================================


def cmd_install_shims(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    sg_mod = load_vesper_module("vesper_shim_generator", "03_guards/shim_generator.py")
    guard_path = (REPO_ROOT / "03_guards" / "redline_guard.py").resolve()
    res = sg_mod.generate_shims(
        args.commands,
        preset=args.preset,
        guard_path=guard_path,
        python_bin=sys.executable,
        mode=args.mode,
        policy_path=args.policy,
        output_dir=args.output_dir,
        dry_run=args.dry_run,
        force=args.force,
    )
    if as_json:
        _emit_output(res, as_json=True)
    else:
        plain_parts: List[str] = []
        if res["dry_run"]:
            for item in res["shims"]:
                plain_parts.append(f"# --- dry-run shim: {item['command']} ---")
                plain_parts.append(item["content"].rstrip("\n"))
        else:
            plain_parts.append(
                f"Installed {len(res['shims'])} VesperOS shim(s) in {res['output_dir']}: "
                + ", ".join(res["commands"])
            )
            plain_parts.append(f"Activate with: export PATH={shlex.quote(res['output_dir'])}:$PATH")
        plain_parts.append(f"Note: {res['boundary_note']}")
        _emit_output(res, as_json=False, plain_text="\n".join(plain_parts))
    return 0


def cmd_rules(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    rc_mod = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")
    act = args.rules_action
    if act == "hash-slice":
        digest = rc_mod.compute_line_slice_sha256(args.file, args.line_start, args.line_end)
        payload = {
            "ok": True,
            "file": str(args.file),
            "line_start": args.line_start,
            "line_end": args.line_end,
            "sha256": digest,
        }
        _emit_output(payload, as_json=as_json, plain_text=digest)
        return 0

    if act == "verify":
        res = rc_mod.verify_ledger(args.ledger, args.repo)
        status_txt = "CLEAN" if res["ok"] else "DRIFTED/INVALID"
        plain = (
            f"Rule Ledger {status_txt}: {res['clean_rules']}/{res['total_rules']} clean "
            f"(codifiable={res['codifiable_rules']}, prose_only={res['prose_only_rules']}, "
            f"findings={len(res['findings'])})"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res["ok"] else 1

    if act == "scan":
        res = rc_mod.scan_prompt_rules(args.prompt_file, args.repo)
        plain = (
            f"Scanned {res['prompt_file']} ({res['total_prompt_bytes']} B): "
            f"{res['mechanical_clauses']} mechanical ({res['mechanical_bytes']} B reducible), "
            f"{res['judgment_clauses']} judgment ({res['judgment_bytes']} B preserved)"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0

    if act == "compile":
        spec_obj = json.loads(args.spec.read_text(encoding="utf-8"))
        res = rc_mod.compile_rule_spec(
            spec_obj,
            rule_id=args.rule_id,
            validator_out=args.validator_out,
            test_out=args.test_out,
            finding_out=args.finding_out,
            repo_dir=args.repo,
            source_file=args.source_file,
            line_start=args.line_start,
            line_end=args.line_end,
            title=args.title,
        )
        plain = f"Compiled {res['rule_id']} ({res['kind']}) -> {res['validator_path']} + {res['test_path']}"
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0

    if act == "mutate":
        mt_mod = load_vesper_module("vesper_mutation_tester", "05_engines/mutation_tester.py")
        res = mt_mod.run_ast_mutation_test(
            args.validator,
            args.tests,
            args.repo,
            min_score=args.min_score,
            timeout_sec=args.timeout,
        )
        plain = (
            f"Mutation Gate {res['status']}: score={res['mutation_score']:.2%} "
            f"({res['killed']}/{res['total_mutants']} killed, min={res['min_score']:.2%})"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res["ok"] else 1

    if act == "init-spec":
        res = rc_mod.init_rule_spec(kind=args.kind, output_path=args.output)
        if as_json:
            _emit_output(res, as_json=True)
        else:
            plain = (
                f"Wrote starter {res['kind']} rule spec -> {res['output_path']}"
                if res["output_path"]
                else json.dumps(res["spec"], ensure_ascii=False, indent=2)
            )
            _emit_output(res, as_json=False, plain_text=plain)
        return 0

    if act == "apply":
        res = rc_mod.apply_rule_spec(
            args.spec,
            repo_dir=args.repo,
            ledger_path=args.ledger,
            out_dir=args.out_dir,
            dry_run=args.dry_run,
            min_mutation_score=args.min_mutation_score,
            source_file=args.source_file,
            no_source=args.no_source,
            receipt_out=args.receipt_out,
        )
        if res["ok"]:
            plain = (
                f"{'Dry-run plan' if res.get('dry_run') else 'Applied'} {res['rule_id']} ({res['kind']}) -> "
                f"{res['validator_path']} + {res['test_path']} [{res['default_action']}]"
            )
        else:
            plain = (
                f"error ({res.get('stage')}): {res.get('error')} "
                f"(rolled_back={res.get('rolled_back')}, action={res.get('default_action')})"
            )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res["ok"] else 1

    if act == "promote":
        res = rc_mod.promote_rule(
            args.ledger,
            args.rule_id,
            gate_receipt_path=args.gate_receipt,
            repo_dir=args.repo,
            unlock_envelope_path=args.unlock_envelope,
            approval_token_file=args.approval_token_file,
        )
        plain = (
            f"Promoted {res['rule_id']} -> verified (by={res['promoted_by']}, ir={res['ir_sha256'][:12]})"
            if res.get("ok")
            else f"error: {res.get('error')}"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res.get("ok") else 1

    if act == "demote":
        res = rc_mod.demote_rule(
            args.ledger,
            args.rule_id,
            unlock_envelope_path=args.unlock_envelope,
            approval_token_file=args.approval_token_file,
        )
        plain = (
            f"Demoted {res['rule_id']} -> pending (by={res['demoted_by']})"
            if res.get("ok")
            else f"error: {res.get('error')}"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res.get("ok") else 1

    if act == "show":
        res = rc_mod.show_rule(args.ledger, args.rule_id)
        plain = (
            f"{res['rule_id']} [{res['status']}] kind={res['kind']} origin={res['origin']} "
            f"scope={res['enforcement_scope']} ir={str(res.get('ir_sha256') or '')[:12]}"
            if res.get("ok")
            else f"error: {res.get('error')}"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res.get("ok") else 1

    if act == "report":
        res = rc_mod.report_ledger_savings(args.ledger, args.repo, baseline_bytes=args.baseline_bytes)
        if not res.get("ok"):
            _emit_output(res, as_json=as_json, plain_text=f"error: {res.get('error')}")
            return 1
        plain = (
            f"Prompt Savings Report: saved={res['bytes_saved']} B "
            f"(~{res['est_tokens_saved_per_turn']} tokens/turn, ~{res['est_tokens_saved_100_turns']} / 100 turns; "
            f"method={res['estimate_method']})"
        )
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0

    # gate
    ha_mod = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
    if args.sandbox_no_net:
        eff_no_net: Optional[bool] = True
    elif args.allow_network:
        eff_no_net = False
    else:
        eff_no_net = None

    unattended_opt: Optional[bool]
    if args.mode == "unattended":
        unattended_opt = True
    elif args.mode == "interactive":
        unattended_opt = False
    else:
        unattended_opt = None

    runner = ha_mod.resolve_sandbox_runner(args.runner)
    res = rc_mod.gate_ledger(
        args.ledger,
        args.repo,
        base_ref=args.base_ref,
        sandbox_no_net=eff_no_net,
        sandbox_fallback_policy=args.sandbox_fallback,
        unattended=unattended_opt,
        runner_adapter=runner,
        run_mutation=not args.skip_mutation,
        min_mutation_score=args.min_mutation_score,
        receipt_out=args.receipt_out,
    )
    _emit_output(res, as_json=as_json, plain_text=res["digest"]["markdown"])
    return 0 if res["ok"] else 1


# =============================================================================
# 22. `policy`, 23. `activate`, 24. `deactivate`
# =============================================================================


def cmd_policy(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    pol_mod = load_vesper_module("vesper_redline_policy", "03_guards/_redline_policy.py")
    if args.policy_action == "validate":
        res = pol_mod.validate_policy_file(args.file, cwd=os.getcwd())
        if res["ok"]:
            plain = (
                f"Policy VALID: {res['path']} (schema_version={res['schema_version']}, "
                f"sha256={res['sha256'][:12]}, keys={','.join(res['keys'])})"
            )
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0
        example_txt = json.dumps(res["minimal_valid_example"], ensure_ascii=False, indent=2)
        plain = f"Policy INVALID: {res['error']}\nMinimal valid policy example:\n{example_txt}"
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 2
    raise ValueError(f"Unknown policy action: {args.policy_action!r}")


def cmd_activate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    am_mod = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")
    guard_path = (REPO_ROOT / "03_guards" / "redline_guard.py").resolve()
    try:
        res = am_mod.activate(
            policy_path=args.policy,
            commands=args.commands,
            preset=args.preset,
            rule_ledger_path=args.rule_ledger,
            mode=args.mode,
            bin_dir=args.bin_dir,
            state_file=args.state_file,
            profile_path=args.profile,
            no_profile=args.no_profile,
            persist_hint=args.persist_hint,
            print_env=args.print_env,
            dry_run=args.dry_run,
            force=args.force,
            guard_path=guard_path,
            python_bin=sys.executable,
            cwd=os.getcwd(),
        )
    except am_mod.PolicyValidationError as exc:
        err_payload = {
            "ok": False,
            "error": str(exc),
            "error_type": type(exc).__name__,
            **exc.details,
        }
        _emit_output(err_payload, as_json=as_json, plain_text=f"error: {exc}")
        return 2

    if as_json:
        _emit_output(res, as_json=True)
    elif args.print_env:
        print(res["env_export"])
    else:
        lines = [
            f"VesperOS Activation: {'DRY-RUN' if res['dry_run'] else 'ACTIVE'} (mode={res['mode']})",
            f"  bin_dir    : {res['bin_dir']}",
            f"  state_file : {res['state_file']}",
            f"  shims      : {', '.join(sorted(res['shims'].keys()))}",
            f"  export     : {res['env_export']}",
            f"  Note       : {res['boundary_note']}",
        ]
        if res.get("persist_hint"):
            ph = res["persist_hint"]
            lines.extend(
                [
                    "",
                    "# --- Container Entrypoint Restore Snippet ---",
                    ph["entrypoint_restore_script"],
                    "",
                    "# --- Dockerfile ENV Snippet ---",
                    ph["dockerfile_env_snippet"],
                ]
            )
        _emit_output(res, as_json=False, plain_text="\n".join(lines))
    return 0


def cmd_deactivate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    am_mod = load_vesper_module("vesper_activation_manager", "03_guards/activation_manager.py")
    res = am_mod.deactivate(
        state_file=args.state_file,
        force=args.force,
        dry_run=args.dry_run,
    )
    if res.get("already_inactive"):
        plain = f"VesperOS already inactive (state_file={res['state_file']})."
    else:
        plain = (
            f"VesperOS {'dry-run ' if res['dry_run'] else ''}deactivated: "
            f"removed {len(res['removed_shims'])} shim(s), "
            f"updated {len(res['updated_profiles'])} profile(s)."
        )
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0


# =============================================================================
# 25. `harden`, 26. `unharden`, 27. `audit`
# =============================================================================


def cmd_harden(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    hm_mod = load_vesper_module("vesper_hardening_manager", "03_guards/hardening_manager.py")
    res = hm_mod.harden(
        level=args.level,
        protected_files=args.protected,
        state_file=args.state_file,
        harden_state_file=args.harden_state,
        dry_run=args.dry_run,
        cwd=os.getcwd(),
    )
    plain_lines = [
        f"VesperOS Harden ({'DRY-RUN' if res['dry_run'] else res['effective_level']}): "
        f"{res['hardened_count']} file(s) tracked in {res['wal_path']}"
    ]
    if res.get("degraded") and res.get("manual_hint"):
        plain_lines.append(f"  Degraded to L1_CHMOD_ONLY; optional elevated command: {res['manual_hint']}")
    _emit_output(res, as_json=as_json, plain_text="\n".join(plain_lines))
    return 0 if res.get("ok") else 1


def cmd_unharden(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    hm_mod = load_vesper_module("vesper_hardening_manager", "03_guards/hardening_manager.py")
    res = hm_mod.unharden(
        recover=args.recover,
        for_envelope=args.for_envelope,
        harden_state_file=args.harden_state,
        dry_run=args.dry_run,
        cwd=os.getcwd(),
    )
    if res.get("already_unhardened"):
        plain = f"VesperOS already unhardened (wal={res['wal_path']})."
    else:
        plain = (
            f"VesperOS Unharden ({'DRY-RUN' if res.get('dry_run') else 'DONE'}): "
            f"restored={len(res['restored'])}, conflicts={len(res['conflicts'])}, skipped={len(res['skipped'])}"
        )
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0 if res.get("ok") else 1


def cmd_audit(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    hm_mod = load_vesper_module("vesper_hardening_manager", "03_guards/hardening_manager.py")
    res = hm_mod.run_audit(
        state_file=args.state_file,
        harden_state_file=args.harden_state,
        ledger_path=args.ledger,
        redlines_path=args.redlines,
        unlock_envelope=args.unlock_envelope,
        cwd=os.getcwd(),
    )
    plain_lines = [
        f"VesperOS Audit: {res['status']} (exit={res['exit_code']}, activation={res['activation_status']})"
    ]
    for f in res["findings"]:
        plain_lines.append(f"  - {f}")
    _emit_output(res, as_json=as_json, plain_text="\n".join(plain_lines))
    return int(res["exit_code"])


def cmd_xray(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    xray_mod = load_vesper_module("vesper_context_xray", "07_context/context_xray.py")
    res = xray_mod.run_xray(
        args.path,
        days=args.days,
        host=args.host,
        workspace_only=args.workspace_only,
        no_sessions=args.no_sessions,
        sessions_dir=args.sessions_dir,
        share=args.share,
        svg_out=args.svg,
        svg_aspect=args.svg_aspect,
        max_seconds=args.max_seconds,
        max_files=args.max_files,
    )
    plain_text = xray_mod.format_terminal_receipt(res)
    _emit_output(res, as_json=as_json, plain_text=plain_text)
    return 0 if res.get("ok") else 1


def _resolve_m1_state_dir(args: argparse.Namespace) -> Path:
    explicit = (
        getattr(args, "leaf_state_dir", None)
        or getattr(args, "sub_state_dir", None)
        or getattr(args, "root_state_dir", None)
    )
    if explicit is not None:
        return Path(explicit).expanduser()
    env_dir = os.environ.get("VESPER_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.cwd() / ".vesper"


def cmd_up(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    spine_mod = load_vesper_module("vesper_ledger_spine", "02_kernel/ledger_spine.py")
    m1_state_dir = _resolve_m1_state_dir(args)
    guard_path = (REPO_ROOT / "03_guards" / "redline_guard.py").resolve()
    res = spine_mod.run_vesper_up(
        workspace=args.workspace,
        state_dir=m1_state_dir,
        activate=bool(args.activate),
        preset=args.preset,
        policy_path=args.policy,
        mode=args.mode,
        bin_dir=args.bin_dir,
        state_file=args.state_file,
        profile_path=args.profile,
        no_profile=bool(args.no_profile),
        force=bool(args.force),
        guard_path=guard_path,
    )
    plain = spine_mod.format_up_report(res)
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0 if res.get("ok") else 1


def cmd_down(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    spine_mod = load_vesper_module("vesper_ledger_spine", "02_kernel/ledger_spine.py")
    m1_state_dir = _resolve_m1_state_dir(args)
    res = spine_mod.run_vesper_down(
        state_dir=m1_state_dir,
        state_file=args.state_file,
        force=bool(args.force),
        dry_run=bool(args.dry_run),
    )
    if res.get("already_inactive"):
        plain = f"VesperOS already inactive (state_file={res['state_file']})."
    else:
        plain = (
            f"VesperOS Down ({'DRY-RUN' if res['dry_run'] else 'CLEAN'}): "
            f"removed {len(res['removed_shims'])} shim(s), "
            f"updated {len(res['updated_profiles'])} profile(s)."
        )
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0


def cmd_exec(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    pager_mod = load_vesper_module("vesper_output_pager", "02_kernel/output_pager.py")
    m1_state_dir = _resolve_m1_state_dir(args)
    cmd_tokens = list(args.command or [])
    if cmd_tokens and cmd_tokens[0] == "--":
        cmd_tokens = cmd_tokens[1:]
    if not cmd_tokens:
        raise ValueError("vesper exec requires a command after '--' (e.g. vesper exec -- pytest -q)")
    want_json = bool(as_json or getattr(args, "json_meta", False))
    res = pager_mod.exec_with_paging(
        cmd_tokens,
        threshold_bytes=args.threshold_bytes,
        threshold_lines=args.threshold_lines,
        state_dir=m1_state_dir,
        allow_retry=bool(args.allow_retry),
        force_fold=bool(args.force_fold),
        emit_to_stdio=not want_json,
    )
    if want_json:
        safe_meta = {k: v for k, v in res.items() if k not in ("stdout_bytes", "stderr_bytes")}
        if res.get("stdout_bytes") is not None:
            safe_meta["stdout_bytes_len"] = len(res["stdout_bytes"])
        if res.get("stderr_bytes") is not None:
            safe_meta["stderr_bytes_len"] = len(res["stderr_bytes"])
        _emit_output(safe_meta, as_json=True)
    return int(res.get("exit_code", 1))


def cmd_page(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    pager_mod = load_vesper_module("vesper_output_pager", "02_kernel/output_pager.py")
    m1_state_dir = _resolve_m1_state_dir(args)
    res = pager_mod.read_page(
        args.page_id,
        lines=args.lines,
        grep=args.grep,
        raw=bool(args.raw),
        max_bytes=args.max_bytes,
        state_dir=m1_state_dir,
    )
    raw_bytes = res.pop("content_bytes", None)
    raw_truncated = res.pop("raw_bytes_truncated", False)
    if as_json:
        _emit_output(res, as_json=True)
    elif raw_bytes is not None:
        sys.stdout.buffer.write(raw_bytes)
        if raw_truncated:
            sys.stdout.buffer.write(
                f"\n[VESPER PAGE TRUNCATED] Showing first {len(raw_bytes)} of {res['raw_bytes']} bytes.\n".encode("ascii")
            )
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(str(res.get("content") or ""))
        sys.stdout.flush()
    return 0


def cmd_slim(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    slim_mod = load_vesper_module("vesper_memory_slimmer", "07_context/memory_slimmer.py")
    explicit_state_dir = _resolve_m1_state_dir(args)
    action = args.slim_action
    if action == "skills":
        pager_mod = load_vesper_module("vesper_output_pager", "02_kernel/output_pager.py")
        if args.apply:
            res = pager_mod.apply_skills_slim(
                args.skills_dir,
                skill_names=args.skills,
                all_non_dmi=bool(args.all_non_dmi),
                state_dir=explicit_state_dir,
            )
            if res.get("ok"):
                plain = (
                    f"VesperOS Slim Skills Applied: tx={res['tx_id']} | "
                    f"updated={res['target_count']} skill(s) (deduped={res['symlink_dedup_count']}, "
                    f"est_startup_saved={res['estimated_startup_bytes_saved']} B, host_support={res['host_support']})"
                )
            else:
                plain = f"VesperOS Slim Skills Skipped ({res.get('reason')}): discovered={res.get('discovered_count', 0)}"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0 if res.get("ok") else 1
        res = pager_mod.plan_skills_slim(
            args.skills_dir,
            skill_names=args.skills,
            all_non_dmi=bool(args.all_non_dmi),
        )
        lines = [
            f"VesperOS Slim Skills Plan (read-only): {res['target_count']} target(s) of {res['discovered_count']} skill(s) "
            f"(symlink_dedup={res['symlink_dedup_count']}, est_startup_saved={res['estimated_startup_bytes_saved']} B)"
        ]
        lines.append(f"  Host support: {res['host_support']}")
        for t in res["targets"]:
            lines.append(f"  - {t['skill_name']}: {t['path']}")
        if res["diff_preview"]:
            lines.append(res["diff_preview"].rstrip("\n"))
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if action == "rules":
        pager_mod = load_vesper_module("vesper_output_pager", "02_kernel/output_pager.py")
        if args.apply:
            res = pager_mod.apply_rules_slim(
                args.spec,
                targets=args.targets,
                workspace=args.workspace,
                state_dir=explicit_state_dir,
            )
            if res.get("already_in_sync"):
                plain = f"VesperOS Slim Rules: already in sync ({res['rule_count']} rules)."
            else:
                plain = (
                    f"VesperOS Slim Rules Applied: tx={res['tx_id']} | "
                    f"created={len(res['created_files'])}, updated={len(res['updated_files'])} ({res['rule_count']} rules)"
                )
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0 if res.get("ok") else 1
        res = pager_mod.plan_rules_slim(
            args.spec,
            targets=args.targets,
            workspace=args.workspace,
        )
        lines = [
            f"VesperOS Slim Rules Plan (read-only): project={res['project']} | "
            f"rules={res['rule_count']} | created={len(res['created_files'])}, updated={len(res['updated_files'])}"
        ]
        if res["diff_preview"]:
            lines.append(res["diff_preview"].rstrip("\n"))
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if action == "memory":
        if args.apply:
            res = slim_mod.apply_memory_slim(
                args.target_file,
                target_bytes=args.target_bytes,
                out_dir=args.out_dir,
                min_entry_bytes=args.min_entry_bytes,
                state_dir=explicit_state_dir,
            )
            if res.get("ok"):
                plain = (
                    f"VesperOS Slim Applied: tx={res['tx_id']} | "
                    f"{res['before_bytes']} B -> {res['after_bytes']} B (saved {res['saved_bytes']} B, "
                    f"offloaded={res['offload_count']}, pinned_kept={res['pinned_kept_count']})"
                )
            else:
                plain = (
                    f"VesperOS Slim Refused ({res.get('reason')}): "
                    f"{res['before_bytes']} B -> {res['projected_after_bytes']} B "
                    f"(pinned_kept={res['pinned_kept_count']}, short_or_pointer={res['short_or_pointer_kept_count']})"
                )
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0 if res.get("ok") else 1
        res = slim_mod.plan_memory_slim(
            args.target_file,
            target_bytes=args.target_bytes,
            out_dir=args.out_dir,
            min_entry_bytes=args.min_entry_bytes,
        )
        lines = [
            f"VesperOS Slim Plan (read-only): {res['before_bytes']} B -> {res['projected_after_bytes']} B "
            f"(saved {res['saved_bytes']} B, offload={res['offload_count']}, pinned_kept={res['pinned_kept_count']})"
        ]
        for item in res["non_resident_summary"]:
            lines.append(f"  - [{item['index']}] {item['date_or_tag']} {item['label']} ({item['bytes']} B -> {item['dest_rel_path']})")
        if res["diff_preview"]:
            lines.append(res["diff_preview"].rstrip("\n"))
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if action == "undo":
        res = slim_mod.undo_memory_slim(
            tx_id=args.tx,
            latest=args.latest,
            state_dir=explicit_state_dir,
            force=args.force,
        )
        if res.get("ok"):
            plain = (
                f"VesperOS Slim Undone: tx={res['tx_id']} | "
                f"restored={len(res['restored_files'])}, unlinked={len(res['unlinked_files'])}"
            )
        else:
            plain = f"VesperOS Slim Undo Refused ({res.get('reason')}): tx={res.get('tx_id')}"
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res.get("ok") else 1
    res = slim_mod.slim_status(state_dir=explicit_state_dir)
    lines = [
        f"VesperOS Slim Status: {res['transaction_count']} transactions | "
        f"latest_applied={res['latest_applied_tx']} | active_saved={res['active_saved_bytes']} B"
    ]
    for row in res["transactions"]:
        lines.append(f"  - {row['tx_id']} [{row['status']}] {row['before_bytes']} B -> {row['after_bytes']} B (saved {row['saved_bytes']} B)")
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return 0


# =============================================================================
# Argument Parser Construction
# =============================================================================


def _attach_global_flags(parser: argparse.ArgumentParser, prefix: str) -> None:
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        dest=f"{prefix}state_dir",
        help="Runtime state directory for brain.db and undo_journal (defaults to $VESPER_STATE_DIR or isolated temp dir).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        dest=f"{prefix}as_json",
        help="Emit structured JSON output.",
    )


class _ArgumentError(ValueError):
    """Preserve the failing parser so the CLI can emit plain usage or structured JSON errors."""

    def __init__(self, parser: argparse.ArgumentParser, message: str):
        super().__init__(message)
        self.parser = parser


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _ArgumentError(self, message)


def build_parser() -> argparse.ArgumentParser:
    epilog_text = (
        "Core Porcelain Workflows:\n"
        "  1. Quickstart & Drills:  vesper up [--activate --preset recommended] | vesper down\n"
        "  2. Output Pager & Loop:  vesper exec -- <cmd> | vesper page <id> --lines 1:80\n"
        "  3. Context X-Ray:        vesper xray [path] --share --svg card.svg\n"
        "  4. Lossless Slimmer:     vesper slim memory MEMORY.md --plan | skills <dir> | rules --spec <json> | undo --latest\n"
        "  5. Guard Lifecycle:      vesper activate --preset recommended | vesper doctor | vesper audit\n"
        "  6. Rule Ratchet:         vesper rules scan|compile|mutate|apply|gate|promote|report\n"
        "  7. Hardening & Undo:     vesper harden --level immutable | vesper unharden | vesper undo\n\n"
        "Run 'vesper --help-all' for the complete grouped command reference."
    )
    parser = _ArgumentParser(
        prog="vesper.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "VesperOS: host-agnostic, zero-dependency context X-ray, output pager, lossless slimmer,\n"
            "deterministic safety guardrails, 4-gate verification, and zero-idle event CLI (100% Python stdlib)."
        ),
        epilog=epilog_text,
    )
    parser.add_argument("--version", action="version", version=f"vesper {__version__}")
    parser.add_argument("--help-all", action="store_true", default=False, help="Show the complete grouped reference of all VesperOS commands.")
    _attach_global_flags(parser, prefix="root_")

    sub = parser.add_subparsers(dest="subcmd", required=True)

    # 0a. up
    p_up = sub.add_parser("up", help="Run 5s Context X-Ray + 2 live safety & output-folding drills (non-invasive by default; --activate to arm).")
    _attach_global_flags(p_up, prefix="sub_")
    p_up.add_argument("--workspace", type=Path, default=None, help="Target workspace directory to scan (default: current directory).")
    p_up.add_argument("--activate", action="store_true", default=False, help="Arm PATH shims and shell profile after live drills pass.")
    p_up.add_argument("--preset", choices=("recommended", "writes"), default="recommended", help="Shim command preset for preview/activation (default: recommended).")
    p_up.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file.")
    p_up.add_argument("--mode", choices=("auto", "interactive", "unattended"), default="auto", help="Supervision mode (default: auto).")
    p_up.add_argument("--bin-dir", type=Path, default=None, help="Optional custom shim directory.")
    p_up.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_up.add_argument("--profile", type=Path, default=None, help="Optional custom POSIX shell profile file.")
    p_up.add_argument("--no-profile", action="store_true", default=False, help="Skip modifying any shell profile file during --activate.")
    p_up.add_argument("--force", action="store_true", default=False, help="Allow overwriting existing non-VesperOS files in --bin-dir during --activate.")

    # 0b. down
    p_down = sub.add_parser("down", help="Cleanly deactivate VesperOS-managed shims, verified shell profile block, and up receipt.")
    _attach_global_flags(p_down, prefix="sub_")
    p_down.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_down.add_argument("--force", action="store_true", default=False, help="Force removal of modified profile blocks or shims retaining managed marker.")
    p_down.add_argument("--dry-run", action="store_true", default=False, help="Preview deactivation without modifying disk.")

    # 0c. exec (alias: run)
    p_exec = sub.add_parser("exec", aliases=["run"], help="Run a command behind the process-boundary output pager and retry-loop breaker.")
    _attach_global_flags(p_exec, prefix="sub_")
    p_exec.add_argument("--threshold-bytes", type=int, default=4096, help="Minimum UTF-8 bytes before folding output (default: 4096).")
    p_exec.add_argument("--threshold-lines", type=int, default=80, help="Minimum lines before folding output (default: 80).")
    p_exec.add_argument("--allow-retry", action="store_true", default=False, help="Bypass the 3rd-run identical-failure retry breaker once.")
    p_exec.add_argument("--force-fold", action="store_true", default=False, help="Fold non-binary output regardless of size thresholds.")
    p_exec.add_argument("--json-meta", action="store_true", default=False, help="Emit structured JSON execution metadata instead of terminal text.")
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command and arguments to execute (optionally preceded by '--').")

    # 0d. page
    p_page = sub.add_parser("page", help="Read back a SHA-256 verified lossless output page by page_id (--lines, --grep, or --raw).")
    _attach_global_flags(p_page, prefix="sub_")
    p_page.add_argument("page_id", type=str, help="Page identifier printed by 'vesper exec'.")
    page_mode = p_page.add_mutually_exclusive_group()
    page_mode.add_argument("--lines", type=str, default=None, help="1-based inclusive line range START:END (e.g. 1:80).")
    page_mode.add_argument("--grep", type=str, default=None, help="Case-insensitive regex (or literal fallback) filter with line numbers.")
    page_mode.add_argument("--raw", action="store_true", default=False, help="Emit raw page text bounded by --max-bytes.")
    p_page.add_argument("--max-bytes", type=int, default=16384, help="Maximum UTF-8 bytes to emit (0 for unbounded; default: 16384).")

    # 1. status
    p_status = sub.add_parser("status", help="Report 5-layer module readiness, brain.db 6-table counts, active undo snapshots, kill_all state, and privacy_lint result.")
    _attach_global_flags(p_status, prefix="sub_")

    # 2. init-db
    p_init = sub.add_parser("init-db", help="Idempotently initialize SQLite WAL brain.db.")
    _attach_global_flags(p_init, prefix="sub_")
    p_init.add_argument("--db", type=Path, default=None, help="Optional custom path for brain.db.")

    # 3. index-atoms
    p_idx = sub.add_parser("index-atoms", help="Incrementally index a Markdown knowledge atoms directory (read-only).")
    _attach_global_flags(p_idx, prefix="sub_")
    p_idx.add_argument("--dir", type=Path, required=True, help="Root directory of Markdown knowledge atoms to scan read-only.")
    p_idx.add_argument("--db", type=Path, default=None, help="Optional custom target brain.db path.")
    p_idx.add_argument("--no-prune", action="store_true", help="Keep historical database entries that are no longer present in the target directory.")

    # 4. intent
    p_intent = sub.add_parser("intent", help="Compile an intent capsule, recall top-3 atoms (<=600 B), and render a 7-line decision card.")
    _attach_global_flags(p_intent, prefix="sub_")
    p_intent.add_argument("utterance", type=str, help="Natural-language command text (supports multi-action utterances).")
    p_intent.add_argument("--speak", action="store_true", help="Synthesize an offline .aiff audio briefing via /usr/bin/say (macOS).")
    p_intent.add_argument("--audio-out", type=Path, default=None, help="Target output path for the .aiff audio briefing.")

    # 5. undo
    p_undo = sub.add_parser("undo", help="10-minute instant rollback journal operations (snapshot | restore | list | expire).")
    _attach_global_flags(p_undo, prefix="sub_")
    p_undo.add_argument("--journal", type=Path, default=None, help="Optional custom undo journal directory.")
    undo_sub = p_undo.add_subparsers(dest="undo_action", required=True)

    p_u_snap = undo_sub.add_parser("snapshot", help="Create an instant copy-on-write snapshot of a target file.")
    _attach_global_flags(p_u_snap, prefix="leaf_")
    p_u_snap.add_argument("target_pos", nargs="?", default=None, help="Target file path (positional).")
    p_u_snap.add_argument("--target", type=Path, default=None, help="Target file path.")
    p_u_snap.add_argument("--ttl", type=float, default=600.0, help="Snapshot TTL in seconds (default: 600).")
    p_u_snap.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_rest = undo_sub.add_parser("restore", help="Atomically restore a file by action_id with SHA-256 verification.")
    _attach_global_flags(p_u_rest, prefix="leaf_")
    p_u_rest.add_argument("action_id_pos", nargs="?", default=None, help="Snapshot action_id (positional).")
    p_u_rest.add_argument("--action-id", type=str, default=None, help="Snapshot action_id.")
    p_u_rest.add_argument("--force", action="store_true", help="Allow restoring an expired snapshot.")
    p_u_rest.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_list = undo_sub.add_parser("list", help="List all snapshots in the undo journal.")
    _attach_global_flags(p_u_list, prefix="leaf_")
    p_u_list.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_exp = undo_sub.add_parser("expire", help="Clean up expired snapshot clones without touching original files.")
    _attach_global_flags(p_u_exp, prefix="leaf_")
    p_u_exp.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_trm = undo_sub.add_parser("tombstone-remove", help="Move an allowlisted derived file into the 30-day same-volume tombstone vault.")
    _attach_global_flags(p_u_trm, prefix="leaf_")
    p_u_trm.add_argument("--target", type=Path, required=True, help="Target file inside ephemeral-root.")
    p_u_trm.add_argument("--ephemeral-root", type=Path, action="append", required=True, help="Explicit allowlisted ephemeral root directory.")
    p_u_trm.add_argument("--reason", type=str, default="ephemeral_cleanup", help="Tombstone removal reason.")
    p_u_trm.add_argument("--ttl-days", type=float, default=30.0, help="Retention TTL in days (minimum 30).")
    p_u_trm.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_trst = undo_sub.add_parser("tombstone-restore", help="Restore a tombstoned file with SHA-256 and collision protection.")
    _attach_global_flags(p_u_trst, prefix="leaf_")
    p_u_trst.add_argument("--tombstone-id", type=str, required=True, help="Tombstone ID to restore.")
    p_u_trst.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_tlst = undo_sub.add_parser("tombstone-list", help="List tombstoned files in the ledger.")
    _attach_global_flags(p_u_tlst, prefix="leaf_")
    p_u_tlst.add_argument("--all", action="store_true", dest="include_inactive", help="Include restored and pruned entries.")
    p_u_tlst.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    p_u_tprn = undo_sub.add_parser("tombstone-prune", help="Prune expired tombstones strictly inside the vault.")
    _attach_global_flags(p_u_tprn, prefix="leaf_")
    p_u_tprn.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")

    # 6. arbitrate (alias: heal)
    p_arb = sub.add_parser(
        "arbitrate",
        aliases=["heal"],
        help="Run the 4-gate constructive self-healing isolated git worktree arbiter.",
    )
    _attach_global_flags(p_arb, prefix="sub_")
    p_arb.add_argument("--repo", type=Path, default=Path("."), help="Target Git repository path.")
    p_arb.add_argument("--finding", type=str, required=True, help="Path to a finding.json file or an inline JSON string.")
    p_arb.add_argument("--base-ref", type=str, default="HEAD", help="Baseline Git ref (default: HEAD).")
    arb_net = p_arb.add_mutually_exclusive_group()
    arb_net.add_argument("--sandbox-no-net", action="store_true", default=False, help="Require no-network sandboxing (fail-closed if unsupported on host).")
    arb_net.add_argument("--allow-network", action="store_true", default=False, help="Explicitly opt out of default no-network sandboxing and allow network access.")
    p_arb.add_argument(
        "--sandbox-fallback",
        choices=("auto", "fail-closed", "allow-unsafe"),
        default="auto",
        help="Behavior when live sandbox probe fails (auto fails closed in unattended mode).",
    )
    p_arb.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Execution supervision mode (defaults to VESPER_RUN_MODE or interactive).",
    )
    p_arb.add_argument(
        "--runner",
        choices=("auto", "seatbelt", "bwrap", "srt"),
        default="auto",
        help="Sandbox runner implementation (auto selects seatbelt on macOS, bwrap on Linux).",
    )
    p_arb.add_argument(
        "--immutable-path",
        action="append",
        default=[],
        dest="immutable_paths",
        help="Repeatable repo-relative path or glob pattern that patches must not modify, delete, rename, or create.",
    )

    # 7. nightwatch-demo
    p_demo = sub.add_parser("nightwatch-demo", help="Run a synthetic end-to-end 5-layer walkthrough and generate an offline cockpit HTML page.")
    _attach_global_flags(p_demo, prefix="sub_")
    p_demo.add_argument("--out", type=Path, required=True, help="Output directory for demo artifacts.")
    p_demo.add_argument("--no-audio", action="store_true", help="Skip /usr/bin/say audio file generation.")

    # 8. doctor
    p_doc = sub.add_parser("doctor", help="Run one-shot health checks (privacy lint, FTS5, redline guard self-tests, kernel engines, adapter probes, and activation coverage).")
    _attach_global_flags(p_doc, prefix="sub_")
    p_doc.add_argument(
        "--require-active",
        action="store_true",
        default=False,
        help="Fail with exit code 2 unless activation_status is ACTIVE (also enabled when VESPER_REQUIRE_ACTIVE=1).",
    )
    p_doc.add_argument(
        "--state-file",
        type=Path,
        default=None,
        help="Optional custom activation.json state file path.",
    )

    # 9. privacy-lint
    p_priv = sub.add_parser("privacy-lint", help="Run the Day-0 zero-privacy scan gate.")
    _attach_global_flags(p_priv, prefix="sub_")
    p_priv.add_argument("--root", type=Path, default=None, help="Target directory or file to scan (default: repository root).")
    p_priv.add_argument("--blocklist-file", type=Path, action="append", default=[], help="External plaintext sensitive-term blocklist file.")
    p_priv.add_argument("--blocklist-sha256", type=str, action="append", default=[], help="External SHA-256 blocklist JSON path or inline JSON.")

    # 10. triage
    p_triage = sub.add_parser("triage", help="G7 human-attention firewall: classify non-redline escalations and summarize sanitized audit logs.")
    _attach_global_flags(p_triage, prefix="sub_")
    p_triage.add_argument("--text", type=str, default=None, help="Escalation text to classify.")
    p_triage.add_argument("--role", type=str, default="worker", help="Caller role (default: worker; coordinator/reviewer are exempt).")
    p_triage.add_argument("--policy", type=Path, default=None, help="Optional external JSON policy file (fail-closed on malformed files).")
    p_triage.add_argument("--audit-log", type=Path, default=None, help="Optional output path for the sanitized JSONL audit log.")
    p_triage.add_argument(
        "--audit-summary",
        nargs="?",
        const="__DEFAULT__",
        default=None,
        help="Summarize a sanitized JSONL audit log (pass a file path, or omit to read state-dir/triage_audit.jsonl).",
    )
    p_triage.add_argument("--since-hours", type=float, default=24.0, help="Audit summary lookback window in hours (default: 24).")

    # 11. compile-rules
    p_comp = sub.add_parser("compile-rules", help="Compile thin multi-client rule shells and role cards from single-source JSON, or verify 1-byte drift.")
    _attach_global_flags(p_comp, prefix="sub_")
    p_comp.add_argument("--source", type=Path, default=None, help="Single-source JSON constitution file path.")
    p_comp.add_argument("--sample", action="store_true", help="Use the built-in zero-privacy sample constitution.")
    p_comp.add_argument("--out", type=Path, default=None, help="Output sandbox directory (required unless --dry-run is set).")
    p_comp.add_argument("--dry-run", action="store_true", help="Compile and validate in memory and compute manifest without writing to disk.")
    p_comp.add_argument("--verify", type=Path, default=None, help="Check a compiled output directory for 1-byte drift or unmanaged files.")

    # 12. scan-cache-bench
    p_bench = sub.add_parser("scan-cache-bench", help="Run the SQLite WAL content-addressed incremental scan cache 1,000-file benchmark.")
    _attach_global_flags(p_bench, prefix="sub_")
    p_bench.add_argument("--files", type=int, default=1000, help="Number of synthetic corpus files (default: 1000).")
    p_bench.add_argument("--rounds", type=int, default=5, help="Number of interleaved cold/warm rounds (default: 5).")
    p_bench.add_argument("--min-speedup", type=float, default=50.0, help="Minimum required warm-scan speedup ratio (default: 50.0).")
    p_bench.add_argument("--no-content-hash", action="store_true", help="Skip SHA-256 verification (anti-false-green hashing is enabled by default).")

    # 13. event-tick
    p_tick = sub.add_parser("event-tick", help="Run a single zero-LLM-idle event kernel tick (persisted to brain.db).")
    _attach_global_flags(p_tick, prefix="sub_")
    p_tick.add_argument("--db", type=Path, default=None, help="Optional custom brain.db path (default: state-dir/brain.db).")
    p_tick.add_argument("--hooks", type=Path, default=None, help="Optional read-only command sensor hooks JSON config file.")
    p_tick.add_argument("--events-json", type=str, default=None, help="Optional events JSON file path or inline JSON for deterministic injection.")
    p_tick.add_argument("--batch-window", type=float, default=0.0, help="Batch aggregation window in seconds (default: 0).")
    p_tick.add_argument("--cooldown-sec", type=float, default=0.0, help="Sensor cooldown window in seconds (default: 0).")
    p_tick.add_argument("--dedupe-window-sec", type=float, default=300.0, help="Event fingerprint deduplication window in seconds (default: 300).")
    p_tick.add_argument("--max-wake-bytes", type=int, default=500, help="Maximum UTF-8 byte size for wake payloads (default: 500).")
    p_tick.add_argument("--force-flush", action="store_true", help="Force-flush any pending aggregated batch.")
    p_tick.add_argument("--now", type=float, default=None, help="Optional deterministic Unix timestamp in seconds.")

    # 14. sign-envelope
    p_sign = sub.add_parser("sign-envelope", help="Cryptographically sign a G6 unlock envelope offline (hmac-sha256 / ssh-ed25519).")
    _attach_global_flags(p_sign, prefix="sub_")
    p_sign.add_argument("--input", type=Path, required=True, help="Path to the draft unlock envelope JSON file.")
    p_sign.add_argument("--alg", choices=("hmac-sha256", "ssh-ed25519"), required=True, help="Cryptographic signing algorithm.")
    p_sign.add_argument("--key-id", type=str, required=True, help="Signing key identifier or SSH principal name.")
    p_sign.add_argument("--key-file", type=Path, default=None, help="Path to an Ed25519 private key or HMAC secret file (HMAC also reads VESPER_ENVELOPE_HMAC_KEY).")
    p_sign.add_argument("--nonce", type=str, default=None, help="Optional custom random nonce (auto-generates a 128-bit random string if omitted).")
    p_sign.add_argument("--output", type=Path, default=None, help="Optional output path for the signed envelope (prints JSON to stdout if omitted).")

    # 15. install-hooks
    p_hooks = sub.add_parser("install-hooks", help="Generate or safely merge Antigravity / Claude Code / Generic red-line hook configurations.")
    _attach_global_flags(p_hooks, prefix="sub_")
    p_hooks.add_argument("--client", choices=("antigravity", "claude-code", "generic"), required=True, help="Target agent client format.")
    p_hooks.add_argument("--output", type=Path, default=None, help="Optional output JSON path (prints to stdout if omitted; never edits user home directories automatically).")
    p_hooks.add_argument("--dry-run", action="store_true", help="Print valid hook configuration JSON to stdout without writing to disk.")
    p_hooks.add_argument("--mode", choices=("interactive", "unattended"), default=None, help="Optional fixed supervision mode.")
    p_hooks.add_argument("--protocol", choices=("auto", "antigravity", "claude-code", "generic"), default="auto", help="Hook protocol mode (defaults to matching --client).")

    # 16. emit-timer
    p_timer = sub.add_parser("emit-timer", help="Generate launchd (.plist) or systemd (.service + .timer) zero-idle scheduler templates.")
    _attach_global_flags(p_timer, prefix="sub_")
    p_timer.add_argument("--target", choices=("launchd", "systemd"), required=True, help="Target host scheduler type.")
    p_timer.add_argument("--interval", type=int, default=300, help="Tick interval in seconds (must be >= 10, default: 300).")
    p_timer.add_argument("--label", type=str, default=None, help="Job label (restricted to [A-Za-z0-9._-]+).")
    p_timer.add_argument("--output", type=Path, default=None, help="Optional output path (file for launchd, directory for systemd; prints to stdout if omitted).")

    # 17. jit
    p_jit = sub.add_parser("jit", help="JIT incremental crystallizer (observe | promote | check | deopt | run | status).")
    _attach_global_flags(p_jit, prefix="sub_")
    p_jit.add_argument("--db", type=Path, default=None, help="Optional SQLite WAL ledger path.")
    jit_sub = p_jit.add_subparsers(dest="jit_action", required=True)
    for jact, jhelp in (("observe", "Record a verified task execution."), ("promote", "Promote an observed task to crystallized."), ("check", "Check for a 0-token receipt reuse hit."), ("deopt", "Deopt a crystallized task."), ("run", "Execute a crystallized tool with auto-deopt."), ("status", "Inspect JIT ledger status.")):
        jp = jit_sub.add_parser(jact, help=jhelp)
        _attach_global_flags(jp, prefix="leaf_")
        jp.add_argument("--db", type=Path, default=None, dest="leaf_db", help="Optional SQLite WAL ledger path.")
        if jact != "status":
            jp.add_argument("--task-key", required=True)
        else:
            jp.add_argument("--task-key", default=None)
        if jact in {"observe", "check", "run"}:
            jp.add_argument("--input-hash", required=True)
            jp.add_argument("--operator-version", required=True)
            jp.add_argument("--rule-version", required=True)
        if jact in {"observe", "promote"}:
            jp.add_argument("--tool-path", type=Path, required=(jact == "promote"), default=None)
            jp.add_argument("--output-sha256", default=None)
            jp.add_argument("--min-successes", type=int, default=2)
            jp.add_argument("--ttl", type=float, default=(86400.0 if jact == "observe" else None))
        if jact in {"observe", "promote", "check", "run"}:
            jp.add_argument("--output-path", type=Path, default=None)
        if jact == "deopt":
            jp.add_argument("--reason-code", default="MANUAL_DEOPT")
            jp.add_argument("--reason", default="")
            jp.add_argument("--input-hash", default=None)
        if jact == "run":
            jp.add_argument("--tool-arg", action="append", default=[])
            jp.add_argument("--expect-key", action="append", default=None)
            jp.add_argument("--timeout", type=float, default=10.0)
        if jact in {"deopt", "run"}:
            jp.add_argument("--immunity-bank", type=Path, default=None)

    # 18. tournament
    p_trn = sub.add_parser("tournament", help="APFS CoW offline 2-write 2-oracle tournament arena (run | immunity-list | immunity-add).")
    _attach_global_flags(p_trn, prefix="sub_")
    trn_sub = p_trn.add_subparsers(dest="tournament_action", required=True)
    p_tr = trn_sub.add_parser("run", help="Run a tournament from a JSON spec file.")
    _attach_global_flags(p_tr, prefix="leaf_")
    p_tr.add_argument("--spec", type=Path, required=True)
    p_tr.add_argument("--immunity-bank", type=Path, default=None)
    p_tr.add_argument("--base-dir", type=Path, default=None)
    p_tr.add_argument("--timeout", type=float, default=15.0)
    p_til = trn_sub.add_parser("immunity-list", help="List seeds in an Immunity Bank JSONL.")
    _attach_global_flags(p_til, prefix="leaf_")
    p_til.add_argument("--bank", type=Path, default=None)
    p_tia = trn_sub.add_parser("immunity-add", help="Add a failure replay seed to an Immunity Bank JSONL.")
    _attach_global_flags(p_tia, prefix="leaf_")
    p_tia.add_argument("--bank", type=Path, default=None)
    p_tia.add_argument("--oracle-id", required=True)
    p_tia.add_argument("--summary", required=True)
    p_tia.add_argument("--test-file", type=Path, default=None)
    p_tia.add_argument("--command-json", default=None)

    # 19. evolve
    p_ev = sub.add_parser("evolve", help="Self-evolution guard and morning digest (verify-receipt | check-diff | breaker-status | breaker-record | digest).")
    _attach_global_flags(p_ev, prefix="sub_")
    ev_sub = p_ev.add_subparsers(dest="evolve_action", required=True)
    p_evr = ev_sub.add_parser("verify-receipt", help="Verify an offline multi-vendor council receipt JSON.")
    _attach_global_flags(p_evr, prefix="leaf_")
    p_evr.add_argument("--receipt", type=Path, required=True)
    p_evr.add_argument("--expected-source-sha256", default=None)
    p_evr.add_argument("--min-vendors", type=int, default=2)
    p_ecd = ev_sub.add_parser("check-diff", help="Verify touched paths against frozen hot-path locks.")
    _attach_global_flags(p_ecd, prefix="leaf_")
    p_ecd.add_argument("--diff-json", type=Path, required=True)
    p_ecd.add_argument("--unlock-envelope", type=Path, default=None)
    p_ecd.add_argument("--nonce-db", type=Path, default=None)
    p_ebs = ev_sub.add_parser("breaker-status", help="Inspect circuit breaker status for canonical targets.")
    _attach_global_flags(p_ebs, prefix="leaf_")
    p_ebs.add_argument("--db", type=Path, default=None)
    p_ebs.add_argument("--target", action="append", required=True)
    p_ebs.add_argument("--change-class", required=True)
    p_ebr = ev_sub.add_parser("breaker-record", help="Record a failure or success on the circuit breaker.")
    _attach_global_flags(p_ebr, prefix="leaf_")
    p_ebr.add_argument("--db", type=Path, default=None)
    p_ebr.add_argument("--target", action="append", required=True)
    p_ebr.add_argument("--change-class", required=True)
    p_ebr.add_argument("--outcome", choices=("failure", "success"), required=True)
    p_ebr.add_argument("--reason", default="cli_recorded")
    p_ebr.add_argument("--cooldown", type=float, default=3600.0)
    p_edg = ev_sub.add_parser("digest", help="Generate a 1-card 3-line morning digest (default HOLD).")
    _attach_global_flags(p_edg, prefix="leaf_")
    p_edg.add_argument("--input", type=Path, default=None)
    p_edg.add_argument("--crystallized", type=int, default=0)
    p_edg.add_argument("--wins", type=int, default=0)
    p_edg.add_argument("--tokens-saved", type=int, default=0)
    p_edg.add_argument("--seconds-saved", type=float, default=0.0)
    p_edg.add_argument("--silenced", type=int, default=0)
    p_edg.add_argument("--circuit-broken", type=int, default=0)

    # 20. install-shims
    p_shims = sub.add_parser(
        "install-shims",
        help="Generate fail-closed POSIX command shims routing PATH-resolved commands through redline_guard.py.",
    )
    _attach_global_flags(p_shims, prefix="sub_")
    p_shims.add_argument("commands", nargs="*", help="Command name(s) to wrap (e.g. rm git curl).")
    p_shims.add_argument(
        "--preset",
        choices=("recommended", "writes"),
        default=None,
        help="Wrap the recommended 13-command write preset (rm mv cp dd truncate sed tee ln install rsync patch tar unzip).",
    )
    p_shims.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file.")
    p_shims.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Supervision mode passed to redline_guard.py (default: auto).",
    )
    p_shims.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Target directory for executable shims (defaults to dry-run preview when omitted).",
    )
    p_shims.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview generated shims without writing files to disk.",
    )
    p_shims.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting existing non-VesperOS files in --output-dir.",
    )

    # 21. rules
    p_rules = sub.add_parser(
        "rules",
        help="Zero-LLM prompt-to-code rule scanner, compiler, AST mutation gate, transactional apply, promote/demote/show, verifier, and savings reporter.",
    )
    _attach_global_flags(p_rules, prefix="sub_")
    rules_sub = p_rules.add_subparsers(dest="rules_action", required=True)

    p_rscan = rules_sub.add_parser("scan", help="Scan a Markdown prompt file and partition clauses into mechanical vs judgment rules.")
    _attach_global_flags(p_rscan, prefix="leaf_")
    p_rscan.add_argument("prompt_file", type=Path, help="Target Markdown prompt file to scan.")
    p_rscan.add_argument("--repo", type=Path, default=None, help="Optional repository root for relative path reporting.")

    p_rcomp = rules_sub.add_parser("compile", help="Compile a declarative mechanical rule_spec JSON into a stdlib validator and unittest suite.")
    _attach_global_flags(p_rcomp, prefix="leaf_")
    p_rcomp.add_argument("--spec", type=Path, required=True, help="Path to declarative rule_spec JSON file.")
    p_rcomp.add_argument("--rule-id", type=str, required=True, help="Unique rule identifier.")
    p_rcomp.add_argument("--validator-out", type=Path, required=True, help="Repo-relative output path for generated validator script.")
    p_rcomp.add_argument("--test-out", type=Path, required=True, help="Repo-relative output path for generated unittest suite.")
    p_rcomp.add_argument("--finding-out", type=Path, default=None, help="Optional repo-relative output path for generated finding.json.")
    p_rcomp.add_argument("--source-file", type=str, default=None, help="Optional repo-relative source prompt file path.")
    p_rcomp.add_argument("--line-start", type=int, default=1, help="1-based inclusive starting line in source file.")
    p_rcomp.add_argument("--line-end", type=int, default=1, help="1-based inclusive ending line in source file.")
    p_rcomp.add_argument("--title", type=str, default=None, help="Optional human-readable rule title.")
    p_rcomp.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")

    p_rmut = rules_sub.add_parser("mutate", help="Run pure-stdlib AST hollow-validator lint and single-site mutation testing.")
    _attach_global_flags(p_rmut, prefix="leaf_")
    p_rmut.add_argument("--validator", type=Path, required=True, help="Repo-relative path to validator script.")
    p_rmut.add_argument("--test", type=Path, action="append", required=True, dest="tests", help="Repo-relative test path (repeatable).")
    p_rmut.add_argument("--min-score", type=float, default=0.80, help="Minimum mutation kill score in (0, 1.0] (default: 0.80).")
    p_rmut.add_argument("--timeout", type=float, default=15.0, help="Per-mutant test timeout in seconds (default: 15.0).")
    p_rmut.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")

    p_rrep = rules_sub.add_parser("report", help="Quantify prompt byte shrinkage and heuristic token savings from rule_ledger.json.")
    _attach_global_flags(p_rrep, prefix="leaf_")
    p_rrep.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rrep.add_argument("--baseline-bytes", type=int, default=None, help="Optional pre-shrink prompt byte total.")
    p_rrep.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")

    p_rv = rules_sub.add_parser("verify", help="Verify rule_ledger.json schema, containment, and 1-byte source/validator drift.")
    _attach_global_flags(p_rv, prefix="leaf_")
    p_rv.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rv.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")

    p_rg = rules_sub.add_parser("gate", help="Verify rule ledger, run AST mutation testing, and gate codifiable findings with mandatory immutable test_paths.")
    _attach_global_flags(p_rg, prefix="leaf_")
    p_rg.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rg.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_rg.add_argument("--base-ref", type=str, default="HEAD", help="Git base ref for isolated arbitration (default: HEAD).")
    rg_net = p_rg.add_mutually_exclusive_group()
    rg_net.add_argument("--sandbox-no-net", action="store_true", default=False, help="Require no-network sandboxing (fail-closed if unsupported on host).")
    rg_net.add_argument("--allow-network", action="store_true", default=False, help="Explicitly opt out of default no-network sandboxing.")
    p_rg.add_argument(
        "--sandbox-fallback",
        choices=("auto", "fail-closed", "allow-unsafe"),
        default="auto",
        help="Behavior when live sandbox probe fails (auto fails closed in unattended mode).",
    )
    p_rg.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Execution supervision mode (defaults to VESPER_RUN_MODE or interactive).",
    )
    p_rg.add_argument(
        "--runner",
        choices=("auto", "seatbelt", "bwrap", "srt"),
        default="auto",
        help="Sandbox runner implementation (auto selects seatbelt on macOS, bwrap on Linux).",
    )
    p_rg.add_argument(
        "--skip-mutation",
        action="store_true",
        default=False,
        help="Skip AST mutation gate (legacy fast smoke checks only).",
    )
    p_rg.add_argument(
        "--min-mutation-score",
        type=float,
        default=0.80,
        help="Minimum AST mutation kill score in (0, 1.0] (default: 0.80).",
    )
    p_rg.add_argument(
        "--receipt-out",
        type=Path,
        default=None,
        help="Optional output path to write bound gate_receipt JSON for explicit promotion.",
    )

    p_rh = rules_sub.add_parser("hash-slice", help="Compute deterministic UTF-8 LF-normalized SHA-256 of a 1-based inclusive line range.")
    _attach_global_flags(p_rh, prefix="leaf_")
    p_rh.add_argument("--file", type=Path, required=True, help="Source document file path.")
    p_rh.add_argument("--line-start", type=int, required=True, help="1-based inclusive starting line number.")
    p_rh.add_argument("--line-end", type=int, required=True, help="1-based inclusive ending line number.")

    p_rinit = rules_sub.add_parser("init-spec", help="Generate a starter declarative rule_spec JSON template.")
    _attach_global_flags(p_rinit, prefix="leaf_")
    p_rinit.add_argument(
        "--kind",
        choices=(
            "forbid_command_pattern",
            "forbid_path",
            "forbid_regex_in_files",
            "max_file_bytes",
            "require_file_exists",
            "require_json_keys",
        ),
        default="forbid_path",
        help="Declarative mechanical rule kind (default: forbid_path).",
    )
    p_rinit.add_argument("--output", type=Path, default=None, help="Optional output file path for the generated spec JSON.")

    p_rapply = rules_sub.add_parser(
        "apply",
        help="Transactionally compile, mutation-test, register ledger, verify, and gate a declarative rule spec.",
    )
    _attach_global_flags(p_rapply, prefix="leaf_")
    p_rapply.add_argument("--spec", type=Path, required=True, help="Path to declarative rule_spec JSON file.")
    p_rapply.add_argument("--repo", type=Path, required=True, help="Target repository directory.")
    p_rapply.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rapply.add_argument("--out-dir", type=Path, default=None, help="Optional repo-relative output directory for generated files.")
    p_rapply.add_argument("--source-file", type=str, default=None, help="Explicit repo-relative source prompt file path.")
    p_rapply.add_argument(
        "--no-source",
        "--pure-spec",
        action="store_true",
        default=False,
        dest="no_source",
        help="Register rule in sourceless pure-spec mode (skips clause-evaporation check).",
    )
    p_rapply.add_argument("--receipt-out", type=Path, default=None, help="Optional output path to write bound gate_receipt JSON.")
    p_rapply.add_argument("--dry-run", action="store_true", default=False, help="Preview planned output paths without writing files.")
    p_rapply.add_argument(
        "--min-mutation-score",
        type=float,
        default=0.80,
        help="Minimum AST mutation kill score in (0, 1.0] (default: 0.80).",
    )

    p_rprom = rules_sub.add_parser(
        "promote",
        help="Explicitly promote a gated rule from pending to verified with operator authorization.",
    )
    _attach_global_flags(p_rprom, prefix="leaf_")
    p_rprom.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rprom.add_argument("--rule-id", type=str, required=True, help="Rule identifier to promote.")
    p_rprom.add_argument("--gate-receipt", type=Path, required=True, help="Path to bound gate_receipt JSON file.")
    p_rprom.add_argument("--repo", type=Path, default=None, help="Optional repository directory for live validator verification.")
    p_rprom.add_argument("--unlock-envelope", type=Path, default=None, help="Optional signed G6 unlock envelope path.")
    p_rprom.add_argument("--approval-token-file", type=Path, default=None, help="Optional read-only CI approval token file bound to ir_sha256.")

    p_rdem = rules_sub.add_parser(
        "demote",
        help="Explicitly demote a verified rule back to pending with operator authorization.",
    )
    _attach_global_flags(p_rdem, prefix="leaf_")
    p_rdem.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rdem.add_argument("--rule-id", type=str, required=True, help="Rule identifier to demote.")
    p_rdem.add_argument("--unlock-envelope", type=Path, default=None, help="Optional signed G6 unlock envelope path.")
    p_rdem.add_argument("--approval-token-file", type=Path, default=None, help="Optional read-only CI approval token file bound to ir_sha256.")

    p_rshow = rules_sub.add_parser(
        "show",
        help="Inspect one rule's origin, status, canonical IR, hashes, and enforcement scope.",
    )
    _attach_global_flags(p_rshow, prefix="leaf_")
    p_rshow.add_argument("rule_id", type=str, help="Rule identifier to inspect.")
    p_rshow.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")

    # 22. policy
    p_pol = sub.add_parser("policy", help="Validate VesperOS protected_paths.json policy files (validate).")
    _attach_global_flags(p_pol, prefix="sub_")
    pol_sub = p_pol.add_subparsers(dest="policy_action", required=True)
    p_pval = pol_sub.add_parser("validate", help="Strictly validate a protected_paths.json policy file against runtime rules.")
    _attach_global_flags(p_pval, prefix="leaf_")
    p_pval.add_argument("file", type=Path, help="Path to protected_paths.json policy file.")

    # 23. activate
    p_act = sub.add_parser(
        "activate",
        help="Transactionally install VesperOS PATH shims, update shell profile idempotently, run live probe, and record activation state.",
    )
    _attach_global_flags(p_act, prefix="sub_")
    p_act.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file (validated before any write).")
    p_act.add_argument("--commands", nargs="+", default=None, help="Command name(s) to wrap (default: rm mv cp dd).")
    p_act.add_argument(
        "--preset",
        choices=("recommended", "writes"),
        default=None,
        help="Wrap the recommended 13-command write preset (rm mv cp dd truncate sed tee ln install rsync patch tar unzip).",
    )
    p_act.add_argument("--rule-ledger", type=Path, default=None, help="Optional rule_ledger.json path pinned for G8 runtime enforcement.")
    p_act.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Supervision mode passed to redline_guard.py (default: auto).",
    )
    p_act.add_argument("--bin-dir", type=Path, default=None, help="Target shim directory (default: $XDG_DATA_HOME/vesper/shims or ~/.local/share/vesper/shims).")
    p_act.add_argument("--state-file", type=Path, default=None, help="Activation state file path (default: $XDG_STATE_HOME/vesper/activation.json).")
    p_act.add_argument("--profile", type=Path, default=None, help="Target POSIX shell profile file (default: auto-detected .zshrc/.bashrc/.profile).")
    p_act.add_argument("--no-profile", action="store_true", default=False, help="Skip modifying any shell profile file.")
    p_act.add_argument("--persist-hint", action="store_true", default=False, help="Emit container entrypoint restore script and Dockerfile ENV PATH snippet without editing files.")
    p_act.add_argument("--print-env", action="store_true", default=False, help="Emit POSIX export statements suitable for eval.")
    p_act.add_argument("--dry-run", action="store_true", default=False, help="Preview activation plan without writing files.")
    p_act.add_argument("--force", action="store_true", default=False, help="Allow overwriting existing non-VesperOS files in --bin-dir.")

    # 24. deactivate
    p_deact = sub.add_parser(
        "deactivate",
        help="Idempotently remove VesperOS-managed shims, verified shell profile block, and activation state file.",
    )
    _attach_global_flags(p_deact, prefix="sub_")
    p_deact.add_argument("--state-file", type=Path, default=None, help="Activation state file path (default: $XDG_STATE_HOME/vesper/activation.json).")
    p_deact.add_argument("--force", action="store_true", default=False, help="Remove modified profile blocks and recorded shims that retain the managed marker.")
    p_deact.add_argument("--dry-run", action="store_true", default=False, help="Preview deactivation actions without modifying disk.")

    # 25. harden
    p_hard = sub.add_parser(
        "harden",
        help="Reversibly harden static defense files with a WAL journal (chmod a-w or user-reversible immutable flags; never schg).",
    )
    _attach_global_flags(p_hard, prefix="sub_")
    p_hard.add_argument(
        "--level",
        choices=("standard", "immutable"),
        default="immutable",
        help="Hardening level: standard (chmod a-w) or immutable (auto-probe uchg/chattr +i with honest degradation).",
    )
    p_hard.add_argument(
        "--protected",
        type=Path,
        action="append",
        default=[],
        help="Explicit regular file path to harden in addition to static defense files (repeatable).",
    )
    p_hard.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_hard.add_argument("--harden-state", type=Path, default=None, help="Optional custom harden_state.json WAL path.")
    p_hard.add_argument("--dry-run", action="store_true", default=False, help="Preview files to harden without modifying disk.")

    # 26. unharden
    p_unhard = sub.add_parser(
        "unharden",
        help="Reversibly restore hardened flags and modes in reverse order verifying file identity (works even when policy.json is corrupt).",
    )
    _attach_global_flags(p_unhard, prefix="sub_")
    p_unhard.add_argument("--recover", action="store_true", default=False, help="Recover incomplete planned/applying WAL entries after interruption.")
    p_unhard.add_argument("--for-envelope", type=Path, default=None, help="Restrict unharden strictly to targets granted by a signed G6 unlock envelope.")
    p_unhard.add_argument("--harden-state", type=Path, default=None, help="Optional custom harden_state.json WAL path.")
    p_unhard.add_argument("--dry-run", action="store_true", default=False, help="Preview unharden restoration without modifying disk.")

    # 27. audit
    p_aud = sub.add_parser(
        "audit",
        help="Run a one-shot zero-daemon security audit (defense manifest SHA, shims, PATH shadow, G8 integrity, harden flags, unlock envelopes, redlines.json).",
    )
    _attach_global_flags(p_aud, prefix="sub_")
    p_aud.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_aud.add_argument("--harden-state", type=Path, default=None, help="Optional custom harden_state.json WAL path.")
    p_aud.add_argument("--ledger", type=Path, default=None, help="Optional rule_ledger.json path to audit.")
    p_aud.add_argument("--redlines", type=Path, default=None, help="Optional redlines.json path to audit.")
    p_aud.add_argument("--unlock-envelope", type=Path, default=None, help="Optional unlock envelope path to inspect for expiration.")

    # 28. xray
    p_xray = sub.add_parser(
        "xray",
        help="Run a 10-second zero-write Context X-Ray receipt (disk static, optional local session telemetry, share-safe SVG card).",
    )
    _attach_global_flags(p_xray, prefix="sub_")
    p_xray.add_argument("path", nargs="?", type=Path, default=Path("."), help="Target workspace directory to inspect read-only (default: current directory).")
    p_xray.add_argument("--days", type=int, default=7, help="Lookback window in days for local session telemetry logs (default: 7).")
    p_xray.add_argument(
        "--host",
        choices=("auto", "claude-code", "codex", "cursor", "antigravity", "all"),
        default="auto",
        help="Host target filter (default: auto).",
    )
    p_xray.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace files only without inspecting home directory host files.")
    p_xray.add_argument("--no-sessions", action="store_true", default=False, help="Skip scanning local JSONL session telemetry logs.")
    p_xray.add_argument("--sessions-dir", type=Path, default=None, help="Optional explicit directory containing local JSONL session logs.")
    p_xray.add_argument("--share", action="store_true", default=False, help="Anonymize output by stripping all paths, usernames, repo names, and raw text.")
    p_xray.add_argument("--svg", type=Path, default=None, help="Write a share-safe standalone dark-theme SVG receipt card to this path.")
    p_xray.add_argument("--svg-aspect", choices=("16:9", "4:5"), default="16:9", help="SVG card aspect ratio (default: 16:9).")
    p_xray.add_argument("--max-seconds", type=float, default=8.0, help="Soft time budget in seconds before returning a partial report (default: 8.0).")
    p_xray.add_argument("--max-files", type=int, default=500, help="Maximum number of files to inspect before returning a partial report (default: 500).")

    # 29. slim
    p_slim = sub.add_parser(
        "slim",
        help="Lossless memory, skill DMI, and 4-client managed-block rule slimmer with conflict-safe undo (memory | skills | rules | undo | status).",
    )
    _attach_global_flags(p_slim, prefix="sub_")
    slim_sub = p_slim.add_subparsers(dest="slim_action", required=True)

    p_smem = slim_sub.add_parser("memory", help="Plan or apply verbatim offloading of non-pinned entries from a Markdown memory file.")
    _attach_global_flags(p_smem, prefix="leaf_")
    p_smem.add_argument("target_file", type=Path, help="Target Markdown memory file (e.g. MEMORY.md).")
    p_smem.add_argument("--target-bytes", type=int, default=3500, help="Target resident UTF-8 byte ceiling (default: 3500).")
    p_smem.add_argument("--out-dir", type=Path, default=None, help="Archive directory inside the source directory (default: <target_dir>/memory).")
    p_smem.add_argument("--min-entry-bytes", type=int, default=140, help="Minimum entry byte size eligible for offloading (default: 140).")
    smem_mode = p_smem.add_mutually_exclusive_group()
    smem_mode.add_argument("--plan", action="store_true", default=False, help="Preview offload plan and diff without modifying disk (default).")
    smem_mode.add_argument("--apply", action="store_true", default=False, help="Apply lossless offload atomically with conservation proof and journal.")

    p_sskills = slim_sub.add_parser("skills", help="Plan or apply disable-model-invocation: true on SKILL.md files without altering body prose.")
    _attach_global_flags(p_sskills, prefix="leaf_")
    p_sskills.add_argument("skills_dir", type=Path, help="Root directory containing skill subdirectories with SKILL.md files.")
    p_sskills.add_argument("--skill", action="extend", nargs="+", default=[], dest="skills", help="Specific skill name(s) to mark manual-only (repeatable).")
    p_sskills.add_argument("--all-non-dmi", action="store_true", default=False, help="Target all discovered skills not already marked disable-model-invocation: true.")
    sskills_mode = p_sskills.add_mutually_exclusive_group()
    sskills_mode.add_argument("--plan", action="store_true", default=False, help="Preview SKILL.md frontmatter diff without modifying disk (default).")
    sskills_mode.add_argument("--apply", action="store_true", default=False, help="Apply frontmatter updates atomically with conflict-safe slim_journal undo.")

    p_srules = slim_sub.add_parser("rules", help="Render single-source rules JSON into 4-client managed blocks preserving all surrounding user content.")
    _attach_global_flags(p_srules, prefix="leaf_")
    p_srules.add_argument("--spec", type=Path, required=True, help="Single-source rules JSON file path (simple rules list or constitution JSON).")
    p_srules.add_argument("--targets", type=str, default="claude,codex,cursor,gemini", help="Comma-separated targets from claude,codex,cursor,gemini (default: all 4).")
    p_srules.add_argument("--workspace", type=Path, default=None, help="Target workspace directory (default: current directory).")
    srules_mode = p_srules.add_mutually_exclusive_group()
    srules_mode.add_argument("--plan", action="store_true", default=False, help="Preview managed-block diff without modifying disk (default).")
    srules_mode.add_argument("--apply", action="store_true", default=False, help="Apply managed-block updates atomically with conflict-safe slim_journal undo.")

    p_sundo = slim_sub.add_parser("undo", help="Conflict-safely restore a previously applied slim transaction to exact pre-apply bytes.")
    _attach_global_flags(p_sundo, prefix="leaf_")
    sundo_sel = p_sundo.add_mutually_exclusive_group()
    sundo_sel.add_argument("--tx", type=str, default=None, help="Specific slim transaction ID to undo.")
    sundo_sel.add_argument("--latest", action="store_true", default=False, help="Undo the latest applied slim transaction (default when --tx is omitted).")
    p_sundo.add_argument("--force", action="store_true", default=False, help="Force restore even if touched files were modified after --apply.")

    p_sstat = slim_sub.add_parser("status", help="Inspect slim journal transactions and total active saved bytes.")
    _attach_global_flags(p_sstat, prefix="leaf_")

    return parser


def format_help_all() -> str:
    parser = build_parser()
    groups = (
        "VesperOS Full Command Reference (Porcelain + Plumbing)\n"
        "======================================================\n\n"
        "1. Onboarding & Output Paging:\n"
        "   up, down, exec (alias: run), page\n\n"
        "2. Context X-Ray & Lossless Slimming:\n"
        "   xray, slim (memory | skills | rules | undo | status)\n\n"
        "3. Guardrails, Activation, Hardening & Audit:\n"
        "   activate, deactivate, doctor, audit, harden, unharden, install-hooks, install-shims, policy (validate), sign-envelope, privacy-lint, triage\n\n"
        "4. Prompt-to-Code Rules & Constitution Compiler:\n"
        "   rules (scan | compile | mutate | verify | gate | report | hash-slice | init-spec | apply | promote | demote | show), compile-rules\n\n"
        "5. Verification, Rollback & Local Event Kernel:\n"
        "   arbitrate (alias: heal), undo (snapshot | restore | list | expire | tombstone-*), status, init-db, index-atoms, intent, event-tick, emit-timer, scan-cache-bench, jit, tournament, evolve, nightwatch-demo\n\n"
    )
    return groups + parser.format_help()


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--help-all" in raw_args[:raw_args.index("--") if "--" in raw_args else None]:
        print(format_help_all())
        return 0
    parser = build_parser()
    try:
        args = parser.parse_args(raw_args)
    except _ArgumentError as exc:
        option_args = raw_args[:raw_args.index("--")] if "--" in raw_args else raw_args
        message = "Invalid X-Ray arguments in share mode" if {"xray", "--share"}.issubset(option_args) else str(exc)
        if "--json" in option_args:
            _emit_output({"ok": False, "error": message, "error_type": "ArgumentError"}, as_json=True)
            return 2
        exc.parser.print_usage(sys.stderr)
        exc.parser.exit(2, f"{exc.parser.prog}: error: {message}\n")

    as_json = bool(
        getattr(args, "root_as_json", False)
        or getattr(args, "sub_as_json", False)
        or getattr(args, "leaf_as_json", False)
    )
    explicit_state_dir = (
        getattr(args, "leaf_state_dir", None)
        or getattr(args, "sub_state_dir", None)
        or getattr(args, "root_state_dir", None)
    )
    dispatch = {
        "up": cmd_up,
        "down": cmd_down,
        "exec": cmd_exec,
        "run": cmd_exec,
        "page": cmd_page,
        "status": cmd_status,
        "init-db": cmd_init_db,
        "index-atoms": cmd_index_atoms,
        "intent": cmd_intent,
        "undo": cmd_undo,
        "arbitrate": cmd_arbitrate,
        "heal": cmd_arbitrate,
        "nightwatch-demo": cmd_nightwatch_demo,
        "doctor": cmd_doctor,
        "privacy-lint": cmd_privacy_lint,
        "triage": cmd_triage,
        "compile-rules": cmd_compile_rules,
        "scan-cache-bench": cmd_scan_cache_bench,
        "event-tick": cmd_event_tick,
        "sign-envelope": cmd_sign_envelope,
        "install-hooks": cmd_install_hooks,
        "emit-timer": cmd_emit_timer,
        "jit": cmd_jit,
        "tournament": cmd_tournament,
        "evolve": cmd_evolve,
        "install-shims": cmd_install_shims,
        "rules": cmd_rules,
        "policy": cmd_policy,
        "activate": cmd_activate,
        "deactivate": cmd_deactivate,
        "harden": cmd_harden,
        "unharden": cmd_unharden,
        "audit": cmd_audit,
        "xray": cmd_xray,
        "slim": cmd_slim,
    }
    handler = dispatch[args.subcmd]
    try:
        state_dir = _resolve_state_dir(explicit_state_dir)
        if args.subcmd in {"status", "init-db", "intent", "undo", "event-tick"}:
            if state_dir.exists() and not state_dir.is_dir():
                raise NotADirectoryError(f"State path is not a directory: {state_dir}")
        if args.subcmd == "triage":
            parent = next(path for path in (state_dir, *state_dir.parents) if path.exists())
            if not parent.is_dir():
                raise NotADirectoryError(f"State path is not a directory: {parent}")
        return handler(args, state_dir=state_dir, as_json=as_json)
    except Exception as exc:
        # Other handlers also report module-specific errors through this facade.
        message = "X-Ray failed in share mode" if args.subcmd == "xray" and args.share else str(exc)
        error = {"ok": False, "error": message, "error_type": type(exc).__name__}
        _emit_output(error, as_json=as_json or args.subcmd in _ALWAYS_JSON_SUBCMDS, plain_text=f"error: {message}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
