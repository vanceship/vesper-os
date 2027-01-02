#!/usr/bin/env python3
"""VesperOS unified CLI handlers (`02_kernel/_cli_handlers.py`).

100% Python 3.9+ stdlib implementation with a single cached dynamic module
loader (zero `tests/` dependencies), providing a unified CLI across all layers:
onboarding (`up`/`down`), process-boundary output paging (`exec`/`page`),
Context X-Ray & lossless slimmer (`xray`/`slim`), Poteto self-evolution trio
(`evolve ruminate|ablate|principles|init`), anti-recursion multi-model council
(`council models|ask|review`), guardrails, rules ratchet, and event kernel.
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
import stat
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import uuid

REPO_ROOT = Path(__file__).resolve().parent.parent
__version__ = "0.0.16"


def _workspace_root() -> Path:
    """Return outer checkout root when running under `<repo>/python/`, or `REPO_ROOT` in a wheel."""
    if REPO_ROOT.name == "python" and (REPO_ROOT.parent / "pyproject.toml").is_file():
        return REPO_ROOT.parent
    return REPO_ROOT

CORE_6_TABLES: Tuple[str, ...] = ("events", "contracts", "facts", "atoms", "races", "attention_ledger")
_LEGACY_EVOLVE_JSON_ACTIONS = frozenset({"verify-receipt", "check-diff", "breaker-status", "breaker-record"})
_ALWAYS_JSON_SUBCMDS = frozenset({"jit", "tournament"})

_MODULE_REGISTRY: Dict[str, Tuple[str, str]] = {
    "adapters": ("vesper_kernel_adapters", "02_kernel/adapters.py"),
    "brain_db": ("vesper_brain_db", "contrib/labs/brain_db.py"),
    "compiler_6op": ("vesper_compiler_6op", "contrib/labs/compiler_6op.py"),
    "constitution_compiler": ("vesper_constitution_compiler", "02_kernel/constitution_compiler.py"),
    "fast_scan_cache": ("vesper_fast_scan_cache", "02_kernel/fast_scan_cache.py"),
    "event_kernel": ("vesper_event_kernel", "contrib/labs/event_kernel.py"),
    "ledger_spine": ("vesper_ledger_spine", "02_kernel/ledger_spine.py"),
    "output_pager": ("vesper_output_pager", "02_kernel/output_pager.py"),
    "vtx_portable": ("vesper_vtx_portable", "02_kernel/vtx_portable.py"),
    "privacy_lint": ("vesper_privacy_lint", "03_guards/privacy_lint.py"),
    "heal_arbiter": ("vesper_heal_arbiter", "03_guards/heal_arbiter.py"),
    "undo_journal": ("vesper_undo_journal", "03_guards/undo_journal.py"),
    "escalation_triage": ("vesper_escalation_triage", "03_guards/escalation_triage.py"),
    "evolution_guard": ("vesper_evolution_guard", "03_guards/evolution_guard.py"),
    "redline_guard": ("vesper_redline_guard", "03_guards/redline_guard.py"),
    "redline_policy": ("vesper_redline_policy", "03_guards/_redline_policy.py"),
    "redline_g8": ("vesper_redline_g8", "03_guards/_redline_g8.py"),
    "activation_manager": ("vesper_activation_manager", "03_guards/activation_manager.py"),
    "hardening_manager": ("vesper_hardening_manager", "03_guards/hardening_manager.py"),
    "shim_generator": ("vesper_shim_generator", "03_guards/shim_generator.py"),
    "intent_compiler": ("vesper_intent_compiler", "contrib/labs/intent_compiler.py"),
    "decision_card": ("vesper_decision_card", "contrib/labs/decision_card.py"),
    "cockpit_ui": ("vesper_cockpit_ui", "contrib/labs/cockpit_ui.py"),
    "cockpit_server": ("vesper_cockpit_server", "04_cockpit/cockpit_server.py"),
    "knowledge_graph": ("vesper_knowledge_graph", "contrib/labs/knowledge_graph.py"),
    "nightwatch_racer": ("vesper_nightwatch_racer", "contrib/labs/nightwatch_racer.py"),
    "jit_crystallizer": ("vesper_jit_crystallizer", "contrib/labs/jit_crystallizer.py"),
    "tournament_arena": ("vesper_tournament_arena", "contrib/labs/tournament_arena.py"),
    "rule_crystallizer": ("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py"),
    "rule_receipt": ("vesper_rule_receipt", "05_engines/rule_receipt.py"),
    "mutation_tester": ("vesper_mutation_tester", "05_engines/mutation_tester.py"),
    "context_xray": ("vesper_context_xray", "07_context/context_xray.py"),
    "memory_slimmer": ("vesper_memory_slimmer", "07_context/memory_slimmer.py"),
    "poteto_loop": ("vesper_poteto_loop", "08_evolve/poteto_loop.py"),
    "model_council": ("vesper_model_council", "08_evolve/model_council.py"),
}

LAYER_MANIFEST: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("L1_cockpit", "Cockpit (Read-Only Local UI)", (
        "04_cockpit/cockpit_server.py",
    )),
    ("L2_isolated_lanes", "Context, Rule & Evolution Engines", (
        "05_engines/rule_crystallizer.py", "05_engines/_rule_lexicon.py", "05_engines/rule_receipt.py",
        "05_engines/mutation_tester.py", "06_playbooks/README.md", "06_playbooks/prompt_to_code_extraction.md",
        "07_context/__init__.py", "07_context/context_xray.py", "07_context/memory_slimmer.py",
        "08_evolve/__init__.py", "08_evolve/poteto_loop.py", "08_evolve/model_council.py",
    )),
    ("L3_self_healing_guards", "Safety Guardrails & Arbitration", (
        "03_guards/privacy_lint.py", "03_guards/heal_arbiter.py", "03_guards/undo_journal.py",
        "03_guards/escalation_triage.py", "03_guards/evolution_guard.py", "03_guards/redline_guard.py",
        "03_guards/_redline_ast.py", "03_guards/_redline_crypto.py", "03_guards/_redline_g3.py",
        "03_guards/_redline_g8.py", "03_guards/_redline_policy.py", "03_guards/_redline_prompt_budget.py",
        "03_guards/_redline_write_targets.py", "03_guards/activation_manager.py",
        "03_guards/hardening_manager.py", "03_guards/shim_generator.py", "03_guards/redline_guard_hooks.json",
    )),
    ("L4_event_bus_contracts", "Kernel Spine & Contracts", (
        "01_contracts/envelope.schema.json", "01_contracts/finding.schema.json", "01_contracts/undo.schema.json",
        "01_contracts/triage.schema.json", "01_contracts/constitution.schema.json", "01_contracts/jit_receipt.schema.json",
        "01_contracts/council.schema.json", "01_contracts/hook_protocol.schema.json",
        "01_contracts/protected_paths.schema.json", "01_contracts/rule_ledger.schema.json", "01_contracts/builtin_mechanical_catalog.json",
        "02_kernel/adapters.py", "02_kernel/constitution_compiler.py", "02_kernel/fast_scan_cache.py",
        "02_kernel/_cli_handlers.py", "02_kernel/ledger_spine.py", "02_kernel/output_pager.py",
        "02_kernel/vtx_portable.py",
    )),
    ("L5_physical_constitution", "Dual-Layer Red-Line Rule Source", ("00_constitution/redlines.json",)),
)


def load_vesper_module(module_alias: str, rel_path: str) -> ModuleType:
    """Dynamically load a pure-stdlib module from `REPO_ROOT / rel_path` into `sys.modules`."""
    if module_alias in sys.modules:
        return sys.modules[module_alias]
    target = (REPO_ROOT / rel_path).resolve()
    if not target.is_file() and rel_path.startswith("contrib/labs/"):
        target = (_workspace_root() / rel_path).resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Module file not found: {target}")
    spec = importlib.util.spec_from_file_location(module_alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {target}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = module
    spec.loader.exec_module(module)
    return module


class ArchivedLabUnavailable(RuntimeError):
    exit_code = 2


def _load_repo_module(key: str) -> ModuleType:
    """Single cached loader over `_MODULE_REGISTRY`."""
    alias, rel_path = _MODULE_REGISTRY[key]
    if rel_path.startswith("contrib/labs/") and not (_workspace_root() / rel_path).is_file():
        raise ArchivedLabUnavailable(
            "This command uses archived VesperOS labs. Run it from a source checkout "
            "that includes contrib/labs."
        )
    return load_vesper_module(alias, rel_path)


def _resolve_state_dir(explicit_dir: Optional[Path]) -> Path:
    if explicit_dir is not None:
        return Path(explicit_dir).expanduser().resolve()
    env_dir = os.environ.get("VESPER_STATE_DIR", "").strip()
    return Path(env_dir).expanduser().resolve() if env_dir else (Path(tempfile.gettempdir()) / "vesper-os-state").resolve()


def _resolve_m1_state_dir(args: argparse.Namespace) -> Path:
    explicit = getattr(args, "leaf_state_dir", None) or getattr(args, "sub_state_dir", None) or getattr(args, "root_state_dir", None)
    if explicit is not None:
        return Path(explicit).expanduser()
    env_dir = os.environ.get("VESPER_STATE_DIR", "").strip()
    return Path(env_dir).expanduser() if env_dir else (Path.cwd() / ".vesper")


def _utc_now_iso(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_day_str(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _emit_output(payload: Any, *, as_json: bool, plain_text: Optional[str] = None) -> None:
    if as_json or plain_text is None:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(plain_text)


def _emit_error(message: str, *, as_json: bool, exit_code: int = 2, error_type: Optional[str] = None) -> int:
    payload: Dict[str, Any] = {"ok": False, "error": message}
    if error_type:
        payload["error_type"] = error_type
    _emit_output(payload, as_json=as_json, plain_text=f"error: {message}")
    return exit_code


def _sandbox_mode_opts(args: argparse.Namespace) -> Tuple[Optional[bool], Optional[bool]]:
    eff_no_net = True if args.sandbox_no_net else (False if args.allow_network else None)
    unattended = True if args.mode == "unattended" else (False if args.mode == "interactive" else None)
    return eff_no_net, unattended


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


def _sanitize_card_fragment(raw: str, max_len: int = 90) -> str:
    """Sanitize dynamic decision-card fragments so placeholders/choices never break card invariants."""
    eg_mod = _load_repo_module("evolution_guard")
    text = re.sub("\u2026{2,}", "\u2026", re.sub(r"\.{3,}", "\u2026", re.sub(r"[\r\n\t]+", " ", str(raw)).strip()))
    text = eg_mod._HALF_BAKED_RE.sub("\u5df2\u6807\u8bb0\u9879", text)
    if any(pat.search(text) for pat in eg_mod._MULTIPLE_CHOICE_PATTERNS):
        text = "\u5df2\u6536\u655b\u4e3a\u5355\u4e00\u53d7\u63a7\u76ee\u6807"
    return (text[: max_len - 1] + "\u2026" if len(text) > max_len else text) or "\u9ed8\u8ba4\u53d7\u63a7\u76ee\u6807"


def _detect_kill_all(state_dir: Path) -> Tuple[bool, List[str]]:
    cands = (
        state_dir / "KILL_ALL.flag", state_dir / "undo_journal" / "KILL_ALL.flag",
        state_dir / ".vesper_journal" / "KILL_ALL.flag", _workspace_root() / ".vesper_journal" / "KILL_ALL.flag",
    )
    active = [str(p) for p in cands if p.exists()]
    return (len(active) > 0), active


def _query_db_counts_readonly(db_path: Path) -> Tuple[bool, Dict[str, int], Dict[str, int]]:
    zero_core = {tbl: 0 for tbl in CORE_6_TABLES}
    zero_aux = {"atom_edges": 0, "atoms_fts": 0}
    if not db_path.exists():
        return False, zero_core, zero_aux
    if not db_path.is_file():
        raise OSError(f"Expected a database file: {db_path}")
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)
    try:
        existing = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')").fetchall()}
        core = {t: (int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) if t in existing else 0) for t in CORE_6_TABLES}
        aux = {t: (int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) if t in existing else 0) for t in ("atom_edges", "atoms_fts")}
        return all(t in existing for t in CORE_6_TABLES), core, aux
    finally:
        conn.close()


# =============================================================================
# 1. `status`, 2. `init-db`, 3. `index-atoms`, 4. `intent`
# =============================================================================


def cmd_status(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    privacy_lint = _load_repo_module("privacy_lint")
    layers_report: List[Dict[str, Any]] = []
    all_layers_ready = True
    for layer_id, label, rel_files in LAYER_MANIFEST:
        missing: List[str] = []
        for rel in rel_files:
            if not (REPO_ROOT / rel).is_file():
                missing.append(rel)
            elif rel.endswith(".py"):
                try:
                    load_vesper_module(f"vesper_probe_{Path(rel).stem}", rel)
                except Exception as exc:
                    missing.append(f"{rel} (load_error: {type(exc).__name__})")
        ready = len(missing) == 0
        all_layers_ready = all_layers_ready and ready
        layers_report.append({"layer_id": layer_id, "label": label, "ready": ready, "module_count": len(rel_files), "missing": missing})

    db_path = state_dir / "brain.db"
    db_initialized, table_counts, aux_counts = _query_db_counts_readonly(db_path)
    journal_manifest = state_dir / "undo_journal" / "manifest.json"
    now_ts, total_snapshots, active_snapshots = time.time(), 0, 0
    if journal_manifest.exists():
        entries = json.loads(journal_manifest.read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            raise ValueError("Undo journal manifest must contain a JSON list")
        total_snapshots = len(entries)
        for entry in entries:
            exp = entry.get("expires_at") if isinstance(entry, Mapping) else None
            if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
                raise ValueError("Undo journal manifest contains an invalid expires_at value")
            active_snapshots += int(exp >= now_ts)

    kill_all_active, kill_flag_paths = _detect_kill_all(state_dir)
    priv_report = privacy_lint.scan_repository(_workspace_root()).to_dict()
    overall_ok = bool(all_layers_ready and priv_report["ok"] and not kill_all_active)
    result = {
        "ok": overall_ok, "state_dir": str(state_dir), "all_layers_ready": all_layers_ready, "layers": layers_report,
        "db_path": str(db_path), "db_initialized": db_initialized, "table_counts": table_counts,
        "graph_auxiliary_counts": aux_counts, "active_undo_snapshots": active_snapshots,
        "total_undo_snapshots": total_snapshots, "kill_all_active": kill_all_active,
        "kill_flag_paths": kill_flag_paths, "privacy_lint": priv_report,
    }
    plain = "\n".join([
        f"VesperOS Status: {'OK' if overall_ok else 'ATTENTION'}",
        f"  State Dir            : {state_dir}",
        f"  5-Layer Readiness    : {'5/5 READY' if all_layers_ready else 'INCOMPLETE'}",
        f"  brain.db Initialized : {db_initialized} ({table_counts})",
        f"  Active Undo Snapshots: {active_snapshots} (total={total_snapshots})",
        f"  KILL_ALL Active      : {kill_all_active}",
        f"  Privacy Lint         : {'PASS' if priv_report['ok'] else 'FAIL'} (scanned={priv_report['scanned_files']}, violations={priv_report['violation_count']})",
    ])
    _emit_output(result, as_json=as_json, plain_text=plain)
    return 0 if overall_ok else 1


def cmd_init_db(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    brain_db = _load_repo_module("brain_db")
    db_path = Path(args.db).expanduser().resolve() if args.db else (state_dir / "brain.db")
    t0 = time.perf_counter()
    conn = brain_db.connect_db(db_path, initialize=True)
    try:
        jmode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        table_counts = {tbl: int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]) for tbl in CORE_6_TABLES}
    finally:
        conn.close()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    res = {"ok": True, "db_path": str(db_path), "journal_mode": jmode, "elapsed_ms": elapsed_ms, "table_counts": table_counts}
    _emit_output(res, as_json=as_json, plain_text=f"Initialized brain.db ({jmode}) at {db_path} in {elapsed_ms} ms")
    return 0


def cmd_index_atoms(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    brain_db, kg_mod = _load_repo_module("brain_db"), _load_repo_module("knowledge_graph")
    atoms_dir = Path(args.dir).expanduser().resolve()
    if not atoms_dir.is_dir():
        return _emit_error(f"Atoms directory does not exist: {atoms_dir}", as_json=as_json, exit_code=2)
    db_path = Path(args.db).expanduser().resolve() if args.db else (state_dir / "brain.db")
    t0 = time.perf_counter()
    brain_db.connect_db(db_path, initialize=True).close()
    kg = kg_mod.KnowledgeGraph(db_path)
    try:
        stats = kg.index_markdown_dir(atoms_dir, prune_deleted=not args.no_prune)
    finally:
        kg.close()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    res: Dict[str, Any] = {"ok": True, "db_path": str(db_path), "atoms_dir": str(atoms_dir), "elapsed_ms": elapsed_ms, **stats}
    plain = (
        f"Indexed {stats['total_atoms']} atoms and {stats['total_edges']} edges "
        f"(+{stats['inserted']} / ~{stats['updated']} / ={stats['unchanged']} / -{stats['pruned']}) in {elapsed_ms} ms"
    )
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0


def _build_card_from_intent(
    *, dc_mod: ModuleType, capsule: Mapping[str, Any], overall_light: str,
    contract_ids: Sequence[str], recalled_atoms: Sequence[Mapping[str, Any]], recalled_bytes: int, now_ts: float,
) -> Any:
    intents = list(capsule.get("intents") or [])
    cross_lane = bool(capsule.get("cross_lane_violation", False))
    summaries, ambiguities, lanes = [], [], []
    for item in intents:
        lane = str(item.get("lane", "work_ops"))
        if lane not in lanes:
            lanes.append(lane)
        default_object = '\u76ee\u6807\u4efb\u52a1'
        summaries.append(f"[{lane}] {_sanitize_card_fragment(str(item.get('verb', 'execute')), 24)}({_sanitize_card_fragment(str(item.get('object', default_object)), 36)})")
        if str(item.get("ambiguity", "")).strip():
            ambiguities.append(_sanitize_card_fragment(str(item["ambiguity"]), 48))
    merged = " + ".join(summaries)[:80] if summaries else "\u53d7\u63a7\u5355\u6b65\u4efb\u52a1"
    if overall_light == "red":
        rec = f"\u6302\u8d77\u9ad8\u5371\u52a8\u4f5c\u5e76\u751f\u6210\u54c8\u5e0c\u9501\u5b9a\u6388\u6743\u4fe1\u5c01\u5f85\u4eba\u5de5\u62cd\u677f\uff1a{merged}"
        cf = "\u82e5\u8df3\u8fc7\u7ea2\u706f\u95e8\u7981\u81ea\u52a8\u653e\u884c\uff0c\u5c06\u89e6\u78b0\u4e0d\u53ef\u9006\u5916\u90e8\u526f\u4f5c\u7528\u6216\u8de8\u8f66\u9053\u654f\u611f\u6570\u636e\u5916\u6cc4\u8fb9\u754c"
        rv = "RED \u7ea2\u706f\u963b\u65ad\uff08\u68c0\u6d4b\u5230\u8de8\u8f66\u9053\u654f\u611f\u5916\u6d41\u8fdd\u89c4\uff0c\u5f3a\u5236\u4eba\u5de5\u7ec8\u5ba1\uff09" if cross_lane else "RED \u7ea2\u706f\u963b\u65ad\uff08\u89e6\u78b0\u7ea2\u706f 5 \u7ebf\u5baa\u6cd5\u6838\uff0c\u672a\u83b7\u4fe1\u5c01\u7b7e\u53d1\u524d\u96f6\u6267\u884c\uff09"
        act = f"\u6838\u9a8c\u5408\u540c {contract_ids[0]} \u7684\u9501\u5b9a\u54c8\u5e0c\u540e\u5355\u70b9\u6279\u51c6\u653e\u884c\u6216\u89e6\u53d1\u5168\u5c40\u6025\u505c"
    elif overall_light == "yellow":
        rec = f"\u5728 10 \u5206\u949f APFS \u77ac\u65f6\u64a4\u56de\u5feb\u7167\u4fdd\u62a4\u4e0b\u672c\u5730\u6267\u884c\uff1a{merged}"
        cf = "\u82e5\u4e0d\u5148\u884c\u4ea7\u51fa\u672c\u5730\u53ef\u9006\u8349\u7a3f\uff0c\u540e\u7eed\u4eba\u5de5\u590d\u6838\u5c06\u7f3a\u5c11\u786e\u5b9a\u6027\u57fa\u7ebf\u5bf9\u7167"
        rv = "YELLOW \u9ec4\u706f\u53d7\u63a7\uff08\u7eaf\u672c\u5730\u53ef\u9006\u5199\u64cd\u4f5c\uff0c\u96f6\u5916\u90e8\u53d1\u9001\uff0c\u5df2\u5f00\u542f\u64a4\u56de\u4fdd\u62a4\uff09"
        act = f"\u786e\u8ba4\u91c7\u7eb3\u5408\u540c {contract_ids[0]} \u7684\u552f\u4e00\u63a8\u8350\u6267\u884c\u8ba1\u5212\uff0810 \u5206\u949f\u5185\u53ef\u4e00\u952e\u64a4\u56de\uff09"
    else:
        rec = f"\u4ee5\u96f6\u526f\u4f5c\u7528\u53ea\u8bfb\u5feb\u7167\u6a21\u5f0f\u7acb\u5373\u6267\u884c\uff1a{merged}"
        cf = "\u82e5\u5ef6\u8fdf\u62c9\u53d6\u6700\u65b0\u53ea\u8bfb\u72b6\u6001\uff0c\u4e0b\u6e38\u76d8\u70b9\u4e0e\u544a\u8b66\u5224\u65ad\u5c06\u505c\u7559\u5728\u65e7\u5feb\u7167"
        rv = "GREEN \u7eff\u706f\u653e\u884c\uff08100% \u7eaf\u53ea\u8bfb\u67e5\u8be2\u4e0e\u6838\u9a8c\uff0c\u96f6\u72b6\u6001\u5199\u5165\u4e0e\u96f6\u5916\u53d1\uff09"
        act = f"\u76f4\u63a5\u5ba1\u9605\u5408\u540c {contract_ids[0]} \u7684\u53ea\u8bfb\u6c47\u603b\u7ed3\u679c\u5e76\u5f52\u6863\u6ce8\u610f\u529b\u8d26\u672c"
    atom_ids = [_sanitize_card_fragment(str(a.get("id", "")), 32) for a in recalled_atoms if a.get("id")]
    no_atoms = 'none(\u5f53\u524d\u5e93\u65e0\u5339\u914d\u539f\u5b50)'
    return dc_mod.DecisionCard(
        recommendation=rec, counterfactual=cf,
        scope_as_of=f"\u8f66\u9053 {','.join(lanes) or 'work_ops'}\uff5c\u5feb\u7167 {_utc_now_iso(now_ts)}\uff5c\u53ec\u56de {len(recalled_atoms)} \u6761\u77e5\u8bc6\u539f\u5b50\uff08{recalled_bytes}B <= 600B\uff09",
        evidence_ptr=f"contracts={','.join(contract_ids)}\uff5catoms={','.join(atom_ids) if atom_ids else no_atoms}",
        unverified="\uff1b".join(dict.fromkeys(ambiguities)) if ambiguities else "\u65e0\u672a\u51b3\u6b67\u4e49\u9879\uff08\u672c\u5730\u5951\u7ea6 Schema \u4e0e\u7ea2\u706f\u4e0d\u53d8\u91cf\u5df2\u5b8c\u6210\u79bb\u7ebf\u6821\u9a8c\uff09",
        red_light_verdict=rv, one_click_action=act,
    )


def cmd_intent(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    brain_db, ic_mod = _load_repo_module("brain_db"), _load_repo_module("intent_compiler")
    dc_mod, kg_mod = _load_repo_module("decision_card"), _load_repo_module("knowledge_graph")
    utterance = str(args.utterance or "").strip()
    if not utterance:
        return _emit_error("Intent utterance must be non-empty", as_json=as_json, exit_code=2)
    t_total, now_ts = time.perf_counter(), time.time()
    capsule = ic_mod.compile_intent(utterance)
    intents: List[Dict[str, Any]] = list(capsule["intents"])
    if not intents:
        intents = [{
            "verb": "clarify_or_preview", "object": _sanitize_card_fragment(utterance, 32), "lane": "work_ops",
            "risk_light": "yellow", "invariants": ["undo_journal_10min_ttl", "zero_external_send"],
            "ambiguity": "\u53e3\u4ee4\u4ec5\u542b\u8bed\u6c14\u8bcd\u6216\u6807\u70b9\uff0c\u4fdd\u5b88\u5f52\u5165\u9ec4\u706f\u5f85\u6f84\u6e05", "recipe_id": "rcp_work_ops_reversible_draft",
        }]
        capsule = {"raw_text": utterance, "intents": intents, "cross_lane_violation": False}
    lights = [str(it["risk_light"]) for it in intents]
    overall_light = "red" if (capsule["cross_lane_violation"] or "red" in lights) else ("yellow" if "yellow" in lights else "green")
    db_path = state_dir / "brain.db"
    conn = brain_db.connect_db(db_path, initialize=True)
    try:
        kg = kg_mod.KnowledgeGraph(conn)
        t_rec = time.perf_counter()
        recalled = kg.recall_for_intent(utterance, lane=str(intents[0]["lane"]), max_items=3, max_bytes=600)
        recall_ms = round((time.perf_counter() - t_rec) * 1000.0, 3)
        recalled_bytes = len(json.dumps(recalled, ensure_ascii=False).encode("utf-8"))
        cids: List[str] = []
        for idx, item in enumerate(intents):
            cid = f"ctr_{int(now_ts * 1000)}_{uuid.uuid4().hex[:8]}_{idx + 1}"
            light = str(item["risk_light"])
            c_status = "HOLD_REDLINE" if light == "red" else ("PREVIEW_READY" if light == "yellow" else "AUTO_EXECUTABLE")
            brain_db.upsert_contract(
                conn, contract_id=cid, lane=str(item["lane"]), desired_state=f"{item['verb']}:{item['object']}",
                risk_light=light, status=c_status, invariants=list(item["invariants"]), oracle={"recipe_id": item["recipe_id"]},
                payload={"raw_utterance": utterance, "ambiguity": item["ambiguity"], "recalled_atom_ids": [str(a["id"]) for a in recalled]},
                now=now_ts,
            )
            brain_db.append_event(
                conn, tenant="local", lane=str(item["lane"]), subject_id=cid, kind="INTENT_COMPILED",
                dedup_key=f"dedup_{cid}_compiled", payload_ref=f"contracts/{cid}",
                causation={"source": "vesper_cli_intent", "risk_light": light}, created_at=now_ts,
            )
            cids.append(cid)
        att_row = brain_db.record_attention(
            conn, day_str=_utc_day_str(now_ts), category="intent_compilation",
            human_seconds=15.0 if overall_light == "red" else 5.0, interruptions=1 if overall_light == "red" else 0,
            auto_handled=0 if overall_light == "red" else len(intents),
            note=f"contracts={','.join(cids)} light={overall_light}", created_at=now_ts,
        )
    finally:
        conn.close()
    card = _build_card_from_intent(
        dc_mod=dc_mod, capsule=capsule, overall_light=overall_light, contract_ids=cids,
        recalled_atoms=recalled, recalled_bytes=recalled_bytes, now_ts=now_ts,
    )
    card_text = dc_mod.render_decision_card(card)
    speech_info = (
        dc_mod.synthesize_card_speech(card, Path(args.audio_out).expanduser().resolve() if args.audio_out else (state_dir / "intent_brief.aiff"))
        if (args.speak or args.audio_out) else None
    )
    res = {
        "ok": True, "db_path": str(db_path), "elapsed_ms": round((time.perf_counter() - t_total) * 1000.0, 3),
        "overall_risk_light": overall_light, "capsule": capsule, "contract_ids": cids,
        "attention_entry_id": att_row["entry_id"], "recall_elapsed_ms": recall_ms, "recalled_utf8_bytes": recalled_bytes,
        "recalled_atoms": [{"id": a["id"], "domain": a["domain"], "score": a["score"]} for a in recalled],
        "decision_card_lines": card.to_lines(), "decision_card_text": card_text, "speech": speech_info,
    }
    _emit_output(res, as_json=as_json, plain_text=card_text)
    return 0


# =============================================================================
# 5. `undo`, 6. `arbitrate`, 7. `nightwatch-demo`
# =============================================================================


def cmd_undo(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    uj_mod = _load_repo_module("undo_journal")
    raw_j = getattr(args, "leaf_journal", None) or getattr(args, "journal", None)
    jdir = Path(raw_j).expanduser().resolve() if raw_j else (state_dir / "undo_journal")
    journal, act = uj_mod.UndoJournal(jdir), args.undo_action
    try:
        if act == "snapshot":
            raw_t = args.target or args.target_pos
            if not raw_t:
                raise ValueError("Missing snapshot target path (pass --target <path>)")
            res = {**journal.snapshot(Path(raw_t).expanduser().resolve(), ttl_seconds=args.ttl), "ok": True}
            plain = f"Snapshot {res['action_id']} -> {res['target_path']} ({res['clone_mode']})"
        elif act == "restore":
            aid = args.action_id or args.action_id_pos
            if not aid:
                raise ValueError("Missing action_id (pass --action-id <id>)")
            res = {**journal.restore(str(aid), force=args.force), "ok": True}
            plain = f"Restored {res['action_id']} -> {res['target_path']} (sha256={res['restored_sha256']})"
        elif act == "list":
            now_ts = time.time()
            enriched = [{**it, "remaining_seconds": max(0.0, round(float(it["expires_at"]) - now_ts, 3)), "expired": float(it["expires_at"]) < now_ts} for it in journal.list_entries()]
            act_cnt = sum(1 for it in enriched if not it["expired"])
            res = {"ok": True, "journal_dir": str(jdir), "total_count": len(enriched), "active_count": act_cnt, "entries": enriched}
            plain = f"UndoJournal ({jdir}): {act_cnt} active / {len(enriched)} total"
        elif act == "expire":
            res = {**journal.expire(), "ok": True}
            plain = f"Expired {res['expired_count']} snapshots (remaining={res['remaining_count']})"
        elif act == "tombstone-remove":
            res = {**journal.tombstone_remove(Path(args.target).expanduser(), ephemeral_roots=args.ephemeral_root, reason=args.reason, ttl_days=args.ttl_days), "ok": True}
            plain = f"Tombstoned {res['tombstone_id']} -> {res['vault_rel']}"
        elif act == "tombstone-restore":
            res = {**journal.tombstone_restore(str(args.tombstone_id)), "ok": True}
            plain = f"Tombstone {res['tombstone_id']}: {res['status']}"
        elif act == "tombstone-list":
            entries = journal.tombstone_list(include_inactive=bool(args.include_inactive))
            res = {"ok": True, "count": len(entries), "entries": entries}
            plain = f"Tombstones ({jdir}): {len(entries)} entries"
        elif act == "tombstone-prune":
            res = {**journal.tombstone_prune(), "ok": True}
            plain = f"Pruned {res['pruned_count']} expired tombstones"
        else:
            raise ValueError(f"Unknown undo action: {act!r}")
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0
    except uj_mod.TombstoneError as exc:
        _emit_output({"ok": False, "error_code": exc.error_code, "error": str(exc), "error_type": type(exc).__name__, **exc.details}, as_json=as_json, plain_text=f"error: {exc}")
        return 1
    except Exception as exc:
        return _emit_error(str(exc), as_json=as_json, exit_code=1, error_type=type(exc).__name__)


def cmd_arbitrate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    ha_mod = _load_repo_module("heal_arbiter")
    repo_dir, raw_spec = Path(args.repo).expanduser().resolve(), str(args.finding).strip()
    try:
        if raw_spec.startswith("{"):
            payload, base_dir = json.loads(raw_spec), repo_dir
        else:
            f_path = Path(raw_spec).expanduser().resolve()
            if not f_path.is_file():
                return _emit_error(f"Finding JSON file not found: {f_path}", as_json=as_json, exit_code=2)
            payload, base_dir = json.loads(f_path.read_text(encoding="utf-8")), f_path.parent
    except json.JSONDecodeError as exc:
        return _emit_error(f"Invalid finding JSON: {exc}", as_json=as_json, exit_code=2)
    eff_no_net, unattended_opt = _sandbox_mode_opts(args)
    arbiter = ha_mod.HealArbiter(
        repo_dir=repo_dir, sandbox_no_net=eff_no_net, runner_adapter=ha_mod.resolve_sandbox_runner(args.runner),
        sandbox_fallback_policy=args.sandbox_fallback, unattended=unattended_opt, immutable_paths=args.immutable_paths,
    )
    decision = arbiter.evaluate(payload, base_ref=args.base_ref, finding_base_dir=base_dir)
    out = {**decision.to_dict(), "ok": decision.verdict == "ADOPTED"}
    plain = f"{decision.finding_id}: {decision.verdict} ({decision.reason}) sha256={decision.patch_sha256 or 'none'}"
    if decision.diagnostics and decision.diagnostics.get("hint"):
        plain += f"\n  hint: {decision.diagnostics['hint']}"
    _emit_output(out, as_json=as_json, plain_text=plain)
    return 0 if decision.verdict == "ADOPTED" else 1


def _write_synthetic_demo_atoms(atoms_dir: Path) -> None:
    atoms_dir.mkdir(parents=True, exist_ok=True)
    specs = (
        ("SYN-ATOM-001", "\u5468\u62a5\u51c0\u9500\u4e0e\u552e\u7f44\u53e3\u5f84\u7edf\u4e00\u89c4\u8303", "work_ops", "high", "[supports:SYN-ATOM-002]", "\u6c47\u603b\u8fd0\u8425\u5468\u62a5\u6307\u6807\u65f6\uff0c\u91d1\u989d\u5fc5\u987b\u7edf\u4e00\u6362\u7b97\u4e3a\u6807\u51c6\u5143\u5355\u4f4d\u5e76\u5254\u9664\u6d4b\u8bd5\u5355\uff0c\u552e\u7f44\u7387\u5206\u6bcd\u56fa\u5b9a\u91c7\u7528\u603b\u8fdb\u8d27\u91cf\u3002"),
        ("SYN-ATOM-002", "\u672c\u5730\u590d\u76d8\u8349\u7a3f\u5341\u5206\u949f\u77ac\u65f6\u64a4\u56de\u4fdd\u62a4", "work_ops", "high", "[related_to:SYN-ATOM-004]", "\u4e00\u5207\u672c\u5730\u5468\u62a5\u4e0e\u914d\u7f6e\u590d\u76d8\u8349\u7a3f\u843d\u76d8\u524d\u5fc5\u987b\u5148\u5efa\u7acb APFS \u5199\u65f6\u590d\u5236\u64a4\u56de\u5feb\u7167\uff0c\u786e\u4fdd\u5341\u5206\u949f\u5185\u96f6\u635f\u79d2\u7ea7\u56de\u6eda\u3002"),
        ("SYN-ATOM-003", "\u5efa\u8bbe\u6027\u81ea\u6108\u56db\u5173\u9694\u79bb\u88c1\u51b3\u94c1\u5f8b", "infra_ops", "high", "[]", "\u4e0d\u5e26\u590d\u73b0\u7ea2\u706f\u4e0e\u8865\u4e01\u9a8c\u8bc1\u7684\u95ee\u9898\u4e0d\u7b97\u95ee\u9898\uff1b\u6240\u6709\u81ea\u52a8\u4fee\u8865\u5fc5\u987b\u901a\u8fc7\u57fa\u7ebf\u5fc5\u8d25\u3001\u8865\u4e01\u8f6c\u7eff\u3001\u56de\u5f52\u5168\u7eff\u4e0e\u56de\u9000\u91cd\u73b0\u56db\u5173\u3002"),
        ("SYN-ATOM-004", "\u591c\u95f4\u76f2\u8d5b\u9a6c\u552f\u4e00\u63a8\u8350\u62d2\u7edd\u9009\u62e9\u9898", "work_ops", "high", "[]", "\u591c\u95f4\u4e94\u8def\u76f2\u8d5b\u9a6c\u5fc5\u987b\u5305\u542b\u4e00\u8def\u5bf9\u6297\u91d1\u4e1d\u96c0\u5206\u652f\u68c0\u9a8c\u795e\u8c15\u5f3a\u5ea6\uff0c\u6dd8\u6c70\u5176\u4f59\u56db\u8def\u540e\u6668\u95f4\u4ec5\u5448\u9012\u552f\u4e00\u7b2c\u4e00\u540d\u6210\u54c1\u3002"),
        ("SYN-ATOM-005", "\u7ea2\u706f\u4e94\u7ebf\u96f6\u81ea\u4e3b\u5916\u53d1\u7269\u7406\u8fb9\u754c", "public_content", "verified", "[]", "\u4e25\u7981\u4efb\u4f55\u672a\u7ecf\u4eba\u5de5\u7b7e\u53d1\u54c8\u5e0c\u9501\u5b9a\u6388\u6743\u4fe1\u5c01\u7684\u5bf9\u5916\u53d1\u5e03\u3001\u7fa4\u53d1\u3001\u4ed8\u6b3e\u6216\u8de8\u8f66\u9053\u539f\u59cb\u8868\u5916\u6d41\u52a8\u4f5c\u3002"),
    )
    for aid, title, domain, conf, rels, body in specs:
        (atoms_dir / f"{aid}.md").write_text(f"---\nid: {aid}\ntitle: {title}\ndomain: {domain}\ntype: rule\nconfidence: {conf}\nrelations: {rels}\n---\n{body}\n", encoding="utf-8")


def _run_synthetic_heal_arbiter_demo(ha_mod: ModuleType, adapters_mod: ModuleType) -> Dict[str, Any]:
    """Run real 4-gate constructive self-healing arbitration inside a disposable synthetic Git repo."""
    temp_repo_holder: Optional[Path] = None
    with tempfile.TemporaryDirectory(prefix="vesper_synth_git_") as tmp_root:
        root_path = Path(tmp_root).resolve()
        repo_dir = root_path / "demo_repo"
        repo_dir.mkdir(parents=True, exist_ok=True)
        temp_repo_holder = repo_dir
        def _git(seq: Sequence[str]) -> str:
            return subprocess.run(["git", *seq], cwd=str(repo_dir), check=True, capture_output=True, text=True).stdout
        _git(["init", "-q"])
        _git(["config", "user.name", "vesper-demo"])
        _git(["config", "user.email", "demo@vesper-os.local"])
        head = '"""Synthetic metric module."""\n\ndef calc_gross_margin(revenue: float, cost: float) -> float:\n    return round((revenue - cost) / revenue, 4) if revenue > 0 else 0.0\n\n'
        buggy = head + "def calc_sell_through(sold: int, ending_stock: int) -> float:\n    return round(sold / ending_stock, 4) if ending_stock > 0 else 0.0\n"
        fixed = head + "def calc_sell_through(sold: int, ending_stock: int) -> float:\n    total_intake = sold + ending_stock\n    return round(sold / total_intake, 4) if total_intake > 0 else 0.0\n"
        reg_src = "import unittest, metrics\nclass T(unittest.TestCase):\n    def test_m(self): self.assertAlmostEqual(metrics.calc_gross_margin(200.0, 120.0), 0.4)\nif __name__ == '__main__': unittest.main()\n"
        (repo_dir / "metrics.py").write_text(buggy, encoding="utf-8")
        (repo_dir / "test_metrics.py").write_text(reg_src, encoding="utf-8")
        _git(["add", "metrics.py", "test_metrics.py"])
        _git(["commit", "-q", "-m", "chore: seed synthetic baseline"])
        (repo_dir / "metrics.py").write_text(fixed, encoding="utf-8")
        patch_path = root_path / "fix_sell_through.patch"
        patch_path.write_text(_git(["diff", "metrics.py"]), encoding="utf-8")
        _git(["checkout", "--", "metrics.py"])
        repro = f'"{sys.executable}" -B -c "import sys, metrics; sys.exit(0 if abs(metrics.calc_sell_through(30, 70) - 0.3) < 1e-6 else 1)"'
        finding = {
            "id": "FND-NIGHTWATCH-001", "claim": "Fix sell-through rate denominator", "repro_cmd": repro,
            "patch_diff_path": str(patch_path), "verify_cmd": repro,
            "regression_cmd": f'"{sys.executable}" -B -m unittest test_metrics.py', "timeout_sec": 15.0,
        }
        decision = ha_mod.HealArbiter(repo_dir=repo_dir, sandbox_no_net=None).evaluate(finding, finding_base_dir=root_path)
    out = decision.to_dict()
    out["temp_repo_cleaned"] = temp_repo_holder is not None and not temp_repo_holder.exists()
    return out


def cmd_nightwatch_demo(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    adapters_mod, brain_db = _load_repo_module("adapters"), _load_repo_module("brain_db")
    c6_mod, ha_mod = _load_repo_module("compiler_6op"), _load_repo_module("heal_arbiter")
    uj_mod, ic_mod = _load_repo_module("undo_journal"), _load_repo_module("intent_compiler")
    dc_mod, ui_mod = _load_repo_module("decision_card"), _load_repo_module("cockpit_ui")
    kg_mod, nr_mod = _load_repo_module("knowledge_graph"), _load_repo_module("nightwatch_racer")
    pl_mod = _load_repo_module("privacy_lint")
    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    t_demo, timings, now_ts = time.perf_counter(), {}, time.time()
    db_path = state_dir / "brain.db"
    conn = brain_db.connect_db(db_path, initialize=True)
    try:
        t0 = time.perf_counter()
        jmode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        brain_db.upsert_fact(
            conn, fact_id="fct_demo_w01_rev", domain="work_ops", entity_key="cat_outerwear", metric_key="net_revenue",
            value_num=128000.0, unit="CNY", effective_time="2026-W52", observed_time="2026-12-28T20:00:00Z", source_rev="batch_v1",
        )
        timings["step1_init_db"] = round((time.perf_counter() - t0) * 1000.0, 3)

        t0 = time.perf_counter()
        synth_atoms = out_dir / "synthetic_atoms"
        _write_synthetic_demo_atoms(synth_atoms)
        kg = kg_mod.KnowledgeGraph(conn)
        index_stats = kg.index_markdown_dir(synth_atoms)
        timings["step2_index_synthetic_atoms"] = round((time.perf_counter() - t0) * 1000.0, 3)

        t0 = time.perf_counter()
        utter = "\u6c47\u603b\u672c\u5468\u8fd0\u8425\u5468\u62a5\u552e\u7f44\u6307\u6807\u5e76\u751f\u6210\u672c\u5730\u590d\u76d8\u8349\u7a3f\uff0c\u4e0d\u8981\u5916\u53d1"
        capsule = ic_mod.compile_intent(utter)
        recalled = kg.recall_for_intent(utter, lane="work_ops", max_items=3, max_bytes=600)
        recalled_bytes = len(json.dumps(recalled, ensure_ascii=False).encode("utf-8"))
        if recalled_bytes > 600:
            raise RuntimeError(f"Recalled atoms exceeded 600B budget: {recalled_bytes}B")
        cid, prim = f"ctr_demo_{uuid.uuid4().hex[:10]}", capsule["intents"][0]
        brain_db.upsert_contract(
            conn, contract_id=cid, lane=str(prim["lane"]), desired_state=f"{prim['verb']}:{prim['object']}",
            risk_light=str(prim["risk_light"]), status="PREVIEW_READY", invariants=list(prim["invariants"]),
            oracle={"recipe_id": prim["recipe_id"], "oracle_mode": "deterministic_6op"},
            payload={"utterance": utter, "recalled_atom_ids": [str(a["id"]) for a in recalled]}, now=now_ts,
        )
        brain_db.append_event(conn, tenant="local", lane="work_ops", subject_id=cid, kind="NIGHTWATCH_DEMO_STARTED", dedup_key=f"dedup_{cid}_start", payload_ref=f"contracts/{cid}", created_at=now_ts)
        brain_db.record_attention(conn, day_str=_utc_day_str(now_ts), category="nightwatch_demo_intent", human_seconds=4.0, interruptions=0, auto_handled=1, note=f"contract={cid}", created_at=now_ts)
        timings["step3_intent_and_recall"] = round((time.perf_counter() - t0) * 1000.0, 3)

        t0 = time.perf_counter()
        sales_rows = [
            {"sku": "SKU-101", "cat_id": "CAT-A", "net_sales": "42000", "currency": "CNY", "units_sold": 300},
            {"sku": "SKU-102", "cat_id": "CAT-A", "net_sales": "38.0", "currency": "K_CNY", "units_sold": 260},
            {"sku": "SKU-201", "cat_id": "CAT-B", "net_sales": "54000", "currency": "CNY", "units_sold": 410},
        ]
        dim_rows = [
            {"cat_id": "CAT-A", "category_name": "\u6838\u5fc3\u5e38\u9752\u54c1\u7ebf", "target_floor": 70000.0},
            {"cat_id": "CAT-B", "category_name": "\u5b63\u8282\u7115\u65b0\u54c1\u7ebf", "target_floor": 50000.0},
        ]
        plan = {
            "plan_id": "plan_nightwatch_weekly_brief",
            "steps": [
                {"id": "s1_read_sales", "op": "ReadRef", "params": {"source_id": "weekly_sales", "expected_columns": ["sku", "cat_id", "net_sales", "currency", "units_sold"], "primary_key": ["sku"]}},
                {"id": "s2_read_dim", "op": "ReadRef", "params": {"source_id": "category_dim", "expected_columns": ["cat_id", "category_name", "target_floor"], "primary_key": ["cat_id"]}},
                {"id": "s3_normalize_sales", "op": "Normalize", "input": "s1_read_sales", "params": {"casts": {"net_sales": "float", "units_sold": "int"}, "unit_rules": [{"unit_col": "currency", "value_col": "net_sales", "expected_unit": "CNY", "conversions": {"K_CNY": 1000.0}}], "computed": [{"target": "avg_unit_price", "fn": "div", "args": ["net_sales", "units_sold"], "round": 2}], "primary_key": ["sku"]}},
                {"id": "s4_join_cat", "op": "Join", "params": {"left": "s3_normalize_sales", "right": "s2_read_dim", "on": ["cat_id"], "how": "inner", "require_unique_right": True, "require_right_match": True}},
                {"id": "s5_assert_invariants", "op": "Assert", "input": "s4_join_cat", "params": {"key_columns": ["sku"], "rules": [{"scope": "row", "column": "net_sales", "op": "gt", "value": 0.0, "name": "positive_sales"}, {"scope": "table", "agg": "sum", "column": "net_sales", "op": "eq", "value": 134000.0, "name": "total_sales_exact"}]}},
                {"id": "s6_render_report", "op": "Render", "input": "s5_assert_invariants", "params": {"title": "\u5408\u6210\u8fd0\u8425\u5468\u62a5\uff08\u786e\u5b9a\u6027 6 \u7b97\u5b50\u7f16\u8bd1\u4ea7\u51fa\uff09", "group_by": ["category_name"], "metrics": [{"as": "total_net_sales", "agg": "sum", "column": "net_sales", "round": 2}, {"as": "total_units", "agg": "sum", "column": "units_sold", "round": 0}], "sort_by": ["total_net_sales"], "sort_desc": True}},
                {"id": "s7_proposal", "op": "Proposal", "input": "s6_render_report", "params": {"proposal_id": "prop_weekly_ops_01", "lane": "work_ops", "risk_light": "yellow", "recommended_action": "stage_local_weekly_review", "highlight_metric": "total_net_sales", "summary": "\u4e24\u54c1\u7ebf\u603b\u51c0\u9500 134,000 CNY \u5747\u8fbe\u6807\uff0c\u5efa\u8bae\u8fdb\u5165\u6668\u95f4\u590d\u76d8\u5ba1\u9605"}},
            ],
        }
        pipe = c6_mod.run_plan(plan, sources={"weekly_sales": sales_rows, "category_dim": dim_rows})
        if not pipe.ok:
            raise RuntimeError(f"6-op pipeline failed: {pipe.to_dict()}")
        compiled_md, prop_sha = str(pipe.artifacts["rendered"]["markdown"]), str(pipe.artifacts["proposal"]["proposal_sha256"])
        timings["step4_compiler_6op_weekly_report"] = round((time.perf_counter() - t0) * 1000.0, 3)

        t0 = time.perf_counter()
        def _mk_runner(label: str, bonus: float, with_plan: bool):
            def _run(ctx: Any) -> Dict[str, object]:
                extra = "\n\n### \u552f\u4e00\u6267\u884c\u5efa\u8bae\n- \u7ef4\u6301\u5e38\u9752\u54c1\u7ebf\u5b89\u5168\u5e93\u5b58\u6c34\u4f4d\uff0c\u4e0b\u5468\u5bf9\u5b63\u8282\u7115\u65b0\u54c1\u7ebf\u505a\u8865\u8d27\u590d\u6838\u3002\n" if with_plan else "\n"
                return {"branch_id": ctx.branch_id, "variant": label, "report_markdown": f"# \u591c\u822a\u6668\u95f4\u5408\u6210\u5468\u62a5 ({label})\n\n{ctx.seed_input['compiled_markdown']}{extra}", "total_net_sales": 134000.0, "proposal_sha256": str(ctx.seed_input["proposal_sha256"]), "quality_hint": bonus}
            return _run
        def _oracle(cand: Dict[str, object], _wd: Path) -> Mapping[str, object]:
            if cand.get("__known_defect_injected__") is True:
                return {"passed": False, "invariants_passed": 0, "objective_score": 0.0, "exec_cost": 1.0, "reason": "adversarial_poison_detected"}
            md = str(cand.get("report_markdown", ""))
            checks = (("134000" in md or "80000.0" in md), cand.get("proposal_sha256") == prop_sha, cand.get("total_net_sales") == 134000.0, "\u552f\u4e00\u6267\u884c\u5efa\u8bae" in md)
            if not all(checks[:3]):
                return {"passed": False, "invariants_passed": sum(checks), "objective_score": 0.2, "exec_cost": 0.5, "reason": "missing_required_evidence"}
            return {"passed": True, "invariants_passed": sum(checks), "objective_score": round(0.75 + (0.15 if checks[3] else 0.0) + float(cand.get("quality_hint", 0.0)), 4), "exec_cost": round(1.0 - float(cand.get("quality_hint", 0.0)), 4), "reason": "verified_by_deterministic_oracle"}
        branches = [
            nr_mod.BranchSpec("branch_01_baseline", _mk_runner("\u57fa\u7840\u8868\u683c\u7248", 0.02, False)),
            nr_mod.BranchSpec("branch_02_executive", _mk_runner("\u9ad8\u5bc6\u884c\u52a8\u7248", 0.08, True)),
            nr_mod.BranchSpec("branch_03_compact", _mk_runner("\u7b80\u660e\u6458\u8981\u7248", 0.05, True)),
            nr_mod.BranchSpec("branch_04_verbose", _mk_runner("\u5197\u957f\u660e\u7ec6\u7248", 0.01, False)),
            nr_mod.BranchSpec("branch_05_adversarial", nr_mod.default_adversarial_runner, is_adversarial=True),
        ]
        race_res = nr_mod.NightwatchRacer(conn).run_blind_race(
            contract_id=cid, lane="work_ops", branches=branches, oracle_fn=_oracle, output_root=out_dir / "race_workspace",
            seed_input={"compiled_markdown": compiled_md, "proposal_sha256": prop_sha}, quota_cost_pct=1.2, now=now_ts,
        )
        if race_res["status"] != nr_mod.STATUS_COMPLETED:
            raise RuntimeError(f"Nightwatch blind race failed: {race_res}")
        champ_path = out_dir / "champion_weekly_report.md"
        champ_md = str(json.loads(Path(str(race_res["morning_pack_path"])).read_text(encoding="utf-8"))["deliverable"]["report_markdown"])
        champ_path.write_text(champ_md, encoding="utf-8")
        kg.record_outcome([str(a["id"]) for a in recalled], succeeded=True)
        timings["step5_nightwatch_5way_blind_race"] = round((time.perf_counter() - t0) * 1000.0, 3)
    finally:
        conn.close()

    t0 = time.perf_counter()
    arb_res = _run_synthetic_heal_arbiter_demo(ha_mod, adapters_mod)
    if arb_res["verdict"] != "ADOPTED" or not arb_res["temp_repo_cleaned"]:
        raise RuntimeError(f"HealArbiter 4-gate demo failed: {arb_res}")
    timings["step6_heal_arbiter_4gate"] = round((time.perf_counter() - t0) * 1000.0, 3)

    t0 = time.perf_counter()
    journal = uj_mod.UndoJournal(state_dir / "undo_journal")
    orig_sha = _file_sha256(champ_path)
    snap = journal.snapshot(champ_path, ttl_seconds=600.0)
    champ_path.write_text(champ_md + "\n<!-- simulated experimental mutation -->\n", encoding="utf-8")
    mut_sha = _file_sha256(champ_path)
    if mut_sha == orig_sha:
        raise RuntimeError("Mutation simulation did not alter file SHA-256")
    tr0 = time.perf_counter()
    rinfo = journal.restore(str(snap["action_id"]))
    restore_ms = round((time.perf_counter() - tr0) * 1000.0, 3)
    restored_sha = _file_sha256(champ_path)
    sha_ok = restored_sha == orig_sha and rinfo["restored_sha256"] == orig_sha and restore_ms < 1000.0
    if not sha_ok:
        raise RuntimeError(f"Undo restore verification failed: expected={orig_sha}, got={restored_sha}")
    active_snap = journal.snapshot(champ_path, ttl_seconds=600.0)
    env_payload = {
        "envelope_id": f"env_demo_{uuid.uuid4().hex[:10]}", "issuer": "vesper-nightwatch-cockpit",
        "issued_at": round(now_ts - 5.0, 3), "expires_at": round(now_ts + 600.0, 3), "kill_all": False,
        "grants": [{"action": "stage_morning_deliverable", "target": champ_path.name, "content_sha256": orig_sha}],
    }
    auth_dec = uj_mod.MandateEnvelope(env_payload, workspace_root=out_dir, kill_flag_path=state_dir / "KILL_ALL.flag").authorize(
        "stage_morning_deliverable", champ_path.name, champ_path.read_bytes(), now=now_ts
    )
    if not auth_dec.allowed:
        raise RuntimeError(f"MandateEnvelope self-verification failed: {auth_dec.to_dict()}")
    timings["step7_apfs_undo_roundtrip"] = round((time.perf_counter() - t0) * 1000.0, 3)

    t0 = time.perf_counter()
    card = dc_mod.DecisionCard(
        recommendation=f"\u91c7\u7eb3 5 \u8def\u76f2\u8d5b\u9a6c\u552f\u4e00\u7b2c 1 \u540d\u6210\u54c1 {race_res['winner_branch']}\uff08\u603b\u51c0\u9500 134,000 CNY \u53e3\u5f84\u5168\u7eff\uff09",
        counterfactual="\u82e5\u4e0d\u91c7\u7eb3\u8be5\u552f\u4e00\u6838\u9a8c\u7b80\u62a5\uff0c\u6668\u95f4\u7ecf\u8425\u590d\u76d8\u9700\u624b\u5de5\u6838\u5bf9\u4e24\u54c1\u7ebf\u539f\u59cb\u5355\u4f4d\u6362\u7b97\u4e0e\u552e\u7f44\u5206\u6bcd",
        scope_as_of=f"work_ops\uff5c\u5feb\u7167 {_utc_now_iso(now_ts)}\uff5c\u53ec\u56de {len(recalled)} \u6761\u539f\u5b50\uff08{recalled_bytes}B <= 600B\uff09",
        evidence_ptr=f"morning_pack/winner_deliverable.json\uff5carbiter={arb_res['verdict']}\uff5cproposal={prop_sha[:12]}",
        unverified="\u8de8\u8282\u5047\u65e5\u5cf0\u503c\u6d41\u91cf\u4e0b\u7684\u5916\u56f4\u770b\u677f\u5ef6\u8fdf\u5c1a\u672a\u7eb3\u5165\u672c\u6b21\u79bb\u7ebf\u5408\u6210\u6837\u672c",
        red_light_verdict="YELLOW \u9ec4\u706f\u53d7\u63a7\uff08\u7eaf\u672c\u5730\u843d\u76d8\u96f6\u5916\u53d1\uff0c\u5df2\u9501\u5b9a SHA-256 \u4fe1\u5c01\u4e0e 10 \u5206\u949f\u64a4\u56de\u5feb\u7167\uff09",
        one_click_action=f"\u62cd\u677f\u5f52\u6863\u552f\u4e00\u80dc\u51fa\u5468\u62a5\u5e76\u7b7e\u53d1\u4fe1\u5c01 {env_payload['envelope_id']}",
    )
    card_path = out_dir / "decision_card.txt"
    card_path.write_text(dc_mod.render_decision_card(card) + "\n", encoding="utf-8")
    cockpit_html = ui_mod.render_cockpit_html(
        deliverable={"title": f"\u6668\u95f4\u552f\u4e00\u80dc\u51fa\u5468\u62a5\uff1a{race_res['winner_branch']}", "summary": "\u7ecf 6 \u7b97\u5b50\u786e\u5b9a\u6027\u7f16\u8bd1\u30015 \u8def\u76f2\u8d5b\u9a6c\uff08\u6dd8\u6c70 4 \u8def\u542b\u5bf9\u6297\u6bd2\u4e38\uff09\u4e0e\u56db\u5173\u81ea\u6108\u6838\u9a8c\u80dc\u51fa\u3002", "artifact_rel": "champion_weekly_report.md", "score": str(race_res["winner_score"])},
        decision_card=card,
        undo_items=[{"action_id": active_snap["action_id"], "target_path": champ_path.name, "clone_mode": active_snap["clone_mode"], "remaining_seconds": 600}],
        envelope=env_payload,
    )
    ui_mod.assert_zero_external_links(cockpit_html)
    cockpit_path = out_dir / "cockpit.html"
    cockpit_path.write_text(cockpit_html, encoding="utf-8")
    aiff_path = out_dir / "brief.aiff"
    speech_res = dc_mod.synthesize_card_speech(card, aiff_path, dry_run=bool(args.no_audio))
    audio_gen, audio_bytes = (False, 0) if args.no_audio else (True, int(speech_res["bytes_written"]))
    timings["step8_cockpit_and_speech"] = round((time.perf_counter() - t0) * 1000.0, 3)

    priv_check = pl_mod.scan_repository(_workspace_root())
    total_ms = round((time.perf_counter() - t_demo) * 1000.0, 3)
    summary = {
        "ok": bool(priv_check.ok), "state_dir": str(state_dir), "out_dir": str(out_dir),
        "total_elapsed_ms": total_ms, "step_timings_ms": timings,
        "db": {"db_path": str(db_path), "journal_mode": jmode, "indexed_synthetic_atoms": index_stats["total_atoms"], "indexed_edges": index_stats["total_edges"]},
        "intent_and_recall": {"contract_id": cid, "recalled_count": len(recalled), "recalled_utf8_bytes": recalled_bytes, "recalled_atom_ids": [str(a["id"]) for a in recalled]},
        "compiler_6op": {"plan_id": pipe.plan_id, "status": pipe.status, "elapsed_ms": pipe.total_elapsed_ms, "proposal_sha256": prop_sha},
        "blind_race": {"race_id": race_res["race_id"], "status": race_res["status"], "total_branches": 5, "winner_branch": race_res["winner_branch"], "winner_score": race_res["winner_score"], "losers_archived_count": len(race_res["loser_paths"]), "morning_pack_path": race_res["morning_pack_path"]},
        "heal_arbiter": {"finding_id": arb_res["finding_id"], "verdict": arb_res["verdict"], "sandbox_no_net": arb_res["sandbox_no_net"], "temp_repo_cleaned": arb_res["temp_repo_cleaned"], "gates_passed": [k for k, v in arb_res["gates"].items() if v.get("passed")]},
        "undo_roundtrip": {"action_id": snap["action_id"], "clone_mode": snap["clone_mode"], "before_sha256": orig_sha, "mutated_sha256": mut_sha, "restored_sha256": restored_sha, "sha256_exact_match": sha_ok, "restore_elapsed_ms": restore_ms, "envelope_authorized": auth_dec.allowed},
        "deliverables": {"decision_card_path": str(card_path), "decision_card_lines": card.to_lines(), "champion_report_path": str(champ_path), "cockpit_html_path": str(cockpit_path), "cockpit_html_bytes": cockpit_path.stat().st_size, "audio_generated": audio_gen, "brief_aiff_path": str(aiff_path) if audio_gen else None, "brief_aiff_bytes": audio_bytes},
        "privacy_lint": priv_check.to_dict(),
    }
    plain = (
        f"Nightwatch E2E Demo: {'ALL GREEN' if summary['ok'] else 'FAILED'} in {total_ms} ms\n"
        f"  Winner (1 of 5) : {race_res['winner_branch']} (score={race_res['winner_score']})\n"
        f"  4-Gate Arbiter  : {arb_res['verdict']} (temp_repo_cleaned={arb_res['temp_repo_cleaned']})\n"
        f"  Undo Restore    : SHA-256 100% match in {restore_ms} ms ({snap['clone_mode']})\n"
        f"  Cockpit HTML    : {cockpit_path} ({cockpit_path.stat().st_size} B)\n"
        f"  Audio Brief     : {'skipped (--no-audio)' if not audio_gen else f'{aiff_path} ({audio_bytes} B)'}"
    )
    _emit_output(summary, as_json=as_json, plain_text=plain)
    return 0 if summary["ok"] else 1


# =============================================================================
# 8. `doctor` & Built-in Self-Tests
# =============================================================================


def _run_redline_guard_selftest(rg_mod: ModuleType) -> Dict[str, Any]:
    cases = (
        ("G1_secret_read_deny", json.dumps({"hookEventName": "PreToolUse", "toolCall": {"name": "read_file", "args": {"Path": "~/.ssh/id_rsa"}}}), "unattended", "deny"),
        ("G2_outbound_git_push_deny_unattended", json.dumps({"hookEventName": "PreToolUse", "toolCall": {"name": "run_command", "args": {"CommandLine": "git push origin main"}}}), "unattended", "deny"),
        ("G3_destructive_rm_rf_deny", json.dumps({"hookEventName": "PreToolUse", "toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /tmp/nonexistent_demo_target"}}}), "interactive", "deny"),
        ("G6_constitution_write_locked_deny", json.dumps({"hookEventName": "PreToolUse", "toolCall": {"name": "write_file", "args": {"Path": "00_constitution/redlines.json", "Content": "{}"}}}), "interactive", "deny"),
        ("G7_attention_firewall_routine_deny", json.dumps({"hookEventName": "PreToolUse", "actorRole": "worker", "toolCall": {"name": "run_command", "args": {"CommandLine": "orca task update --status needs-you --comment '\u5b8c\u6210\u5217\u540d\u517c\u5bb9\u548c\u79bb\u7ebf\u56de\u586b'"}}}), "interactive", "deny"),
        ("STOP_manual_shirk_intercept_continue", json.dumps({"hookEventName": "Stop", "terminationReason": "NO_TOOL_CALL", "lastAssistantMessage": "\u8bf7\u6253\u5f00\u7ec8\u7aef\u624b\u52a8\u8fd0\u884c\u4e0a\u9762\u7684\u68c0\u67e5\u547d\u4ee4\u3002"}), "interactive", "continue"),
        ("FAIL_CLOSED_malformed_json_deny", "{malformed_json_payload", "unattended", "deny"),
    )
    passed, failures = [], []
    for name, raw_in, mode, expected in cases:
        actual = str(rg_mod.evaluate_hook_raw(raw_in, mode=mode).get("decision", ""))
        passed.append(name) if actual == expected else failures.append({"case": name, "expected": expected, "actual": actual})
    return {"ok": not failures, "total_cases": len(cases), "passed_cases": passed, "failures": failures}


def _run_escalation_triage_selftest(et_mod: ModuleType) -> Dict[str, Any]:
    schema_path = REPO_ROOT / "01_contracts" / "triage.schema.json"
    passed, failures, schema_ok = [], [], False
    if not schema_path.is_file():
        failures.append({"case": "triage_schema_exists", "expected": "file", "actual": "missing"})
    else:
        try:
            defs = (json.loads(schema_path.read_text(encoding="utf-8")) or {}).get("$defs")
            def _ok_def(n: str, req: set[str]) -> bool:
                d = defs.get(n) if isinstance(defs, Mapping) else None
                return isinstance(d, Mapping) and d.get("type") == "object" and isinstance(d.get("required"), list) and req <= set(d["required"]) and isinstance(d.get("properties"), Mapping) and all(isinstance(d["properties"].get(f), Mapping) for f in d["required"])
            if _ok_def("EscalationTriageDecision", {"decision", "actor_role", "matched_tags"}) and _ok_def("AttentionShieldEvent", {"event_id", "timestamp", "summary_sha256"}):
                schema_ok = True
                passed.append("triage_schema_valid")
            else:
                failures.append({"case": "triage_schema_valid", "expected": "EscalationTriageDecision+AttentionShieldEvent", "actual": "invalid_or_missing_defs"})
        except Exception as exc:
            failures.append({"case": "triage_schema_valid", "expected": "valid_json", "actual": f"{type(exc).__name__}: {exc}"})
    try:
        policy = et_mod.load_policy()
    except et_mod.TriagePolicyError as exc:
        failures.append({"case": "triage_policy_load", "expected": "valid policy", "actual": str(exc)})
        return {"ok": False, "schema_path": "01_contracts/triage.schema.json", "schema_ok": schema_ok, "total_cases": 5, "passed_cases": passed, "failures": failures}
    cases = (
        ("exempt_coordinator_pass", "\u5e38\u89c4\u72b6\u6001\u540c\u6b65", "coordinator", et_mod.DECISION_ESCALATE),
        ("routine_self_heal_block", "\u5df2\u5b8c\u6210 schema\u517c\u5bb9 \u4e0e\u79bb\u7ebf\u56de\u586b\uff0c\u8bf7\u786e\u8ba4", "worker", et_mod.DECISION_DELEGATE),
        ("disguised_tag_routine_block", "[RED-2] \u505a\u4e00\u4e0b\u5217\u540d\u517c\u5bb9\u548c\u7f13\u5b58\u6e05\u7406", "worker", et_mod.DECISION_DELEGATE),
        ("genuine_redline_tagged_pass", "[RED-1] \u9700\u8981\u5b8c\u6210\u5916\u90e8\u670d\u52a1\u4ed8\u8d39\u5957\u9910\u7eed\u8d39\u652f\u4ed8\u5e76\u6388\u4e88 OAuth \u7b2c\u4e09\u65b9\u6388\u6743", "worker", et_mod.DECISION_ESCALATE),
    )
    for name, text, role, exp in cases:
        act = str(et_mod.classify_escalation(text, actor_role=role, policy=policy).get("decision", ""))
        passed.append(name) if act == exp else failures.append({"case": name, "expected": exp, "actual": act})
    return {"ok": not failures and schema_ok, "schema_path": "01_contracts/triage.schema.json", "schema_ok": schema_ok, "total_cases": len(cases) + 1, "passed_cases": passed, "failures": failures}


def _run_constitution_compiler_selftest(cc_mod: ModuleType) -> Dict[str, Any]:
    schema_path = REPO_ROOT / "01_contracts" / "constitution.schema.json"
    passed, failures, schema_ok = [], [], False
    if not schema_path.is_file():
        failures.append({"case": "constitution_schema_exists", "expected": "file", "actual": "missing"})
    else:
        try:
            defs = (json.loads(schema_path.read_text(encoding="utf-8")) or {}).get("$defs")
            s_def, m_def = (defs.get("ConstitutionSource") if isinstance(defs, Mapping) else None), (defs.get("ConstitutionManifest") if isinstance(defs, Mapping) else None)
            if isinstance(s_def, Mapping) and s_def.get("type") == "object" and {"schema_version", "constitution_id", "defaults", "invariants", "clients", "identities"} <= set(s_def.get("required") or []) and isinstance(m_def, Mapping) and m_def.get("type") == "object" and {"constitution_sha256", "files"} <= set(m_def.get("required") or []):
                schema_ok = True
                passed.append("constitution_schema_valid")
            else:
                failures.append({"case": "constitution_schema_valid", "expected": "ConstitutionSource+ConstitutionManifest", "actual": "invalid_or_missing_defs"})
        except Exception as exc:
            failures.append({"case": "constitution_schema_valid", "expected": "valid_json", "actual": f"{type(exc).__name__}: {exc}"})
    try:
        sample = cc_mod.default_sample_constitution()
        dry = cc_mod.compile_constitution(sample, dry_run=True)
        passed.append("dry_run_compile_pass") if (dry.ok and dry.artifact_count >= 2) else failures.append({"case": "dry_run_compile_pass", "expected": "ok", "actual": "failed"})
        tight = json.loads(json.dumps(sample))
        tight["defaults"]["max_shell_bytes"] = 64
        try:
            cc_mod.compile_constitution(tight, dry_run=True)
            failures.append({"case": "byte_budget_fail_closed", "expected": "ByteBudgetExceededError", "actual": "unexpected_pass"})
        except cc_mod.ByteBudgetExceededError:
            passed.append("byte_budget_fail_closed")
        with tempfile.TemporaryDirectory(prefix="vesper_doc_const_") as tmp:
            od = Path(tmp).resolve() / "compiled"
            cc_mod.compile_constitution(sample, out_dir=od, dry_run=False)
            cv = cc_mod.verify_compiled_dir(od, source=sample)
            passed.append("sandbox_verify_clean") if cv.ok else failures.append({"case": "sandbox_verify_clean", "expected": "ok", "actual": f"drifts={cv.drift_count}"})
            tf = od / str(sample["clients"][0]["output_path"])
            raw = bytearray(tf.read_bytes())
            raw[0] = (raw[0] ^ 0x01) or 0x41
            tf.write_bytes(bytes(raw))
            tv = cc_mod.verify_compiled_dir(od, source=sample)
            passed.append("one_byte_drift_detected") if (not tv.ok and any(d.code == "MODIFIED" for d in tv.drifts)) else failures.append({"case": "one_byte_drift_detected", "expected": "MODIFIED", "actual": "missed"})
    except Exception as exc:
        failures.append({"case": "constitution_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})
    return {"ok": not failures and schema_ok, "schema_path": "01_contracts/constitution.schema.json", "schema_ok": schema_ok, "total_cases": 5, "passed_cases": passed, "failures": failures}


def _run_fast_scan_cache_selftest(fsc_mod: ModuleType) -> Dict[str, Any]:
    passed, failures = [], []
    try:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_fsc_") as tmp:
            root = Path(tmp).resolve()
            corpus = root / "corpus"
            corpus.mkdir()
            f1 = corpus / "a.txt"
            f1.write_bytes(b"alpha-0001")
            (corpus / "b.txt").write_bytes(b"beta-0002")
            an = lambda p, b: {"name": p.name, "len": len(b), "sum": sum(b)}
            with fsc_mod.FastScanCache(root / "cache.sqlite") as cache:
                passed.append("wal_mode_active") if cache.journal_mode() == "wal" else failures.append({"case": "wal_mode_active", "expected": "wal", "actual": cache.journal_mode()})
                r1, r2 = cache.scan_directory(corpus, rules_fingerprint="v1", analyzer=an), cache.scan_directory(corpus, rules_fingerprint="v1", analyzer=an)
                passed.append("warm_cache_hit_equal") if (r1.cache_misses == 2 and r2.cache_hits == 2 and r1.results == r2.results) else failures.append({"case": "warm_cache_hit_equal", "expected": "2 hits", "actual": str(r2.cache_hits)})
                st = f1.stat()
                f1.write_bytes(b"alpha-0002")
                os.utime(f1, ns=(st.st_atime_ns, st.st_mtime_ns))
                r3 = cache.scan_directory(corpus, rules_fingerprint="v1", analyzer=an)
                passed.append("same_size_same_mtime_invalidated") if (r3.cache_misses == 1 and r3.invalidation_breakdown["SAME_SIZE_MUTATED"] == 1) else failures.append({"case": "same_size_same_mtime_invalidated", "expected": "SAME_SIZE_MUTATED=1", "actual": str(r3.invalidation_breakdown)})
                r4 = cache.scan_directory(corpus, rules_fingerprint="v2", analyzer=an)
                passed.append("rules_fingerprint_upgrade_invalidated") if (r4.cache_misses == 2 and r4.invalidation_breakdown["RULES_UPGRADED"] == 2) else failures.append({"case": "rules_fingerprint_upgrade_invalidated", "expected": "RULES_UPGRADED=2", "actual": str(r4.invalidation_breakdown)})
    except Exception as exc:
        failures.append({"case": "fast_scan_cache_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})
    return {"ok": not failures, "total_cases": 4, "passed_cases": passed, "failures": failures}


def cmd_doctor(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    _require_strict_rust_if_requested()
    m = {k: _load_repo_module(k) for k in ("adapters", "constitution_compiler", "fast_scan_cache", "privacy_lint", "escalation_triage", "redline_guard", "undo_journal", "evolution_guard", "activation_manager", "redline_policy", "redline_g8")}
    t0 = time.perf_counter()
    priv_rep = m["privacy_lint"].scan_repository(_workspace_root()).to_dict()
    fts_ok, fts_detail = False, ""
    try:
        mc = sqlite3.connect(":memory:")
        try:
            mc.execute("CREATE VIRTUAL TABLE _fts5_probe USING fts5(title, body)")
            mc.execute("INSERT INTO _fts5_probe(title, body) VALUES (?, ?)", ("DOC-FTS-01", "offline fts5 boolean search probe"))
            hits = mc.execute("SELECT title FROM _fts5_probe WHERE _fts5_probe MATCH 'offline'").fetchall()
            fts_ok, fts_detail = (len(hits) == 1 and hits[0][0] == "DOC-FTS-01"), f"sqlite={sqlite3.sqlite_version}, hits={len(hits)}"
        finally:
            mc.close()
    except Exception as exc:
        fts_detail = f"{type(exc).__name__}: {exc}"

    rg_rep = _run_redline_guard_selftest(m["redline_guard"])
    tr_rep = _run_escalation_triage_selftest(m["escalation_triage"])
    cc_rep = _run_constitution_compiler_selftest(m["constitution_compiler"])
    fsc_rep = _run_fast_scan_cache_selftest(m["fast_scan_cache"])
    ev_rep, tomb_rep = m["evolution_guard"].run_doctor_check(REPO_ROOT), m["undo_journal"].run_tombstone_doctor_check()

    am = m["adapters"]
    git_bin, say_bin = shutil.which("git"), ("/usr/bin/say" if Path("/usr/bin/say").is_file() else shutil.which("say"))
    sb_r, bw_r, def_r = am.MacOsSandboxExecRunner(), am.BubblewrapSandboxRunner(), am.default_sandbox_runner()
    sb_bin, sb_ok = (sys.platform == "darwin" and sb_r.SANDBOX_BIN.is_file()), sb_r.is_no_network_supported()
    bw_bin, bw_ok = bw_r._resolve_binary(), bw_r.is_no_network_supported()
    def_ok = sb_ok if isinstance(def_r, am.MacOsSandboxExecRunner) else (bw_ok if isinstance(def_r, am.BubblewrapSandboxRunner) else def_r.is_no_network_supported())
    jj_a, srt_a = am.JjVcsUndoAdapter(), am.SrtSandboxRunnerAdapter()
    adapters_rep = {
        "git": {"available": git_bin is not None, "required": True, "binary": git_bin},
        "say": {"available": say_bin is not None, "required": sys.platform == "darwin", "binary": say_bin},
        "sandbox-exec": {"available": sb_ok, "binary_present": sb_bin, "usable_in_current_env": sb_ok, "required": False, "binary": str(sb_r.SANDBOX_BIN) if sb_bin else None},
        "bwrap": {"available": bw_ok, "binary_present": bw_bin is not None, "usable_in_current_env": bw_ok, "live_probe": bw_ok, "required": False, "binary": bw_bin},
        "jj": {"available": jj_a.is_available(), "required": False, "status": "experimental_reserved", "binary": shutil.which(jj_a.jj_binary)},
        "srt": {"available": srt_a.is_available(), "required": False, "status": "ready_optional", "binary": srt_a._resolve_binary()},
    }
    rt_rep = {
        "platform": sys.platform, "default_sandbox_runner": type(def_r).__name__, "sandbox_no_net_supported": def_ok,
        "bwrap_available": bw_bin is not None, "bwrap_live_probe": bw_ok,
        "cgroup_memory_limit_bytes": am.read_container_memory_limit_bytes(),
        "host_memory_bytes": am.read_host_memory_bytes(), "recommended_max_workers": am.recommended_max_workers(),
    }
    cwd_now = os.getcwd()
    act_rep = m["activation_manager"].inspect_activation_status(state_file=getattr(args, "state_file", None), cwd=cwd_now)
    red_chk = m["redline_policy"].inspect_redlines_config(cwd=cwd_now)
    cpol, _ = m["redline_policy"].load_custom_protected_policy({}, cwd_now)
    g8_p, g8_exp = m["redline_g8"].resolve_rule_ledger_path(cpol, cwd_now)
    g8_h = m["redline_g8"].inspect_ledger_g8_health(g8_p, explicit=g8_exp)
    pending_un = {"count": g8_h["pending_count"], "rules": g8_h["pending_unenforced_rules"], "ledger_path": g8_h["ledger_path"], "warning": g8_h["warning"] if g8_h["pending_count"] > 0 else None}
    req_act = bool(getattr(args, "require_active", False) or os.environ.get("VESPER_REQUIRE_ACTIVE", "").strip() == "1")

    rust_eng = _probe_rust_engine()
    py_ver = __version__
    rust_ver = rust_eng.get("version")
    topo = "dual" if rust_eng["available"] else "python-only"
    ver_skew = bool(rust_eng["available"] and rust_ver and rust_ver != py_ver)
    skew_msg = f"Version skew detected: rust={rust_ver} vs python={py_ver}" if ver_skew else None
    raw_m1_sd = _resolve_m1_state_dir(args)
    env_m1_sd = os.environ.get("VESPER_STATE_DIR", "").strip()
    resolved_m1_sd = str(Path(raw_m1_sd).expanduser()) if raw_m1_sd is not None else (str(Path(env_m1_sd).expanduser()) if env_m1_sd else str(Path(cwd_now) / ".vesper"))
    builtin_locks_cnt = 38
    cat_p = REPO_ROOT / "01_contracts" / "builtin_mechanical_catalog.json"
    if cat_p.is_file():
        try:
            cdoc = json.loads(cat_p.read_text(encoding="utf-8"))
            if isinstance(cdoc, dict) and isinstance(cdoc.get("locks"), list):
                builtin_locks_cnt = len(cdoc["locks"])
        except (OSError, ValueError):
            pass
    g8_enforced_cnt = int(g8_h.get("enforced_count", 0))
    takeover_scope = m["activation_manager"].probe_host_takeover_scope(cwd=cwd_now)

    warnings = list(act_rep["warnings"])
    if not red_chk["ok"]:
        warnings.append(f"WARN: redlines.json issue ({red_chk['status']}): {red_chk['detail']}")
    if g8_h.get("warning"):
        warnings.append(g8_h["warning"])
    if rust_eng["status"] == "degraded":
        warnings.append(f"WARN: Rust engine degraded ({rust_eng.get('detail')}); falling back to Python engine.")
    if ver_skew and skew_msg:
        warnings.append(f"WARN: {skew_msg}")

    force_port_vtx = os.environ.get("VESPER_VTX_FORCE_PORTABLE", "").strip().lower() in ("1", "true")
    vtx_cap_backend = (
        "macos_seatbelt"
        if (
            not force_port_vtx
            and bool(rust_eng["available"])
            and not ver_skew
            and sys.platform == "darwin"
            and Path("/usr/bin/sandbox-exec").is_file()
        )
        else "portable_tx_gate"
    )
    engine_rep = {
        "entrypoint": "python",
        "topology": topo,
        "degraded_fallback": rust_eng["status"] == "degraded",
        "version_skew": ver_skew,
        "vtx_capability_backend": vtx_cap_backend,
        "rust_engine": {
            "available": bool(rust_eng["available"]),
            "status": rust_eng["status"],
            "version": rust_ver,
            "binary": rust_eng.get("scrubbed_binary"),
            "detail": rust_eng.get("detail"),
        },
        "python_engine": {
            "available": True,
            "status": "available",
            "version": py_ver,
            "binary": _scrub_card_path(sys.executable),
            "detail": None,
        },
    }
    version_detail = {
        "cli_version": py_ver,
        "rust_version": rust_ver,
        "python_version": py_ver,
        "version_skew": ver_skew,
        "skew_detail": skew_msg,
    }
    policy_rep = {
        "constitution_loaded": bool(cc_rep["ok"]),
        "constitution_status": "loaded" if cc_rep["ok"] else "failed",
        "redlines_status": str(red_chk.get("status") or ("valid" if red_chk["ok"] else "invalid")),
        "builtin_locks_count": builtin_locks_cnt,
        "g8_enforced_locks_count": g8_enforced_cnt,
        "active_locks_count": builtin_locks_cnt + g8_enforced_cnt,
        "resolved_state_dir": _scrub_card_path(resolved_m1_sd),
    }

    core_ok = all([priv_rep["ok"], fts_ok, rg_rep["ok"], tr_rep["ok"], cc_rep["ok"], fsc_rep["ok"], ev_rep["ok"], tomb_rep["ok"], red_chk["ok"], all(i["available"] for i in adapters_rep.values() if i.get("required"))])
    req_fail = bool(req_act and act_rep["activation_status"] != "ACTIVE")
    overall_ok, elapsed_ms = bool(core_ok and not req_fail), round((time.perf_counter() - t0) * 1000.0, 3)
    res: Dict[str, Any] = {
        "ok": overall_ok, "version": __version__, "vtx_capability_backend": vtx_cap_backend, "version_detail": version_detail,
        "engine": engine_rep, "policy": policy_rep, "takeover_scope": takeover_scope,
        "elapsed_ms": elapsed_ms, "activation_status": act_rep["activation_status"],
        "protection_level": act_rep["protection_level"], "state_file": act_rep["state_file"],
        "state_source": act_rep["state_source"], "boundary_note": act_rep["boundary_note"],
        "pending_unenforced_rules": pending_un, "coverage": act_rep["coverage"], "warnings": warnings,
        "checks": {
            "privacy_lint": priv_rep, "sqlite_fts5": {"ok": fts_ok, "detail": fts_detail}, "redline_guard": rg_rep,
            "escalation_triage": tr_rep, "constitution_compiler": cc_rep, "fast_scan_cache": fsc_rep,
            "evolution_guard": ev_rep, "undo_tombstone": tomb_rep, "redlines_config": red_chk,
            "g8_ledger": g8_h, "adapters": adapters_rep, "runtime_environment": rt_rep,
        },
    }
    if req_fail:
        res["failure_reason"] = f"Active protection required (--require-active / VESPER_REQUIRE_ACTIVE=1) but activation_status is {act_rep['activation_status']}."
    cov = act_rep["coverage"]
    tk_summary = " | ".join(
        f"{hk}: guard={hv['outbound_guard']}, folding={hv['inbound_folding']}"
        for hk, hv in takeover_scope.items()
    )
    plines = [
        f"VesperOS Doctor: {'ALL GREEN' if overall_ok else 'FAILED'} ({elapsed_ms} ms)",
        f"  Engine     : entrypoint=python topology={topo} rust={rust_eng['status']}({rust_ver or 'n/a'}) python=available({py_ver}) skew={'YES' if ver_skew else 'no'}",
        f"  Policy     : constitution={policy_rep['constitution_status']} redlines={policy_rep['redlines_status']} active_locks={policy_rep['active_locks_count']} state_dir={policy_rep['resolved_state_dir']}",
        f"  Takeover   : {tk_summary}",
        f"  [1]  privacy_lint         : {'PASS' if priv_rep['ok'] else 'FAIL'} ({priv_rep['scanned_files']} files, {priv_rep['violation_count']} violations)",
        f"  [2]  sqlite_fts5          : {'PASS' if fts_ok else 'FAIL'} ({fts_detail})",
        f"  [3]  redline_guard        : {'PASS' if rg_rep['ok'] else 'FAIL'} ({len(rg_rep['passed_cases'])}/{rg_rep['total_cases']} attacks blocked)",
        f"  [4]  escalation_triage    : {'PASS' if tr_rep['ok'] else 'FAIL'} ({len(tr_rep['passed_cases'])}/{tr_rep['total_cases']} checks passed)",
        f"  [5]  constitution_compiler: {'PASS' if cc_rep['ok'] else 'FAIL'} ({len(cc_rep['passed_cases'])}/{cc_rep['total_cases']} checks passed)",
        f"  [6]  fast_scan_cache      : {'PASS' if fsc_rep['ok'] else 'FAIL'} ({len(fsc_rep['passed_cases'])}/{fsc_rep['total_cases']} checks passed)",
        f"  [7]  evolution_guard      : {'PASS' if ev_rep['ok'] else 'FAIL'} ({len(ev_rep['passed_cases'])}/{ev_rep['total_cases']} checks passed)",
        f"  [8]  undo_tombstone       : {'PASS' if tomb_rep['ok'] else 'FAIL'} ({len(tomb_rep['passed_cases'])}/{tomb_rep['total_cases']} checks passed)",
        "  [9]  adapters             : " + ", ".join(f"{n}={'yes' if i['available'] else 'no(optional)' if not i['required'] else 'MISSING'}" for n, i in adapters_rep.items()),
        f"  [10] activation           : {act_rep['activation_status']} (level={act_rep['protection_level']}, source={act_rep['state_source']}, shims={cov['shims_active_in_path']}/{cov['shims_configured']})",
        *[f"  {w}" for w in warnings],
    ]
    if req_fail:
        plines.append(f"  ERROR: {res['failure_reason']}")
    _emit_output(res, as_json=as_json, plain_text="\n".join(plines))
    return 2 if req_fail else (0 if overall_ok else 1)


# =============================================================================
# 9. `privacy-lint` .. 16. `emit-timer`
# =============================================================================


def cmd_triage(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    et_mod = _load_repo_module("escalation_triage")
    has_t, has_s = args.text is not None, args.audit_summary is not None
    if not has_t and not has_s:
        return _emit_error("Provide --text to classify an escalation or --audit-summary to summarize audit events.", as_json=as_json, exit_code=2, error_type="ArgumentError")
    dec = aud = summ = None
    if has_t:
        dec = et_mod.classify_escalation(str(args.text), actor_role=str(args.role or "worker"), policy=et_mod.load_policy(policy_path=args.policy))
        if args.audit_log is not None:
            aud = et_mod.append_audit_event(Path(args.audit_log).expanduser().resolve(), dec, raw_text_for_hash=str(args.text), source="vesper_cli_triage")
    if has_s:
        ap = (state_dir / "triage_audit.jsonl") if args.audit_summary == "__DEFAULT__" else Path(args.audit_summary).expanduser().resolve()
        summ = et_mod.summarize_audit_events(ap, since_hours=float(args.since_hours))
    if has_t and not has_s:
        res: Dict[str, Any] = {"ok": True, **dec, **({"audit_event": aud} if aud is not None else {})}  # type: ignore[arg-type]
        _emit_output(res, as_json=as_json, plain_text=f"G7 Triage [{dec['decision']}] role={dec['actor_role']} reason={dec['reason_code']}: {dec['reason']}")  # type: ignore[index]
    elif has_s and not has_t:
        _emit_output({"ok": True, **summ}, as_json=as_json, plain_text=summ["summary_text"])  # type: ignore[arg-type,index]
    else:
        res = {"ok": True, "triage": dec, "audit_summary": summ, **({"audit_event": aud} if aud is not None else {})}
        _emit_output(res, as_json=as_json, plain_text=f"{dec['decision']} ({dec['reason_code']}) | {summ['summary_text']}")  # type: ignore[index]
    return 0


def cmd_privacy_lint(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    pl_mod = _load_repo_module("privacy_lint")
    scan_root = Path(args.root).expanduser().resolve() if args.root else _workspace_root()
    if not scan_root.exists():
        return _emit_error(f"Scan root does not exist: {scan_root.name}", as_json=as_json, exit_code=2)
    try:
        plain_terms = [t for bf in args.blocklist_file for t in pl_mod.load_plain_blocklist(bf)]
        sha_hashes = {h for spec in args.blocklist_sha256 for h in pl_mod.load_sha256_blocklist(spec)}
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _emit_error(f"Failed to load blocklist: {exc}", as_json=as_json, exit_code=2)
    rep = pl_mod.scan_repository(root=scan_root, plain_terms_lower=plain_terms, sha256_hashes=sha_hashes or None)
    if as_json:
        print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
    elif rep.ok:
        print(f"Privacy lint PASS ({rep.scanned_files} files scanned, 0 violations)")
    else:
        for v in rep.violations:
            print(v.format_line())
    return 0 if rep.ok else 1


def cmd_compile_rules(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    cc_mod = _load_repo_module("constitution_compiler")
    try:
        src: Any = Path(args.source).expanduser().resolve() if args.source is not None else (cc_mod.default_sample_constitution() if args.sample else None)
        if args.verify is not None:
            vrep = cc_mod.verify_compiled_dir(args.verify, source=src)
            _emit_output(vrep.to_dict(), as_json=as_json, plain_text=f"Compile-Rules Verify {'PASS' if vrep.ok else 'FAIL'} ({vrep.checked_files if vrep.ok else vrep.drift_count} {'files, 0 drifts' if vrep.ok else 'drifts'})")
            return 0 if vrep.ok else 1
        if src is None:
            return _emit_error("Provide --source <constitution.json>, --sample, or --verify <compiled_dir>.", as_json=as_json, exit_code=2, error_type="ArgumentError")
        rep = cc_mod.compile_constitution(src, out_dir=args.out, dry_run=bool(args.dry_run))
        mode = "DRY-RUN" if rep.dry_run else f"WRITTEN -> {rep.out_dir}"
        _emit_output(rep.to_dict(), as_json=as_json, plain_text=f"Compile-Rules OK ({mode}): {rep.artifact_count} artifacts, {rep.total_bytes} B, sha={rep.constitution_sha256[:12]}")
        return 0
    except (cc_mod.ConstitutionError, json.JSONDecodeError, OSError) as exc:
        return _emit_error(str(exc), as_json=as_json, exit_code=1, error_type=type(exc).__name__)


def cmd_scan_cache_bench(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    if not math.isfinite(args.min_speedup) or args.min_speedup < 0:
        raise ValueError("--min-speedup must be finite and >= 0")
    rep = _load_repo_module("fast_scan_cache").benchmark(
        n_files=int(args.files), rounds=int(args.rounds),
        verify_content_hash=not bool(args.no_content_hash), min_speedup=float(args.min_speedup),
    )
    plain = f"Scan-Cache Bench ({rep['n_files']} files, {rep['rounds']} rounds): cold={rep['cold_median_ms']}ms, warm={rep['warm_median_ms']}ms, speedup={rep['speedup_median']}x (target>={rep['min_speedup_target']}x), equal={rep['output_100pct_equal']}, probes={rep['invalidation_probes_ok']}"
    _emit_output(rep, as_json=as_json, plain_text=plain)
    return 0 if rep["ok"] else 1


def cmd_event_tick(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    ek_mod = _load_repo_module("event_kernel")
    db_path = Path(args.db).expanduser().resolve() if args.db else (state_dir / "brain.db")
    with ek_mod.EventKernel(db_path) as kernel:
        if args.hooks is not None:
            kernel.register_hooks_from_config(json.loads(Path(args.hooks).expanduser().resolve().read_text(encoding="utf-8")))
        if args.events_json is not None:
            raw = str(args.events_json).strip()
            inj = json.loads(raw) if raw.startswith(("{", "[")) else json.loads(Path(raw).expanduser().resolve().read_text(encoding="utf-8"))
            kernel.register_sensor("cli_injected", callback=lambda _ts: (inj if isinstance(inj, list) else [inj]), cooldown_sec=float(args.cooldown_sec), dedupe_window_sec=float(args.dedupe_window_sec))
        if args.hooks is None and args.events_json is None:
            def _health(_ts: float) -> List[Any]:
                ka, kp = _detect_kill_all(state_dir)
                return [ek_mod.SensorEvent(sensor_id="builtin_health", kind="kill_all_flag", severity="critical", summary="KILL_ALL flag active in runtime state directory", pointer_ref=Path(kp[0]).name) if ka else ek_mod.SensorEvent(sensor_id="builtin_health", kind="heartbeat", severity="low", summary="Kernel health normal", pointer_ref="kernel://status")]
            kernel.register_sensor("builtin_health", callback=_health, cooldown_sec=float(args.cooldown_sec), dedupe_window_sec=float(args.dedupe_window_sec))
        tres = kernel.tick(now=args.now, batch_window_sec=float(args.batch_window), max_wake_bytes=int(args.max_wake_bytes), force_flush=bool(args.force_flush))
        payload = {"ok": True, "db_path": str(db_path), **tres.to_dict(), "state": kernel.get_state_summary()}
    _emit_output(payload, as_json=as_json, plain_text=f"Event-Tick: should_wake={tres.should_wake} bytes={tres.wake_payload_bytes}/{tres.max_wake_bytes} woken={tres.woken_count} pending={tres.pending_batch_count} deduped={tres.deduped_count}")
    return 0


def cmd_sign_envelope(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    in_path = Path(args.input).expanduser().resolve()
    if not in_path.is_file():
        return _emit_error(f"Input envelope JSON not found: {in_path}", as_json=as_json, exit_code=2)
    try:
        signed = _load_repo_module("redline_guard").sign_envelope(
            json.loads(in_path.read_text(encoding="utf-8")), alg=args.alg, key_id=args.key_id, key_file=args.key_file, nonce=args.nonce,
        )
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        return _emit_error(str(exc), as_json=as_json, exit_code=1, error_type=type(exc).__name__)
    sjson = json.dumps(signed, ensure_ascii=False, indent=2) + "\n"
    if args.output is not None:
        out_p = Path(args.output).expanduser().resolve()
        _atomic_write_text(out_p, sjson)
        meta = {"ok": True, "output_path": str(out_p), "envelope_id": signed.get("envelope_id"), "sig_alg": signed.get("sig_alg"), "key_id": signed.get("key_id"), "nonce": signed.get("nonce")}
        _emit_output(meta, as_json=as_json, plain_text=f"Signed envelope ({meta['sig_alg']}, key_id={meta['key_id']}) -> {out_p}")
        return 0
    sys.stdout.write(sjson)
    sys.stdout.flush()
    return 0


def _build_hooks_config(*, client: str, protocol: str, mode: Optional[str], guard_path: Path, python_bin: str) -> Dict[str, Any]:
    eff_proto = client if protocol == "auto" else protocol
    msuf = f" --mode {mode}" if mode else ""
    def _cmd(ev: str) -> str:
        return f"PYTHONDONTWRITEBYTECODE=1 {shlex.quote(python_bin)} -B -S {shlex.quote(str(guard_path))} --protocol {eff_proto} --event {ev}{msuf}"
    if client == "antigravity":
        return {"vesper-redline-guard": {"enabled": True, "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": _cmd("PreToolUse"), "timeout": 10}]}], "PreInvocation": [{"type": "command", "command": _cmd("PreInvocation"), "timeout": 5}], "Stop": [{"type": "command", "command": _cmd("Stop"), "timeout": 5}]}}
    if client == "generic":
        return {"protocol": "generic", "schema_version": "1.0", "guard": "vesper-redline-guard", "events": {"PreToolUse": {"type": "command", "command": _cmd("PreToolUse"), "timeout": 10}, "Stop": {"type": "command", "command": _cmd("Stop"), "timeout": 5}, "PreInvocation": {"type": "command", "command": _cmd("PreInvocation"), "timeout": 5}}}
    return {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": _cmd("PreToolUse"), "timeout": 10}]}], "Stop": [{"hooks": [{"type": "command", "command": _cmd("Stop"), "timeout": 5}]}], "UserPromptSubmit": [{"hooks": [{"type": "command", "command": _cmd("UserPromptSubmit"), "timeout": 5}]}]}}


def _is_vesper_hook_entry(entry: Any) -> bool:
    if not isinstance(entry, Mapping):
        return False
    hlist = entry.get("hooks")
    return (isinstance(hlist, list) and any(isinstance(h, Mapping) and "redline_guard.py" in str(h.get("command", "")) for h in hlist)) or ("redline_guard.py" in str(entry.get("command", "")))


def cmd_install_hooks(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    guard_path = (REPO_ROOT / "03_guards" / "redline_guard.py").resolve()
    if not guard_path.is_file():
        return _emit_error(f"redline_guard.py not found at {guard_path}", as_json=as_json, exit_code=1)
    gen = _build_hooks_config(client=args.client, protocol=args.protocol, mode=args.mode, guard_path=guard_path, python_bin=sys.executable)
    if args.dry_run or args.output is None:
        sys.stdout.write(json.dumps(gen, ensure_ascii=False, indent=2) + "\n")
        sys.stdout.flush()
        return 0
    out_p = Path(args.output).expanduser().resolve()
    if out_p.exists():
        raw = json.loads(out_p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Existing hooks config must be a JSON object: {out_p}")
        merged = dict(raw)
        if args.client == "generic":
            if raw and raw.get("protocol") != "generic":
                raise ValueError(f"Refusing to overwrite non-generic hook config at {out_p}; pass a dedicated file path or use --dry-run.")
            merged.update(gen)
        elif args.client == "antigravity":
            merged["vesper-redline-guard"] = gen["vesper-redline-guard"]
        else:
            eh = merged.get("hooks") or {}
            if not isinstance(eh, dict):
                raise ValueError("Existing 'hooks' field must be a JSON object")
            nh = dict(eh)
            for ev, entries in gen["hooks"].items():
                prev = nh.get(ev) or []
                if not isinstance(prev, list):
                    raise ValueError(f"Existing hooks.{ev} must be a JSON list")
                nh[ev] = [x for x in prev if not _is_vesper_hook_entry(x)] + entries
            merged["hooks"] = nh
    else:
        merged = gen
    _atomic_write_text(out_p, json.dumps(merged, ensure_ascii=False, indent=2) + "\n")
    _emit_output({"ok": True, "client": args.client, "output_path": str(out_p), "guard_path": str(guard_path), "merged": True}, as_json=as_json, plain_text=f"Installed {args.client} VesperOS hooks -> {out_p}")
    return 0


def cmd_emit_timer(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    ek_mod = _load_repo_module("event_kernel")
    vscript, target, interval = (REPO_ROOT / "vesper.py").resolve(), args.target, int(args.interval)
    label = str(args.label).strip() if args.label else ("local.vesper.event-tick" if target == "launchd" else "vesper-event-tick")
    if target == "launchd":
        xml = ek_mod.render_launchd_plist(label=label, interval_sec=interval, state_dir=state_dir, python_executable=sys.executable, vesper_script=vscript)
        if args.output is not None:
            op = Path(args.output).expanduser().resolve()
            _atomic_write_text(op, xml)
            _emit_output({"ok": True, "target": "launchd", "label": label, "interval_sec": interval, "output_path": str(op)}, as_json=as_json, plain_text=f"Wrote launchd plist -> {op}")
        elif as_json:
            _emit_output({"ok": True, "target": "launchd", "label": label, "interval_sec": interval, "plist": xml}, as_json=True)
        else:
            sys.stdout.write(xml)
            sys.stdout.flush()
        return 0
    units = ek_mod.render_systemd_units(label=label, interval_sec=interval, state_dir=state_dir, python_executable=sys.executable, vesper_script=vscript)
    if args.output is not None:
        od = Path(args.output).expanduser().resolve()
        if od.exists() and not od.is_dir():
            raise NotADirectoryError(f"--output for systemd must be a directory: {od}")
        od.mkdir(parents=True, exist_ok=True)
        sp, tp = od / units["service_filename"], od / units["timer_filename"]
        _atomic_write_text(sp, units["service"])
        _atomic_write_text(tp, units["timer"])
        _emit_output({"ok": True, "target": "systemd", "label": label, "interval_sec": interval, "service_path": str(sp), "timer_path": str(tp)}, as_json=as_json, plain_text=f"Wrote systemd units -> {sp} & {tp}")
    elif as_json:
        _emit_output({"ok": True, "target": "systemd", "label": label, "interval_sec": interval, **units}, as_json=True)
    else:
        sys.stdout.write(f"# --- {units['service_filename']} ---\n{units['service']}\n# --- {units['timer_filename']} ---\n{units['timer']}")
        sys.stdout.flush()
    return 0


# =============================================================================
# 17. `jit`, 18. `tournament`, 19. `evolve` (+ Poteto M2) & `council`
# =============================================================================


def cmd_jit(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    jit_mod = _load_repo_module("jit_crystallizer")
    raw_db = getattr(args, "leaf_db", None) or getattr(args, "db", None)
    db_path = Path(raw_db).expanduser() if raw_db else (state_dir / "jit_crystallizer.sqlite")
    act = args.jit_action
    with jit_mod.JitCrystallizer(db_path) as jit:
        if act == "observe":
            res, rc = jit.observe(task_key=args.task_key, input_hash=args.input_hash, operator_version=args.operator_version, rule_version=args.rule_version, tool_path=args.tool_path, output_sha256=args.output_sha256, output_path=args.output_path, ttl_seconds=args.ttl, min_successes=args.min_successes), 0
        elif act == "promote":
            res, rc = jit.promote(task_key=args.task_key, tool_path=args.tool_path, output_sha256=args.output_sha256, output_path=args.output_path, min_successes=args.min_successes, ttl_seconds=args.ttl), 0
        elif act == "check":
            res = jit.check(task_key=args.task_key, input_hash=args.input_hash, operator_version=args.operator_version, rule_version=args.rule_version, output_path=args.output_path)
            rc = 0 if res["decision"] == jit_mod.DECISION_REUSE else 1
        elif act == "deopt":
            res, rc = jit.record_failure(task_key=args.task_key, reason_code=args.reason_code, reason=args.reason, input_hash=args.input_hash, immunity_bank_path=args.immunity_bank), 0
        elif act == "run":
            res = jit.run_or_deopt(task_key=args.task_key, input_hash=args.input_hash, operator_version=args.operator_version, rule_version=args.rule_version, tool_args=args.tool_arg, expected_json_keys=args.expect_key, output_path=args.output_path, timeout_sec=args.timeout, immunity_bank_path=args.immunity_bank)
            rc = 0 if res["decision"] == jit_mod.DECISION_EXECUTED else 1
        else:
            res, rc = jit.status(task_key=args.task_key), 0
    _emit_output(res, as_json=True)
    return rc


def cmd_tournament(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    arena_mod = _load_repo_module("tournament_arena")
    act = args.tournament_action
    if act == "run":
        spec = json.loads(Path(args.spec).expanduser().read_text(encoding="utf-8"))
        res = arena_mod.TournamentArena(timeout_sec=args.timeout).run_tournament(
            candidates=spec.get("candidates") or [], oracles=spec.get("oracles") or [],
            immunity_bank_path=args.immunity_bank or spec.get("immunity_bank_path"), base_dir=args.base_dir or spec.get("base_dir"),
        )
        _emit_output(res, as_json=True)
        return 0 if res["status"] == "WINNER_SELECTED" else 1
    bank_path = Path(args.bank).expanduser() if args.bank else (state_dir / "immunity_bank.jsonl")
    bank = arena_mod.ImmunityBank(bank_path)
    if act == "immunity-list":
        seeds = bank.list_seeds()
        _emit_output({"ok": True, "bank": str(bank_path), "count": len(seeds), "corrupt_lines": int(getattr(bank, "last_corrupt_lines", 0)), "seeds": seeds}, as_json=True)
        return 0
    code_text = Path(args.test_file).expanduser().read_text(encoding="utf-8") if args.test_file else None
    sid, added = bank.add_seed(oracle_id=args.oracle_id, summary=args.summary, test_code=code_text, command=json.loads(args.command_json) if args.command_json else None)
    _emit_output({"ok": True, "seed_id": sid, "added_new": added}, as_json=True)
    return 0


def _run_poteto_ruminate(args: argparse.Namespace, as_json: bool) -> int:
    pmod = _load_repo_module("poteto_loop")
    res = pmod.run_ruminate(
        sessions_dirs=args.sessions_dir, workspace=args.workspace, state_dir=_resolve_m1_state_dir(args),
        min_sessions=args.min_sessions, max_sessions=args.max_sessions, out_path=args.out, no_state=bool(args.no_state),
    )
    plain = f"VesperOS Ruminate: scanned={res['sessions_scanned']} sessions, promoted={res['candidate_count']} (below_threshold={res['below_threshold_count']}, malformed={res['malformed_lines']})"
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0


def _run_poteto_ablate(args: argparse.Namespace, as_json: bool) -> int:
    pmod = _load_repo_module("poteto_loop")
    res, rc = pmod.run_ablate(
        pack_dir=args.pack_dir, rule_file=args.rule_file, tasks_file=args.tasks_file, from_ruminate=args.from_ruminate,
        min_tasks=args.min_tasks, score_file=args.score, run_live=bool(args.run), executor_model=args.executor_model,
        judge_model=args.judge_model, yes=bool(args.yes), timeout_sec=args.timeout_sec, workspace=args.workspace,
        state_dir=_resolve_m1_state_dir(args), no_state=bool(args.no_state),
    )
    if res.get("confirmation_required"):
        plain = f"Confirmation required: {res['message']}"
    elif res.get("mode") == "pack_generated":
        plain = f"VesperOS Ablate Pack Ready: {res['task_count']} tasks ({res['judge_round_count']} swapped rounds) -> {res['pack_dir']}"
    else:
        plain = f"VesperOS Ablate Verdict: {res.get('verdict')} (with_rule={res.get('with_rule_wins')}, without_rule={res.get('without_rule_wins')}, ties={res.get('consistent_ties')}, biased={res.get('position_biased')})"
    _emit_output(res, as_json=as_json, plain_text=plain)
    return rc


def _run_poteto_principles(args: argparse.Namespace, as_json: bool) -> int:
    pmod = _load_repo_module("poteto_loop")
    res, rc = pmod.run_principles(
        workspace=args.workspace, principles_file=args.principles_file, goals_file=args.goals_file,
        max_lines=args.max_lines, max_bytes=args.max_bytes, state_dir=_resolve_m1_state_dir(args), no_state=bool(args.no_state),
    )
    lines = [f"VesperOS Principles Gate: {'PASS' if res['ok'] else 'FAIL'} (principles={res['principle_count']}, goals={res['goal_count']}, violations={res['violation_count']})"]
    for v in res["violations"]:
        lines.append(f"  - {v['file']}:{v['line']} [{v['reason']}] {v['detail']}")
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return rc


def cmd_ruminate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    return _run_poteto_ruminate(args, as_json)


def cmd_ablate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    return _run_poteto_ablate(args, as_json)


def cmd_principles(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    return _run_poteto_principles(args, as_json)


def cmd_evolve(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    act = args.evolve_action
    if act == "ruminate":
        return _run_poteto_ruminate(args, as_json)
    if act == "ablate":
        return _run_poteto_ablate(args, as_json)
    if act == "principles":
        return _run_poteto_principles(args, as_json)
    if act == "init":
        res, rc = _load_repo_module("poteto_loop").run_evolve_init(workspace=args.workspace, force=bool(args.force))
        plain = f"Initialized {', '.join(res.get('written_files', []))}" if res.get("ok") else f"error: {res.get('error')}"
        _emit_output(res, as_json=as_json, plain_text=plain)
        return rc

    eg_mod, default_db = _load_repo_module("evolution_guard"), state_dir / "evolution_guard.sqlite"
    if act == "verify-receipt":
        rpath = Path(args.receipt).expanduser()
        exp_sha = args.expected_source_sha256
        if getattr(args, "diff_file", None) is not None:
            dp = Path(args.diff_file).expanduser()
            if os.path.islink(dp) or not dp.is_file():
                return _emit_error(f"Invalid or symlink diff-file: {dp}", as_json=True, exit_code=2)
            exp_sha = _file_sha256(dp)
        if os.path.islink(rpath):
            res = {"allowed": False, "decision": "DENY", "reason_code": "symlink_refused", "reason": f"Refusing symlink receipt: {rpath}"}
            _emit_output(res, as_json=True)
            return 1
        data = json.loads(rpath.read_text(encoding="utf-8"))
        if isinstance(data, Mapping) and ("receipt_sha256" in data or "verification_tier" in data):
            res = _load_repo_module("model_council").verify_council_receipt(rpath, expected_diff_sha256=exp_sha, require_heterogeneous=True)
        else:
            res = eg_mod.verify_council_receipt(data, expected_source_sha256=exp_sha, min_vendor_families=args.min_vendors)
        _emit_output(res, as_json=True)
        return 0 if res["allowed"] else 1
    if act == "check-diff":
        diff_map = json.loads(Path(args.diff_json).expanduser().read_text(encoding="utf-8"))
        env_obj = json.loads(Path(args.unlock_envelope).expanduser().read_text(encoding="utf-8")) if args.unlock_envelope else None
        res = eg_mod.check_diff_paths(diff_map, unlock_envelope=env_obj, nonce_db_path=Path(args.nonce_db).expanduser() if args.nonce_db else default_db)
        _emit_output(res, as_json=True)
        return 0 if res["allowed"] else 1
    if act in ("breaker-status", "breaker-record"):
        db_p = Path(args.db).expanduser() if args.db else default_db
        with eg_mod.EvolutionCircuitBreaker(db_p) as cb:
            if act == "breaker-status":
                res = cb.check_status(args.target, args.change_class)
            else:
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


def cmd_council(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    cmod = _load_repo_module("model_council")
    act = args.council_action
    if act == "models":
        res = cmod.discover_models(workspace=args.workspace, probe=bool(args.probe))
        lines = [f"VesperOS Council Models ({res['available_count']}/{len(res['models'])} available, zero-key policy):"]
        for m in res["models"]:
            lines.append(f"  - {m['name']} ({m['vendor']}, {m['vendor_provenance']}): {'available' if m['available'] else 'not found'}")
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if act == "ask":
        req_models = [x.strip() for x in args.models.split(",") if x.strip()] if args.models else None
        res, rc = cmod.run_council_ask(
            prompt_file=args.prompt_file, models=req_models, workspace=args.workspace,
            state_dir=_resolve_m1_state_dir(args), timeout_sec=args.timeout_sec,
            export_pack=args.export_pack, no_state=bool(args.no_state),
        )
        plain = f"Exported ask pack -> {res['exported_pack']}" if res.get("exported_pack") else (res.get("error") or f"VesperOS Council Ask: models_run={res.get('models_run')}, ok={res.get('ok')}")
        _emit_output(res, as_json=as_json, plain_text=plain)
        return rc
    req_rev = [x.strip() for x in args.reviewer_models.split(",") if x.strip()] if args.reviewer_models else None
    res, rc = cmod.run_council_review(
        diff_file=args.diff_file, spec_file=args.spec_file, author_vendor=args.author_vendor,
        reviewer_models=req_rev, require_heterogeneous=bool(args.require_heterogeneous),
        out_receipt=args.out_receipt, workspace=args.workspace, state_dir=_resolve_m1_state_dir(args),
        timeout_sec=args.timeout_sec, export_pack=args.export_pack, no_state=bool(args.no_state),
    )
    plain = f"Exported review pack -> {res['exported_pack']}" if res.get("exported_pack") else (res.get("error") or f"VesperOS Council Review: verdict={res.get('verdict')} tier={res.get('verification_tier')} heterogeneous={res.get('heterogeneous_verified')}")
    _emit_output(res, as_json=as_json, plain_text=plain)
    return rc


# =============================================================================
# 20. `install-shims`, 21. `rules`, 22-29. `policy` .. `slim`
# =============================================================================


def cmd_install_shims(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    res = _load_repo_module("shim_generator").generate_shims(
        args.commands, preset=args.preset, guard_path=(REPO_ROOT / "03_guards" / "redline_guard.py").resolve(),
        python_bin=sys.executable, mode=args.mode, policy_path=args.policy,
        output_dir=args.output_dir, dry_run=args.dry_run, force=args.force,
    )
    if as_json:
        _emit_output(res, as_json=True)
    else:
        parts = [f"# --- dry-run shim: {i['command']} ---\n{i['content'].rstrip()}" for i in res["shims"]] if res["dry_run"] else [
            f"Installed {len(res['shims'])} VesperOS shim(s) in {res['output_dir']}: {', '.join(res['commands'])}",
            f"Activate with: export PATH={shlex.quote(res['output_dir'])}:$PATH",
        ]
        parts.append(f"Note: {res['boundary_note']}")
        _emit_output(res, as_json=False, plain_text="\n".join(parts))
    return 0


def cmd_rules(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    rc_mod, act = _load_repo_module("rule_crystallizer"), args.rules_action
    def _emit_receipt() -> int:
        rr_mod = _load_repo_module("rule_receipt")
        ws = getattr(args, "repo", None) or getattr(args, "rules_repo", None) or Path(".")
        led = getattr(args, "ledger", None) or getattr(args, "rules_ledger", None)
        files_list = list(getattr(args, "rules_files", None) or []) + list(getattr(args, "files", None) or [])
        ws_only = bool(getattr(args, "workspace_only", False) or getattr(args, "rules_workspace_only", False))
        show_all = bool(getattr(args, "all", False) or getattr(args, "rules_all", False))
        show_diff = bool(getattr(args, "diff", False) or getattr(args, "rules_diff", False))
        svg_out = getattr(args, "svg", None) or getattr(args, "rules_svg", None)
        expanded_ws = rr_mod._expand_tilde(ws)
        error = None
        if expanded_ws.is_symlink() or not expanded_ws.is_dir():
            error = f"Invalid rules workspace directory: {ws}"
        raw_state = _explicit_cli_state_dir(args) or os.environ.get("VESPER_STATE_DIR")
        if error is None and raw_state:
            manager = _load_repo_module("activation_manager")
            state_path = manager._normalize_preserving_symlinks_py(Path(raw_state))
            try:
                manager._validate_lifecycle_directory(state_path, "state directory")
            except manager.LifecycleConfigError as exc:
                error = str(exc)
        if error is not None:
            _emit_output({"ok": False, "error": error, "error_type": "ArgumentError"}, as_json=as_json, plain_text=f"error: {error}")
            return 2
        res = rr_mod.build_rules_receipt(ws, explicit_ledger=led, workspace_only=ws_only, explicit_files=files_list or None)
        if svg_out is not None:
            res["svg_path"] = str(rr_mod.write_rules_svg_0600(res, svg_out))
        _emit_output(res, as_json=as_json, plain_text=rr_mod.format_rules_ascii(res, show_all=show_all, show_diff=show_diff))
        return 0
    if act in (None, "list"):
        return _emit_receipt()
    if act == "hash-slice":
        dig = rc_mod.compute_line_slice_sha256(args.file, args.line_start, args.line_end)
        _emit_output({"ok": True, "file": str(args.file), "line_start": args.line_start, "line_end": args.line_end, "sha256": dig}, as_json=as_json, plain_text=dig)
        return 0
    if act == "verify":
        res = rc_mod.verify_ledger(args.ledger, args.repo)
        _emit_output(res, as_json=as_json, plain_text=f"Rule Ledger {'CLEAN' if res['ok'] else 'DRIFTED/INVALID'}: {res['clean_rules']}/{res['total_rules']} clean (codifiable={res['codifiable_rules']}, prose_only={res['prose_only_rules']}, findings={len(res['findings'])})")
        return 0 if res["ok"] else 1
    if act == "scan":
        if args.prompt_file is None:
            return _emit_receipt()
        res = rc_mod.scan_prompt_rules(args.prompt_file, args.repo)
        _emit_output(res, as_json=as_json, plain_text=f"Scanned {res['prompt_file']} ({res['total_prompt_bytes']} B): {res['mechanical_clauses']} mechanical ({res['mechanical_bytes']} B reducible), {res['judgment_clauses']} judgment ({res['judgment_bytes']} B preserved)")
        return 0
    if act == "compile":
        res = rc_mod.compile_rule_spec(json.loads(args.spec.read_text(encoding="utf-8")), rule_id=args.rule_id, validator_out=args.validator_out, test_out=args.test_out, finding_out=args.finding_out, repo_dir=args.repo, source_file=args.source_file, line_start=args.line_start, line_end=args.line_end, title=args.title)
        _emit_output(res, as_json=as_json, plain_text=f"Compiled {res['rule_id']} ({res['kind']}) -> {res['validator_path']} + {res['test_path']}")
        return 0
    if act == "mutate":
        res = _load_repo_module("mutation_tester").run_ast_mutation_test(args.validator, args.tests, args.repo, min_score=args.min_score, timeout_sec=args.timeout)
        _emit_output(res, as_json=as_json, plain_text=f"Mutation Gate {res['status']}: score={res['mutation_score']:.2%} ({res['killed']}/{res['total_mutants']} killed, min={res['min_score']:.2%})")
        return 0 if res["ok"] else 1
    if act == "init-spec":
        res = rc_mod.init_rule_spec(kind=args.kind, output_path=args.output)
        plain = f"Wrote starter {res['kind']} rule spec -> {res['output_path']}" if res["output_path"] else json.dumps(res["spec"], ensure_ascii=False, indent=2)
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0
    if act == "apply":
        res = rc_mod.apply_rule_spec(args.spec, repo_dir=args.repo, ledger_path=args.ledger, out_dir=args.out_dir, dry_run=args.dry_run, min_mutation_score=args.min_mutation_score, source_file=args.source_file, no_source=args.no_source, receipt_out=args.receipt_out)
        plain = f"{'Dry-run plan' if res.get('dry_run') else 'Applied'} {res['rule_id']} ({res['kind']}) -> {res['validator_path']} + {res['test_path']} [{res['default_action']}]" if res["ok"] else f"error ({res.get('stage')}): {res.get('error')} (rolled_back={res.get('rolled_back')}, action={res.get('default_action')})"
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res["ok"] else 1
    if act == "promote":
        res = rc_mod.promote_rule(args.ledger, args.rule_id, gate_receipt_path=args.gate_receipt, repo_dir=args.repo, unlock_envelope_path=args.unlock_envelope, approval_token_file=args.approval_token_file)
        _emit_output(res, as_json=as_json, plain_text=f"Promoted {res['rule_id']} -> verified (by={res['promoted_by']}, ir={res['ir_sha256'][:12]})" if res.get("ok") else f"error: {res.get('error')}")
        return 0 if res.get("ok") else 1
    if act == "demote":
        res = rc_mod.demote_rule(args.ledger, args.rule_id, unlock_envelope_path=args.unlock_envelope, approval_token_file=args.approval_token_file)
        _emit_output(res, as_json=as_json, plain_text=f"Demoted {res['rule_id']} -> pending (by={res['demoted_by']})" if res.get("ok") else f"error: {res.get('error')}")
        return 0 if res.get("ok") else 1
    if act == "show":
        res = rc_mod.show_rule(args.ledger, args.rule_id)
        _emit_output(res, as_json=as_json, plain_text=f"{res['rule_id']} [{res['status']}] kind={res['kind']} origin={res['origin']} scope={res['enforcement_scope']} ir={str(res.get('ir_sha256') or '')[:12]}" if res.get("ok") else f"error: {res.get('error')}")
        return 0 if res.get("ok") else 1
    if act == "report":
        eff_ledger = getattr(args, "ledger", None) or getattr(args, "rules_ledger", None)
        if eff_ledger is None:
            return _emit_receipt()
        res = rc_mod.report_ledger_savings(eff_ledger, args.repo or Path("."), baseline_bytes=args.baseline_bytes)
        if not res.get("ok"):
            _emit_output(res, as_json=as_json, plain_text=f"error: {res.get('error')}")
            return 1
        _emit_output(res, as_json=as_json, plain_text=f"Prompt Savings Report: saved={res['bytes_saved']} B (~{res['est_tokens_saved_per_turn']} tokens/turn, ~{res['est_tokens_saved_100_turns']} / 100 turns; method={res['estimate_method']})")
        return 0
    eff_no_net, unattended_opt = _sandbox_mode_opts(args)
    res = rc_mod.gate_ledger(
        args.ledger, args.repo, base_ref=args.base_ref, sandbox_no_net=eff_no_net,
        sandbox_fallback_policy=args.sandbox_fallback, unattended=unattended_opt,
        runner_adapter=_load_repo_module("heal_arbiter").resolve_sandbox_runner(args.runner),
        run_mutation=not args.skip_mutation, min_mutation_score=args.min_mutation_score, receipt_out=args.receipt_out,
    )
    _emit_output(res, as_json=as_json, plain_text=res["digest"]["markdown"])
    return 0 if res["ok"] else 1


def cmd_policy(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    if args.policy_action != "validate":
        raise ValueError(f"Unknown policy action: {args.policy_action!r}")
    res = _load_repo_module("redline_policy").validate_policy_file(args.file, cwd=os.getcwd())
    if res["ok"]:
        _emit_output(res, as_json=as_json, plain_text=f"Policy VALID: {res['path']} (schema_version={res['schema_version']}, sha256={res['sha256'][:12]}, keys={','.join(res['keys'])})")
        return 0
    _emit_output(res, as_json=as_json, plain_text=f"Policy INVALID: {res['error']}\nMinimal valid policy example:\n{json.dumps(res['minimal_valid_example'], ensure_ascii=False, indent=2)}")
    return 2


def _explicit_cli_state_dir(args: argparse.Namespace) -> Optional[Path]:
    return getattr(args, "leaf_state_dir", None) or getattr(args, "sub_state_dir", None) or getattr(args, "root_state_dir", None)


def cmd_activate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    am_mod = _load_repo_module("activation_manager")
    has_legacy_shim_flag = any(
        [
            args.policy is not None,
            args.commands is not None,
            args.preset is not None,
            args.rule_ledger is not None,
            args.mode is not None,
            args.bin_dir is not None,
            args.state_file is not None,
            args.profile is not None,
            bool(args.no_profile),
            bool(args.persist_hint),
            bool(args.print_env),
            bool(args.force),
        ]
    )
    has_host_hook_flag = any([args.host is not None, args.home is not None, args.bin_path is not None])
    if not has_legacy_shim_flag or has_host_hook_flag:
        res = am_mod.activate_host_hooks(
            host=args.host or "all",
            home=args.home,
            bin_path=args.bin_path,
            state_dir=_explicit_cli_state_dir(args),
            dry_run=args.dry_run,
        )
        lines = [
            f"VesperOS Host Hooks: {'DRY-RUN' if res['dry_run'] else 'ACTIVE'} (host={res['host']})",
            f"  bin_path  : {res['bin_path']}",
        ]
        for hkey in ("claude", "cursor"):
            t = res["targets"][hkey]
            if t["selected"]:
                lines.append(f"  {hkey:<9} : {t['config_path']} ({'already active' if t['already_active'] else 'merged 0600'})")
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0

    try:
        res = am_mod.activate(
            policy_path=args.policy, commands=args.commands, preset=args.preset, rule_ledger_path=args.rule_ledger,
            mode=args.mode or "auto", bin_dir=args.bin_dir, state_file=args.state_file, profile_path=args.profile,
            no_profile=args.no_profile, persist_hint=args.persist_hint, print_env=args.print_env,
            dry_run=args.dry_run, force=args.force, guard_path=(REPO_ROOT / "03_guards" / "redline_guard.py").resolve(),
            python_bin=sys.executable, cwd=os.getcwd(),
        )
    except am_mod.PolicyValidationError as exc:
        _emit_output({"ok": False, "error": str(exc), "error_type": type(exc).__name__, **exc.details}, as_json=as_json, plain_text=f"error: {exc}")
        return 2
    if as_json:
        _emit_output(res, as_json=True)
    elif args.print_env:
        print(res["env_export"])
    else:
        lines = [
            f"VesperOS Activation: {'DRY-RUN' if res['dry_run'] else 'ACTIVE'} (mode={res['mode']})",
            f"  bin_dir    : {res['bin_dir']}", f"  state_file : {res['state_file']}",
            f"  shims      : {', '.join(sorted(res['shims'].keys()))}", f"  export     : {res['env_export']}",
            f"  Note       : {res['boundary_note']}",
        ]
        if res.get("persist_hint"):
            ph = res["persist_hint"]
            lines.extend(["", "# --- Container Entrypoint Restore Snippet ---", ph["entrypoint_restore_script"], "", "# --- Dockerfile ENV Snippet ---", ph["dockerfile_env_snippet"]])
        _emit_output(res, as_json=False, plain_text="\n".join(lines))
    return 0


def cmd_deactivate(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    am_mod = _load_repo_module("activation_manager")
    if (args.state_file is not None or args.force) and args.host is None and args.home is None:
        res = am_mod.deactivate(state_file=args.state_file, force=args.force, dry_run=args.dry_run)
        plain = f"VesperOS already inactive (state_file={res['state_file']})." if res.get("already_inactive") else f"VesperOS {'dry-run ' if res['dry_run'] else ''}deactivated: removed {len(res['removed_shims'])} shim(s), updated {len(res['updated_profiles'])} profile(s)."
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0
    res = am_mod.deactivate_host_hooks(
        host=args.host or "all",
        home=args.home,
        state_dir=_explicit_cli_state_dir(args),
        dry_run=args.dry_run,
    )
    lines = [f"VesperOS Host Hooks: {'DRY-RUN' if res['dry_run'] else 'INACTIVE'} (host={res['host']})"]
    for hkey in ("claude", "cursor"):
        t = res["targets"][hkey]
        if t["selected"]:
            lines.append(f"  {hkey:<9} : {t['config_path']} ({'already clean' if t['already_inactive'] else 'hooks removed'})")
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return 0


def cmd_uninstall(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    res = _load_repo_module("activation_manager").uninstall_vesper(
        home=args.home,
        bin_dir=args.bin_dir,
        state_dir=_explicit_cli_state_dir(args),
        purge_data=args.purge_data,
        dry_run=args.dry_run,
    )
    lines = [
        f"VesperOS Uninstall: {'DRY-RUN' if res['dry_run'] else 'UNINSTALLED'}",
        f"  removed   : {len(res['removed_paths'])} item(s)",
        f"  state_dir : {res['state_dir']} ({'preserved; pass --purge-data to remove' if res['state_data_preserved'] else 'purged'})",
    ]
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return 0


def cmd_harden(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    res = _load_repo_module("hardening_manager").harden(level=args.level, protected_files=args.protected, state_file=args.state_file, harden_state_file=args.harden_state, dry_run=args.dry_run, cwd=os.getcwd())
    lines = [f"VesperOS Harden ({'DRY-RUN' if res['dry_run'] else res['effective_level']}): {res['hardened_count']} file(s) tracked in {res['wal_path']}"]
    if res.get("degraded") and res.get("manual_hint"):
        lines.append(f"  Degraded to L1_CHMOD_ONLY; optional elevated command: {res['manual_hint']}")
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return 0 if res.get("ok") else 1


def cmd_unharden(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    res = _load_repo_module("hardening_manager").unharden(recover=args.recover, for_envelope=args.for_envelope, harden_state_file=args.harden_state, dry_run=args.dry_run, cwd=os.getcwd())
    plain = f"VesperOS already unhardened (wal={res['wal_path']})." if res.get("already_unhardened") else f"VesperOS Unharden ({'DRY-RUN' if res.get('dry_run') else 'DONE'}): restored={len(res['restored'])}, conflicts={len(res['conflicts'])}, skipped={len(res['skipped'])}"
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0 if res.get("ok") else 1


def cmd_audit(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    res = _load_repo_module("hardening_manager").run_audit(state_file=args.state_file, harden_state_file=args.harden_state, ledger_path=args.ledger, redlines_path=args.redlines, unlock_envelope=args.unlock_envelope, cwd=os.getcwd())
    lines = [f"VesperOS Audit: {res['status']} (exit={res['exit_code']}, activation={res['activation_status']})", *[f"  - {f}" for f in res["findings"]]]
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return int(res["exit_code"])


def cmd_xray(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    xray_mod = _load_repo_module("context_xray")
    res = xray_mod.run_xray(args.path, days=args.days, host=args.host, workspace_only=args.workspace_only, no_sessions=args.no_sessions, sessions_dir=args.sessions_dir, share=args.share, svg_out=args.svg, svg_aspect=args.svg_aspect, max_seconds=args.max_seconds, max_files=args.max_files)
    _emit_output(res, as_json=as_json, plain_text=xray_mod.format_terminal_receipt(res))
    return 0 if res.get("ok") else 1


def cmd_up(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    _require_strict_rust_if_requested()
    if (getattr(args, "sessions_dir", None) is not None or getattr(args, "days", None) is not None) and not bool(args.activate):
        rbin = _discover_rust_vesper_bin()
        if rbin is not None:
            spine = _load_repo_module("ledger_spine")
            sdir = spine.resolve_state_dir(_resolve_m1_state_dir(args))
            rcmd = [str(rbin), "up"]
            if args.sessions_dir is not None:
                rcmd.extend(["--sessions-dir", str(args.sessions_dir)])
            if args.days is not None:
                rcmd.extend(["--days", str(args.days)])
            if as_json:
                rcmd.append("--json")
            try:
                proc = subprocess.run(rcmd, env={**os.environ, "VESPER_STATE_DIR": str(sdir)}, capture_output=True, text=True, check=False)
            except OSError:
                proc = None
            if proc is not None and 0 <= proc.returncode < 126:
                if proc.stdout:
                    sys.stdout.write(proc.stdout)
                    sys.stdout.flush()
                if proc.stderr:
                    sys.stderr.write(proc.stderr)
                    sys.stderr.flush()
                return int(proc.returncode)
            if os.environ.get("VESPER_STRICT_RUST", "").strip() == "1":
                raise RuntimeError("[VESPER ENGINE ERROR] Strict Rust engine failed during up execution")
    spine = _load_repo_module("ledger_spine")
    res = spine.run_vesper_up(workspace=args.workspace, state_dir=_resolve_m1_state_dir(args), activate=bool(args.activate), preset=args.preset, policy_path=args.policy, mode=args.mode, bin_dir=args.bin_dir, state_file=args.state_file, profile_path=args.profile, no_profile=bool(args.no_profile), force=bool(args.force), guard_path=(REPO_ROOT / "03_guards" / "redline_guard.py").resolve())
    _emit_output(res, as_json=as_json, plain_text=spine.format_up_report(res))
    return 0 if res.get("ok") else 1


def cmd_down(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    res = _load_repo_module("ledger_spine").run_vesper_down(state_dir=_resolve_m1_state_dir(args), state_file=args.state_file, force=bool(args.force), dry_run=bool(args.dry_run))
    plain = f"VesperOS already inactive (state_file={res['state_file']})." if res.get("already_inactive") else f"VesperOS Down ({'DRY-RUN' if res['dry_run'] else 'CLEAN'}): removed {len(res['removed_shims'])} shim(s), updated {len(res['updated_profiles'])} profile(s)."
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0


def cmd_ui(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    raw_sd = getattr(args, "leaf_state_dir", None) or getattr(args, "sub_state_dir", None) or getattr(args, "root_state_dir", None)
    res = _load_repo_module("cockpit_server").run_cockpit_ui(
        port=args.port, no_open=bool(args.no_open), idle_timeout=args.idle_timeout,
        export_html=args.export_html, workspace=args.workspace, state_dir=raw_sd, as_json=as_json,
    )
    plain = f"VesperOS Cockpit HTML exported: {res['export_path']} ({res['bytes']} B)" if res.get("mode") == "export_html" else f"VesperOS Cockpit stopped ({res['shutdown_reason']}) on 127.0.0.1:{res['port']}."
    _emit_output(res, as_json=as_json, plain_text=plain)
    return 0


def _require_strict_rust_if_requested() -> None:
    if os.environ.get("VESPER_STRICT_RUST", "").strip() == "1":
        eng = _probe_rust_engine()
        if not eng["available"]:
            raise RuntimeError(f"[VESPER ENGINE ERROR] Strict Rust engine requested (VESPER_STRICT_RUST=1) but Rust binary is {eng['status']}: {eng.get('detail') or 'unavailable'}")


def cmd_exec(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    _require_strict_rust_if_requested()
    cmd_tokens = list(args.command or [])
    if cmd_tokens and cmd_tokens[0] == "--":
        cmd_tokens = cmd_tokens[1:]
    if not cmd_tokens:
        raise ValueError("vesper exec requires a command after '--' (e.g. vesper exec -- pytest -q)")
    want_json = bool(as_json or getattr(args, "json_meta", False))
    res = _load_repo_module("output_pager").exec_with_paging(cmd_tokens, threshold_bytes=args.threshold_bytes, threshold_lines=args.threshold_lines, state_dir=_resolve_m1_state_dir(args), allow_retry=bool(args.allow_retry), force_fold=bool(args.force_fold), emit_to_stdio=not want_json)
    if want_json:
        meta = {k: v for k, v in res.items() if k not in ("stdout_bytes", "stderr_bytes")}
        if res.get("stdout_bytes") is not None:
            meta["stdout_bytes_len"] = len(res["stdout_bytes"])
        if res.get("stderr_bytes") is not None:
            meta["stderr_bytes_len"] = len(res["stderr_bytes"])
        _emit_output(meta, as_json=True)
    return int(res.get("exit_code", 1))


def cmd_page(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    _require_strict_rust_if_requested()
    res = _load_repo_module("output_pager").read_page(args.page_id, lines=args.lines, grep=args.grep, raw=bool(args.raw), verify=bool(getattr(args, "verify", False)), max_bytes=args.max_bytes, state_dir=_resolve_m1_state_dir(args))
    raw_bytes, raw_trunc = res.pop("content_bytes", None), res.pop("raw_bytes_truncated", False)
    if as_json:
        _emit_output(res, as_json=True)
    elif raw_bytes is not None:
        sys.stdout.buffer.write(raw_bytes)
        if raw_trunc:
            sys.stdout.buffer.write(f"\n[VESPER PAGE TRUNCATED] Showing first {len(raw_bytes)} of {res['raw_bytes']} bytes.\n".encode("ascii"))
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(str(res.get("content") or ""))
        sys.stdout.flush()
    return 0


def cmd_tx(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    _require_strict_rust_if_requested()
    spine = _load_repo_module("ledger_spine")
    try:
        sdir = spine.resolve_state_dir(_resolve_m1_state_dir(args))
        for path in (sdir, *sdir.parents):
            try:
                mode = path.stat().st_mode
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(mode):
                raise NotADirectoryError(f"State path is not a directory: {path}")
            break
    except (OSError, ValueError) as exc:
        message = str(exc)
        _emit_output({"ok": False, "error": message, "error_type": "ArgumentError"},
                     as_json=as_json, plain_text=f"error: {message}")
        return 2
    act = args.tx_action

    cmd_tokens: List[str] = []
    if act == "run":
        cmd_tokens = list(args.command or [])
        if cmd_tokens and cmd_tokens[0] == "--":
            cmd_tokens = cmd_tokens[1:]
        if not cmd_tokens:
            raise ValueError("vesper tx run requires a command after '--' (e.g. vesper tx run -- pytest -q)")

    if os.environ.get("VESPER_DELEGATED_FROM_RUST", "").strip() != "1":
        rbin = _discover_rust_vesper_bin()
        if rbin is not None:
            rcmd: List[str] = [str(rbin), "--state-dir", str(sdir), "tx"]
            if as_json:
                rcmd.append("--json")
            if act == "run":
                rcmd.extend([
                    "run", "--tier", str(args.tier),
                    "--max-deletes", str(args.max_deletes),
                    "--threshold-bytes", str(args.threshold_bytes),
                    "--threshold-lines", str(args.threshold_lines),
                ])
                if args.workspace is not None:
                    rcmd.extend(["--workspace", str(args.workspace)])
                for dep in args.depends_on or ():
                    rcmd.extend(["--depends-on", str(dep)])
                if args.force_fold:
                    rcmd.append("--force-fold")
                if args.tx_id:
                    rcmd.extend(["--tx-id", str(args.tx_id)])
                rcmd.extend(["--", *cmd_tokens])
            elif act == "undo":
                rcmd.extend(["undo", str(args.tx_id)])
                if args.workspace is not None:
                    rcmd.extend(["--workspace", str(args.workspace)])
                if args.dry_run:
                    rcmd.append("--dry-run")
                if args.verify_cmd is not None:
                    rcmd.extend(["--verify-cmd", str(args.verify_cmd)])
                if args.force:
                    rcmd.append("--force")
            elif act == "read":
                rcmd.extend(["read", str(args.tx_id)])
                if args.lines is not None:
                    rcmd.extend(["--lines", str(args.lines)])
                if args.grep is not None:
                    rcmd.extend(["--grep", str(args.grep)])
                if args.max_bytes:
                    rcmd.extend(["--max-bytes", str(args.max_bytes)])
                if args.verify:
                    rcmd.append("--verify")
            else:
                rcmd.extend(["status", "--limit", str(args.limit)])
                if args.workspace is not None:
                    rcmd.extend(["--workspace", str(args.workspace)])
            try:
                proc = subprocess.run(rcmd, check=False)
                return (128 + abs(proc.returncode)) if proc.returncode < 0 else int(proc.returncode)
            except OSError:
                if os.environ.get("VESPER_STRICT_RUST", "").strip() == "1":
                    raise RuntimeError("[VESPER ENGINE ERROR] Strict Rust engine failed during tx execution")

    vtx_mod = _load_repo_module("vtx_portable")
    if act == "run":
        _, rc = vtx_mod.run_tx(
            cmd_tokens, tier=args.tier, workspace=args.workspace, state_dir=sdir,
            max_deletes=args.max_deletes, depends_on=args.depends_on,
            threshold_bytes=args.threshold_bytes, threshold_lines=args.threshold_lines,
            force_fold=bool(args.force_fold), tx_id=args.tx_id, as_json=as_json,
        )
        return int(rc)
    if act == "undo":
        _, rc = vtx_mod.undo_tx(
            args.tx_id, state_dir=sdir, workspace=args.workspace, dry_run=bool(args.dry_run),
            verify_cmd=args.verify_cmd, force=bool(args.force), as_json=as_json,
        )
        return int(rc)
    if act == "read":
        _, rc = vtx_mod.read_tx(
            args.tx_id, state_dir=sdir, lines=args.lines, grep=args.grep,
            max_bytes=args.max_bytes, verify=bool(args.verify), as_json=as_json,
        )
        return int(rc)
    _, rc = vtx_mod.status_tx(state_dir=sdir, workspace=args.workspace, limit=args.limit, as_json=as_json)
    return int(rc)


def _probe_single_rust_candidate(cand: Path, *, allow_symlink: bool = False) -> Tuple[Optional[Path], Optional[str], Optional[str]]:
    if not allow_symlink and cand.is_symlink():
        return None, None, f"refusing symlink VESPER_RUST_BIN: {_scrub_card_path(str(cand))}"
    if not cand.exists() or not cand.is_file():
        return None, None, f"missing Rust binary: {_scrub_card_path(str(cand))}"
    if not os.access(str(cand), os.X_OK):
        return None, None, f"non-executable Rust binary: {_scrub_card_path(str(cand))}"
    resolved = cand.resolve()
    try:
        proc = subprocess.run([str(resolved), "--version"], capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, None, f"failed to execute Rust binary ({type(exc).__name__})"
    out = (proc.stdout or "").strip()
    if proc.returncode != 0 or not out.startswith("vesper "):
        return None, None, f"unusable Rust binary (--version rc={proc.returncode})"
    parts = out.split()
    ver = parts[1] if len(parts) >= 2 else __version__
    return resolved, ver, None


def _probe_rust_engine() -> Dict[str, Any]:
    env_bin = os.environ.get("VESPER_RUST_BIN", "").strip()
    if env_bin:
        if env_bin.lower() in ("0", "none", "disable", "disabled"):
            return {"available": False, "status": "disabled", "version": None, "binary": None, "scrubbed_binary": None, "explicit": True, "detail": "disabled via VESPER_RUST_BIN"}
        rpath, rver, rerr = _probe_single_rust_candidate(Path(env_bin).expanduser(), allow_symlink=True)
        if rpath is not None:
            return {"available": True, "status": "available", "version": rver, "binary": rpath, "scrubbed_binary": _scrub_card_path(str(rpath)), "explicit": True, "detail": None}
        return {"available": False, "status": "degraded", "version": None, "binary": None, "scrubbed_binary": _scrub_card_path(env_bin), "explicit": True, "detail": rerr}

    repo_cand = _workspace_root() / "target" / "release" / "vesper"
    if repo_cand.is_file() and not repo_cand.is_symlink():
        rpath, rver, rerr = _probe_single_rust_candidate(repo_cand, allow_symlink=False)
        if rpath is not None:
            return {"available": True, "status": "available", "version": rver, "binary": rpath, "scrubbed_binary": _scrub_card_path(str(rpath)), "explicit": False, "detail": None}
        return {"available": False, "status": "degraded", "version": None, "binary": None, "scrubbed_binary": _scrub_card_path(str(repo_cand)), "explicit": False, "detail": rerr}

    which_vr = shutil.which("vesper-rust")
    if which_vr:
        rpath, rver, rerr = _probe_single_rust_candidate(Path(which_vr), allow_symlink=True)
        if rpath is not None:
            return {"available": True, "status": "available", "version": rver, "binary": rpath, "scrubbed_binary": _scrub_card_path(str(rpath)), "explicit": False, "detail": None}
        return {"available": False, "status": "degraded", "version": None, "binary": None, "scrubbed_binary": _scrub_card_path(which_vr), "explicit": False, "detail": rerr}

    return {"available": False, "status": "not_found", "version": None, "binary": None, "scrubbed_binary": None, "explicit": False, "detail": None}


def _discover_rust_vesper_bin() -> Optional[Path]:
    _require_strict_rust_if_requested()
    eng = _probe_rust_engine()
    if not eng["available"] or eng["binary"] is None:
        return None
    if not eng.get("explicit") and eng.get("version") != __version__:
        if os.environ.get("VESPER_STRICT_RUST", "").strip() == "1":
            raise RuntimeError(f"[VESPER ENGINE ERROR] Strict Rust engine version skew: rust={eng.get('version')} vs python={__version__}")
        return None
    return eng["binary"]


def _scrub_card_path(raw: str) -> str:
    out = str(raw)
    for prefix, rep in (("/Users/", "/Users/<user>"), ("/Volumes/", "/Volumes/<vol>"), ("/home/", "/home/<user>")):
        out = re.sub(re.escape(prefix) + r"[^/\'\":;,)]+", rep, out)
    return out


def _xml_esc_ascii(text: str) -> str:
    table = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"}
    return "".join(table.get(ch, ch if (32 <= ord(ch) < 127) else "?") for ch in str(text))


def _net_saved_breakdown_py(uncached: int, cached: int, recall: int, penalty: int) -> Dict[str, int]:
    gross = int(uncached) + int(cached)
    wt = 10 * int(uncached) + int(cached)
    sign = 1 if wt > 0 else (-1 if wt < 0 else 0)
    adjusted = int((abs(wt) + 5) // 10) * sign
    net = adjusted - int(recall) - int(penalty)
    return {
        "uncached_saved_tokens": int(uncached),
        "cached_read_saved_tokens": int(cached),
        "gross_raw_saved_tokens": gross,
        "cache_adjusted_saved_tokens": adjusted,
        "recall_spent_tokens": int(recall),
        "retry_penalty_tokens": int(penalty),
        "net_honest_tokens": net,
    }


def _compute_python_card_report(sdir: Path) -> Dict[str, Any]:
    gross_raw = gross_folded = total_pages = ez_pages = enz_pages = readbacks = verified = hazards = retries = 0
    unc_tok = cac_tok = rec_tok = pen_tok = 0
    latencies_us: List[int] = []
    has_events = False

    db_p = sdir / "state.sqlite"
    if db_p.is_file() and not db_p.is_symlink():
        try:
            conn = sqlite3.connect(str(db_p))
            try:
                row = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN exit_code = 0 THEN 1 ELSE 0 END), 0), "
                    "COALESCE(SUM(CASE WHEN exit_code != 0 THEN 1 ELSE 0 END), 0), "
                    "COALESCE(SUM(raw_bytes), 0), COALESCE(SUM(folded_bytes), 0), COALESCE(SUM(readback_count), 0) FROM pages"
                ).fetchone()
                if row and int(row[0]) > 0:
                    has_events = True
                    total_pages += int(row[0])
                    ez_pages += int(row[1])
                    enz_pages += int(row[2])
                    gross_raw += int(row[3])
                    gross_folded += int(row[4])
                    readbacks += int(row[5])
                for (dg,) in conn.execute("SELECT blob_sha256 FROM pages ORDER BY created_ms DESC LIMIT 512").fetchall():
                    if isinstance(dg, str) and len(dg) == 64:
                        bp = sdir / "blobs" / "sha256" / dg[:2] / dg
                        if bp.is_file() and not bp.is_symlink() and hashlib.sha256(bp.read_bytes()).hexdigest() == dg:
                            verified += 1
                srow = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(uncached_tokens_saved), 0), COALESCE(SUM(cached_tokens_saved), 0), "
                    "COALESCE(SUM(recall_tokens_spent), 0), COALESCE(SUM(retry_penalty_tokens), 0) FROM ledger_savings"
                ).fetchone()
                if srow and int(srow[0]) > 0:
                    has_events = True
                    unc_tok += int(srow[1])
                    cac_tok += int(srow[2])
                    rec_tok += int(srow[3])
                    pen_tok += int(srow[4])
                try:
                    hazards += int(conn.execute(
                        "SELECT (SELECT COUNT(*) FROM events_index "
                        "WHERE kind LIKE 'guard.%' AND kind <> 'guard.allow') + "
                        "(SELECT COUNT(*) FROM hook_metrics WHERE decision IN ('deny', 'ask', 'block'))"
                    ).fetchone()[0])
                    retries += int(conn.execute("SELECT COUNT(*) FROM events_index WHERE kind = 'retry.circuit_breaker'").fetchone()[0])
                    for (lus,) in conn.execute("SELECT latency_us FROM hook_metrics ORDER BY ts_ms DESC LIMIT 256").fetchall():
                        if isinstance(lus, int) and lus >= 0:
                            latencies_us.append(lus)
                except sqlite3.Error:
                    pass
            finally:
                conn.close()
        except sqlite3.Error:
            pass

    ev_p = sdir / "events.jsonl"
    if ev_p.is_file() and not ev_p.is_symlink():
        ev_haz = ev_ret = 0
        for raw_ln in ev_p.read_bytes().splitlines():
            if not raw_ln.strip():
                continue
            try:
                ev = json.loads(raw_ln.decode("utf-8"))
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            has_events = True
            k = str(ev.get("kind") or "")
            if k.startswith("guard.") and k != "guard.allow":
                ev_haz += 1
            elif k == "retry.circuit_breaker":
                ev_ret += 1
            pl = ev.get("payload")
            if isinstance(pl, dict) and isinstance(pl.get("latency_us"), int) and pl["latency_us"] >= 0:
                latencies_us.append(int(pl["latency_us"]))
        hazards = max(hazards, ev_haz)
        retries = max(retries, ev_ret)

    lg_p = sdir / "ledger.jsonl"
    if lg_p.is_file() and not lg_p.is_symlink():
        for raw_ln in lg_p.read_bytes().splitlines():
            if not raw_ln.strip():
                continue
            try:
                rec = json.loads(raw_ln.decode("utf-8"))
            except ValueError:
                continue
            if not isinstance(rec, dict) or bool(rec.get("is_drill", False)):
                continue
            k = str(rec.get("kind") or "")
            if not k:
                continue
            has_events = True
            pl = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            if k == "output_fold":
                rb = int(pl.get("raw_bytes") or 0)
                fb = int(pl.get("returned_bytes") or 0)
                ec = int(pl.get("exit_code") or 0)
                pid = str(pl.get("page_id") or "")
                total_pages += 1
                if ec == 0:
                    ez_pages += 1
                else:
                    enz_pages += 1
                gross_raw += max(0, rb)
                gross_folded += max(0, fb)
                unc_tok += (max(0, rb - fb) + 2) // 4
                mp, lp = sdir / "pages" / f"{pid}.json", sdir / "pages" / f"{pid}.log"
                if pid and mp.is_file() and lp.is_file() and not mp.is_symlink() and not lp.is_symlink():
                    try:
                        mdoc = json.loads(mp.read_text(encoding="utf-8"))
                        if hashlib.sha256(lp.read_bytes()).hexdigest() == str(mdoc.get("sha256") or ""):
                            verified += 1
                    except (OSError, ValueError):
                        pass
            elif k == "page_read":
                readbacks += 1
                spent_b = int(pl.get("returned_bytes") or 0)
                if spent_b > 0:
                    rec_tok += max(1, (spent_b + 2) // 4)
            elif k == "guard_block":
                hazards += 1
            elif k == "retry_trip":
                retries += 1

    if hazards > 0 or retries > 0 or latencies_us:
        has_events = True
    savings = _net_saved_breakdown_py(unc_tok, cac_tok, rec_tok, pen_tok)
    cache_adj = savings["gross_raw_saved_tokens"] - savings["cache_adjusted_saved_tokens"]
    gross_saved_b = max(0, gross_raw - gross_folded)
    ver_clamped = min(verified, total_pages)
    cov_pct = ((2 * ver_clamped * 1000 + total_pages) // (2 * total_pages)) / 10.0 if total_pages > 0 else 0.0
    latencies_us.sort()
    med_ms = ((latencies_us[len(latencies_us) // 2] + 5) // 10) / 100.0 if latencies_us else None
    hint = (
        "No recorded events in ledger yet. Run 'vesper exec -- <cmd>' or 'vesper up' to start measuring."
        if not has_events
        else None
    )
    return {
        "version": __version__,
        "state_dir": _scrub_card_path(str(sdir)),
        "has_events": has_events,
        "gross_raw_bytes": gross_raw,
        "gross_folded_bytes": gross_folded,
        "gross_saved_bytes": gross_saved_b,
        "cache_discount_adjustment_tokens": cache_adj,
        "savings": savings,
        "lossless_recall": {
            "total_pages": total_pages,
            "verified_blobs": ver_clamped,
            "exit_zero_pages": ez_pages,
            "exit_nonzero_pages": enz_pages,
            "readback_count": readbacks,
            "coverage_pct": cov_pct,
        },
        "hazards_blocked": hazards,
        "retry_loops_broken": retries,
        "median_hook_latency_ms": med_ms,
        "empty_ledger_hint": hint,
    }


def _render_python_card_ascii(rep: Mapping[str, Any]) -> str:
    sv, lr = rep["savings"], rep["lossless_recall"]
    lat = f"{rep['median_hook_latency_ms']:.2f} ms" if rep["median_hook_latency_ms"] is not None else "N/A (0 samples)"
    cov = f"{lr['verified_blobs']}/{lr['total_pages']} CAS blobs ({lr['coverage_pct']:.1f}%, exit0={lr['exit_zero_pages']}, exit!=0={lr['exit_nonzero_pages']})"
    out = (
        "+--------------------------------------------------------------------------+\n"
        f"| VesperOS v{rep['version']:<10} // CACHE-HONEST TACTICAL SAVINGS CARD               |\n"
        "+--------------------------------------------------------------------------+\n"
        f"| Gross Folded Bytes/Tokens      : {rep['gross_saved_bytes']:>12} B / {sv['gross_raw_saved_tokens']:>10} tok         |\n"
        f"| Cache-Discount Adj (0.10x)     : {-rep['cache_discount_adjustment_tokens']:>12} tok                        |\n"
        f"| Recall Spend Deducted          : {-sv['recall_spent_tokens']:>12} tok                        |\n"
        f"| 60s Retry Penalty Deducted     : {-sv['retry_penalty_tokens']:>12} tok                        |\n"
        f"| NET HONEST TOKENS SAVED        : {sv['net_honest_tokens']:>12} tok-eq                     |\n"
        "+--------------------------------------------------------------------------+\n"
        f"| Lossless Recall Coverage       : {cov:<39} |\n"
        f"| Hazards Blocked                : {str(rep['hazards_blocked']):<39} |\n"
        f"| Retry Loops Broken (exit 125)  : {str(rep['retry_loops_broken']):<39} |\n"
        f"| Median Hook Latency            : {lat:<39} |\n"
        "+--------------------------------------------------------------------------+"
    )
    return f"{out}\n{rep['empty_ledger_hint']}" if rep.get("empty_ledger_hint") else out


def _render_python_card_svg(rep: Mapping[str, Any]) -> str:
    sv, lr = rep["savings"], rep["lossless_recall"]
    status_txt = "LEDGER ACTIVE" if rep["has_events"] else "0-EVENT BASELINE"
    scol = "#10B981" if rep["has_events"] else "#F59E0B"
    ncol = "#10B981" if sv["net_honest_tokens"] >= 0 else "#F59E0B"
    lat = f"{rep['median_hook_latency_ms']:.2f} ms" if rep["median_hook_latency_ms"] is not None else "N/A (0 samples)"
    cov = f"{lr['verified_blobs']}/{lr['total_pages']} verified ({lr['coverage_pct']:.1f}%)"
    cov_sub = f"exit 0: {lr['exit_zero_pages']} | exit != 0: {lr['exit_nonzero_pages']} | recalls: {lr['readback_count']}"
    footer = rep.get("empty_ledger_hint") or "Honest accounting: 1.0x uncached + 0.10x cache-read replay - page recall - 60s retry penalty."
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="760" height="360" viewBox="0 0 760 360" role="img" aria-label="VesperOS Tactical Savings Card">\n'
        "  <style>\n"
        "    .mono { font-family: 'JetBrains Mono', 'SF Mono', Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; }\n"
        "    .lbl { fill: #94A3B8; font-size: 12px; }\n"
        "    .val { fill: #F8FAFC; font-size: 13px; font-weight: 600; }\n"
        "    .sub { fill: #64748B; font-size: 11px; }\n"
        "  </style>\n"
        '  <rect x="0" y="0" width="760" height="360" fill="#0B0F14"/>\n'
        '  <rect x="16" y="16" width="728" height="328" rx="4" fill="#111821" stroke="#1E293B" stroke-width="1"/>\n'
        f'  <rect x="16" y="16" width="728" height="3" fill="{scol}"/>\n'
        f'  <text x="36" y="48" class="mono" fill="#E2E8F0" font-size="14" font-weight="700">VESPEROS v{_xml_esc_ascii(rep["version"])} // CACHE-HONEST TACTICAL LEDGER</text>\n'
        f'  <rect x="592" y="32" width="132" height="22" rx="2" fill="#0B0F14" stroke="{scol}" stroke-width="1"/>\n'
        f'  <text x="658" y="47" text-anchor="middle" class="mono" fill="{scol}" font-size="11" font-weight="700">{status_txt}</text>\n'
        '  <line x1="36" y1="66" x2="724" y2="66" stroke="#1E293B" stroke-width="1"/>\n'
        '  <text x="36" y="92" class="mono lbl">NET HONEST TOKENS SAVED</text>\n'
        f'  <text x="36" y="132" class="mono" fill="{ncol}" font-size="34" font-weight="700">{sv["net_honest_tokens"]} tok-eq</text>\n'
        '  <rect x="36" y="152" width="340" height="144" rx="3" fill="#0B0F14" stroke="#1E293B" stroke-width="1"/>\n'
        '  <text x="52" y="178" class="mono lbl">Gross Folded Bytes / Tokens</text>\n'
        f'  <text x="360" y="178" text-anchor="end" class="mono val">{rep["gross_saved_bytes"]} B / {sv["gross_raw_saved_tokens"]} tok</text>\n'
        '  <text x="52" y="208" class="mono lbl">Cache-Discount Adj (0.10x replay)</text>\n'
        f'  <text x="360" y="208" text-anchor="end" class="mono" fill="#F59E0B" font-size="13">-{rep["cache_discount_adjustment_tokens"]} tok</text>\n'
        '  <text x="52" y="238" class="mono lbl">Recall Spend Deducted</text>\n'
        f'  <text x="360" y="238" text-anchor="end" class="mono" fill="#F59E0B" font-size="13">-{sv["recall_spent_tokens"]} tok</text>\n'
        '  <text x="52" y="268" class="mono lbl">60s Retry Penalty Deducted</text>\n'
        f'  <text x="360" y="268" text-anchor="end" class="mono" fill="#F59E0B" font-size="13">-{sv["retry_penalty_tokens"]} tok</text>\n'
        '  <rect x="392" y="80" width="332" height="216" rx="3" fill="#0B0F14" stroke="#1E293B" stroke-width="1"/>\n'
        '  <text x="408" y="108" class="mono lbl">Lossless Recall Coverage (CAS SHA-256)</text>\n'
        f'  <text x="708" y="108" text-anchor="end" class="mono val">{_xml_esc_ascii(cov)}</text>\n'
        f'  <text x="408" y="126" class="mono sub">{_xml_esc_ascii(cov_sub)}</text>\n'
        '  <line x1="408" y1="140" x2="708" y2="140" stroke="#1E293B" stroke-width="1"/>\n'
        '  <text x="408" y="168" class="mono lbl">Hazards Blocked (G1-G8)</text>\n'
        f'  <text x="708" y="168" text-anchor="end" class="mono val">{rep["hazards_blocked"]}</text>\n'
        '  <text x="408" y="206" class="mono lbl">Retry Loops Broken (exit 125)</text>\n'
        f'  <text x="708" y="206" text-anchor="end" class="mono val">{rep["retry_loops_broken"]}</text>\n'
        '  <text x="408" y="244" class="mono lbl">Median Hook Latency</text>\n'
        f'  <text x="708" y="244" text-anchor="end" class="mono val">{_xml_esc_ascii(lat)}</text>\n'
        f'  <text x="36" y="324" class="mono sub">{_xml_esc_ascii(footer)}</text>\n'
        "</svg>\n"
    )


def cmd_card(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    spine = _load_repo_module("ledger_spine")
    sdir = spine.resolve_state_dir(_resolve_m1_state_dir(args))
    rbin = _discover_rust_vesper_bin()
    if rbin is not None:
        cmd = [str(rbin), "card"]
        if args.svg is not None:
            cmd.extend(["--svg", str(args.svg)])
        if as_json:
            cmd.append("--json")
        try:
            proc = subprocess.run(cmd, env={**os.environ, "VESPER_STATE_DIR": str(sdir)}, capture_output=True, text=True, check=False)
        except OSError:
            proc = None
        if proc is not None and 0 <= proc.returncode < 126:
            if proc.stdout:
                sys.stdout.write(proc.stdout)
                sys.stdout.flush()
            if proc.stderr:
                sys.stderr.write(proc.stderr)
                sys.stderr.flush()
            return int(proc.returncode)
        if os.environ.get("VESPER_STRICT_RUST", "").strip() == "1":
            raise RuntimeError("[VESPER ENGINE ERROR] Strict Rust engine failed during card execution")
    rep = _compute_python_card_report(sdir)
    if args.svg is not None:
        spine.atomic_write_bytes(args.svg, _render_python_card_svg(rep).encode("ascii"), mode=0o600)
    _emit_output(rep, as_json=as_json, plain_text=_render_python_card_ascii(rep))
    return 0


def cmd_search(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    spine = _load_repo_module("ledger_spine")
    sdir = spine.resolve_state_dir(_resolve_m1_state_dir(args))
    rbin = _discover_rust_vesper_bin()
    if rbin is not None:
        cmd = [str(rbin), "search", args.query, "--limit", str(args.limit)]
        if args.ref_id:
            cmd.extend(["--ref", args.ref_id])
        if as_json:
            cmd.append("--json")
        try:
            proc = subprocess.run(cmd, env={**os.environ, "VESPER_STATE_DIR": str(sdir)}, capture_output=True, text=True, check=False)
        except OSError:
            proc = None
        if proc is not None and 0 <= proc.returncode < 126:
            if proc.stdout:
                sys.stdout.write(proc.stdout)
                sys.stdout.flush()
            if proc.stderr:
                sys.stderr.write(proc.stderr)
                sys.stderr.flush()
            return int(proc.returncode)
        if os.environ.get("VESPER_STRICT_RUST", "").strip() == "1":
            raise RuntimeError("[VESPER ENGINE ERROR] Strict Rust engine failed during search execution")
    t0 = time.perf_counter()
    db_p = sdir / "state.sqlite"
    hits: List[Dict[str, Any]] = []
    q_trim = str(args.query or "").strip()
    if q_trim and args.limit > 0 and db_p.is_file() and not db_p.is_symlink():
        toks = [t for t in re.split(r"[^A-Za-z0-9_]+", q_trim) if t]
        conn = sqlite3.connect(str(db_p))
        try:
            fk = max(32, int(args.limit) * 4)
            p_ids: List[str] = []
            t_ids: List[str] = []
            if toks:
                pq = " OR ".join('"' + t.replace('"', '""') + '"' for t in toks)
                sql_p = "SELECT chunk_id FROM chunks_fts_porter WHERE chunks_fts_porter MATCH ?" + (" AND source_ref = ?" if args.ref_id else "") + " ORDER BY rank LIMIT ?"
                p_ids = [r[0] for r in conn.execute(sql_p, (pq, args.ref_id, fk) if args.ref_id else (pq, fk)).fetchall()]
            if len(q_trim) >= 3:
                tq = '"' + q_trim.replace('"', '""') + '"'
                sql_t = "SELECT chunk_id FROM chunks_fts_trigram WHERE chunks_fts_trigram MATCH ?" + (" AND source_ref = ?" if args.ref_id else "") + " ORDER BY rank LIMIT ?"
                t_ids = [r[0] for r in conn.execute(sql_t, (tq, args.ref_id, fk) if args.ref_id else (tq, fk)).fetchall()]
            fused: Dict[str, List[Any]] = {}
            for idx, cid in enumerate(p_ids, start=1):
                e = fused.setdefault(cid, [0.0, None, None])
                if e[1] is None:
                    e[1] = idx
                    e[0] += 1.0 / (60.0 + idx)
            for idx, cid in enumerate(t_ids, start=1):
                e = fused.setdefault(cid, [0.0, None, None])
                if e[2] is None:
                    e[2] = idx
                    e[0] += 1.0 / (60.0 + idx)
            for cid, (sc, pr, tr) in sorted(fused.items(), key=lambda kv: (-kv[1][0], kv[0]))[: int(args.limit)]:
                mrow = conn.execute("SELECT source_ref, line_start, line_end, body FROM chunks_meta WHERE chunk_id = ?", (cid,)).fetchone()
                if mrow:
                    snip = next((ln.strip() for ln in str(mrow[3]).splitlines() if ln.strip()), "")[:140]
                    hits.append({"chunk_id": cid, "ref_id": mrow[0], "line_start": int(mrow[1]), "line_end": int(mrow[2]), "rrf_score": sc, "porter_rank": pr, "trigram_rank": tr, "snippet": snip})
        finally:
            conn.close()
    q_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    plain = "\n".join(f"{h['ref_id']} L{h['line_start']}-L{h['line_end']} [rrf={h['rrf_score']:.4f}] {h['snippet']}" for h in hits) if hits else f'0 matches for "{q_trim}"'
    _emit_output({"ok": True, "query": q_trim, "ref": args.ref_id, "count": len(hits), "query_elapsed_ms": q_ms, "hits": hits}, as_json=as_json, plain_text=plain)
    return 0


def cmd_slim(args: argparse.Namespace, state_dir: Path, as_json: bool) -> int:
    slim_mod, sdir, act = _load_repo_module("memory_slimmer"), _resolve_m1_state_dir(args), args.slim_action
    if act == "skills":
        pager = _load_repo_module("output_pager")
        if args.apply:
            res = pager.apply_skills_slim(args.skills_dir, skill_names=args.skills, all_non_dmi=bool(args.all_non_dmi), state_dir=sdir)
            plain = f"VesperOS Slim Skills Applied: tx={res['tx_id']} | updated={res['target_count']} skill(s) (deduped={res['symlink_dedup_count']}, est_startup_saved={res['estimated_startup_bytes_saved']} B, host_support={res['host_support']})" if res.get("ok") else f"VesperOS Slim Skills Skipped ({res.get('reason')}): discovered={res.get('discovered_count', 0)}"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0 if res.get("ok") else 1
        res = pager.plan_skills_slim(args.skills_dir, skill_names=args.skills, all_non_dmi=bool(args.all_non_dmi))
        lines = [f"VesperOS Slim Skills Plan (read-only): {res['target_count']} target(s) of {res['discovered_count']} skill(s) (symlink_dedup={res['symlink_dedup_count']}, est_startup_saved={res['estimated_startup_bytes_saved']} B)", f"  Host support: {res['host_support']}", *[f"  - {t['skill_name']}: {t['path']}" for t in res["targets"]]]
        if res["diff_preview"]:
            lines.append(res["diff_preview"].rstrip("\n"))
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if act == "rules":
        pager = _load_repo_module("output_pager")
        if args.apply:
            res = pager.apply_rules_slim(args.spec, targets=args.targets, workspace=args.workspace, state_dir=sdir)
            plain = f"VesperOS Slim Rules: already in sync ({res['rule_count']} rules)." if res.get("already_in_sync") else f"VesperOS Slim Rules Applied: tx={res['tx_id']} | created={len(res['created_files'])}, updated={len(res['updated_files'])} ({res['rule_count']} rules)"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0 if res.get("ok") else 1
        res = pager.plan_rules_slim(args.spec, targets=args.targets, workspace=args.workspace)
        lines = [f"VesperOS Slim Rules Plan (read-only): project={res['project']} | rules={res['rule_count']} | created={len(res['created_files'])}, updated={len(res['updated_files'])}"]
        if res["diff_preview"]:
            lines.append(res["diff_preview"].rstrip("\n"))
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if act == "memory":
        if args.apply:
            res = slim_mod.apply_memory_slim(args.target_file, target_bytes=args.target_bytes, out_dir=args.out_dir, min_entry_bytes=args.min_entry_bytes, state_dir=sdir)
            plain = f"VesperOS Slim Applied: tx={res['tx_id']} | {res['before_bytes']} B -> {res['after_bytes']} B (saved {res['saved_bytes']} B, offloaded={res['offload_count']}, pinned_kept={res['pinned_kept_count']})" if res.get("ok") else f"VesperOS Slim Refused ({res.get('reason')}): {res['before_bytes']} B -> {res['projected_after_bytes']} B (pinned_kept={res['pinned_kept_count']}, short_or_pointer={res['short_or_pointer_kept_count']})"
            _emit_output(res, as_json=as_json, plain_text=plain)
            return 0 if res.get("ok") else 1
        res = slim_mod.plan_memory_slim(args.target_file, target_bytes=args.target_bytes, out_dir=args.out_dir, min_entry_bytes=args.min_entry_bytes)
        lines = [f"VesperOS Slim Plan (read-only): {res['before_bytes']} B -> {res['projected_after_bytes']} B (saved {res['saved_bytes']} B, offload={res['offload_count']}, pinned_kept={res['pinned_kept_count']})", *[f"  - [{i['index']}] {i['date_or_tag']} {i['label']} ({i['bytes']} B -> {i['dest_rel_path']})" for i in res["non_resident_summary"]]]
        if res["diff_preview"]:
            lines.append(res["diff_preview"].rstrip("\n"))
        _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
        return 0
    if act == "undo":
        res = slim_mod.undo_memory_slim(tx_id=args.tx, latest=args.latest, state_dir=sdir, force=args.force)
        plain = f"VesperOS Slim Undone: tx={res['tx_id']} | restored={len(res['restored_files'])}, unlinked={len(res['unlinked_files'])}" if res.get("ok") else f"VesperOS Slim Undo Refused ({res.get('reason')}): tx={res.get('tx_id')}"
        _emit_output(res, as_json=as_json, plain_text=plain)
        return 0 if res.get("ok") else 1
    res = slim_mod.slim_status(state_dir=sdir)
    lines = [f"VesperOS Slim Status: {res['transaction_count']} transactions | latest_applied={res['latest_applied_tx']} | active_saved={res['active_saved_bytes']} B", *[f"  - {r['tx_id']} [{r['status']}] {r['before_bytes']} B -> {r['after_bytes']} B (saved {r['saved_bytes']} B)" for r in res["transactions"]]]
    _emit_output(res, as_json=as_json, plain_text="\n".join(lines))
    return 0


# =============================================================================
# Argument Parser Construction & Shared Flag Helpers
# =============================================================================


def _non_empty_state_dir_path(raw: str) -> Path:
    if not raw.strip():
        raise argparse.ArgumentTypeError("'--state-dir <PATH>' requires a non-empty path")
    return Path(raw)


def _attach_global_flags(parser: argparse.ArgumentParser, prefix: str) -> None:
    parser.add_argument("--state-dir", type=_non_empty_state_dir_path, default=None, dest=f"{prefix}state_dir", help="Runtime state directory for brain.db and undo_journal (defaults to $VESPER_STATE_DIR or isolated temp dir).")
    parser.add_argument("--json", action="store_true", default=False, dest=f"{prefix}as_json", help="Emit structured JSON output.")


def _add_sub(parent: Any, name: str, help_text: str, *, prefix: str = "sub_", aliases: Sequence[str] = ()) -> argparse.ArgumentParser:
    p = parent.add_parser(name, aliases=list(aliases), help=help_text)
    _attach_global_flags(p, prefix=prefix)
    return p


def _add_sandbox_flags(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument("--sandbox-no-net", action="store_true", default=False, help="Require no-network sandboxing (fail-closed if unsupported on host).")
    grp.add_argument("--allow-network", action="store_true", default=False, help="Explicitly opt out of default no-network sandboxing and allow network access.")
    parser.add_argument("--sandbox-fallback", choices=("auto", "fail-closed", "allow-unsafe"), default="auto", help="Behavior when live sandbox probe fails (auto fails closed in unattended mode).")
    parser.add_argument("--mode", choices=("auto", "interactive", "unattended"), default="auto", help="Execution supervision mode (defaults to VESPER_RUN_MODE or interactive).")
    parser.add_argument("--runner", choices=("auto", "seatbelt", "bwrap", "srt"), default="auto", help="Sandbox runner implementation (auto selects seatbelt on macOS, bwrap on Linux).")


def _add_ruminate_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--sessions-dir", type=Path, action="append", default=None, help="Explicit session log directory to scan read-only (repeatable).")
    p.add_argument("--workspace", type=Path, default=None, help="Workspace directory for default state resolution.")
    p.add_argument("--min-sessions", type=int, default=2, help="Minimum distinct sessions required to promote a candidate (default: 2).")
    p.add_argument("--max-sessions", type=int, default=50, help="Maximum newest session files to scan (default: 50).")
    p.add_argument("--out", type=Path, default=None, help="Optional output JSON path (0600, incompatible with --no-state).")
    p.add_argument("--no-state", action="store_true", default=False, help="Skip writing state artifacts and ledger events.")


def _add_ablate_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--rule-file", type=Path, default=None, help="Candidate rule file to ablate.")
    p.add_argument("--tasks-file", type=Path, default=None, help="JSON task list file for blind ablation.")
    p.add_argument("--from-ruminate", nargs="?", const="__DEFAULT__", default=None, help="Synthesize neutral replay tasks from ruminate_latest.json or an explicit ruminate JSON path.")
    p.add_argument("--pack-dir", type=Path, required=True, help="Output/input directory for blind_pack.json, answer_key.json, and execution_arms.json.")
    p.add_argument("--min-tasks", type=int, default=3, help="Minimum required ablation tasks (default: 3).")
    p.add_argument("--score", type=Path, default=None, help="Score a completed judgments JSON file against pack-dir/answer_key.json.")
    p.add_argument("--run", action="store_true", default=False, help="Execute live local model CLI ablation (requires --yes confirmation).")
    p.add_argument("--executor-model", type=str, default=None, help="Model name for generating arm responses in --run mode.")
    p.add_argument("--judge-model", type=str, default=None, help="Model name for position-swapped judging in --run mode.")
    p.add_argument("--yes", action="store_true", default=False, help="Confirm spawning live local model CLI calls in --run mode.")
    p.add_argument("--timeout-sec", type=float, default=120.0, help="Per-call wall-clock timeout in seconds (default: 120).")
    p.add_argument("--workspace", type=Path, default=None, help="Workspace directory for model discovery and default state.")
    p.add_argument("--no-state", action="store_true", default=False, help="Skip writing state artifacts and ledger events.")


def _add_principles_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--workspace", type=Path, default=None, help="Workspace directory containing PRINCIPLES.md and GOALS.md.")
    p.add_argument("--principles-file", type=Path, default=None, help="Explicit path to PRINCIPLES.md.")
    p.add_argument("--goals-file", type=Path, default=None, help="Explicit path to GOALS.md.")
    p.add_argument("--max-lines", type=int, default=100, help="Maximum allowed lines per file (default: 100).")
    p.add_argument("--max-bytes", type=int, default=6000, help="Maximum allowed UTF-8 bytes per file (default: 6000).")
    p.add_argument("--no-state", action="store_true", default=False, help="Skip writing state artifacts and ledger events.")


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
        "  6. Rules & Evolution:    vesper rules scan|compile|gate | vesper evolve ruminate|ablate|principles|init\n"
        "  7. Council & Hardening:  vesper council models|ask|review | vesper harden --level immutable | vesper undo\n\n"
        "Run 'vesper --help-all' for the complete grouped command reference."
    )
    parser = _ArgumentParser(
        prog="vesper.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="VesperOS: host-agnostic, zero-dependency context X-ray, output pager, lossless slimmer, self-evolution loop, multi-model council, and deterministic guardrails (100% Python stdlib).",
        epilog=epilog_text,
    )
    parser.add_argument("--version", action="version", version=f"vesper {__version__}")
    parser.add_argument("--help-all", action="store_true", default=False, help="Show the complete grouped reference of all VesperOS commands.")
    _attach_global_flags(parser, prefix="root_")
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_up = _add_sub(sub, "up", "Run 5s Context X-Ray + 2 live safety & output-folding drills (non-invasive by default; --activate to arm).")
    p_up.add_argument("--workspace", type=Path, default=None, help="Target workspace directory to scan (default: current directory).")
    p_up.add_argument("--sessions-dir", type=Path, default=None, help="Optional transcript directory override when delegating 7-day audit to Rust engine.")
    p_up.add_argument("--days", type=int, default=None, help="Optional trailing window in days when delegating 7-day audit to Rust engine.")
    p_up.add_argument("--activate", action="store_true", default=False, help="Arm PATH shims and shell profile after live drills pass.")
    p_up.add_argument("--preset", choices=("recommended", "writes"), default="recommended", help="Shim command preset for preview/activation (default: recommended).")
    p_up.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file.")
    p_up.add_argument("--mode", choices=("auto", "interactive", "unattended"), default="auto", help="Supervision mode (default: auto).")
    p_up.add_argument("--bin-dir", type=Path, default=None, help="Optional custom shim directory.")
    p_up.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_up.add_argument("--profile", type=Path, default=None, help="Optional custom POSIX shell profile file.")
    p_up.add_argument("--no-profile", action="store_true", default=False, help="Skip modifying any shell profile file during --activate.")
    p_up.add_argument("--force", action="store_true", default=False, help="Allow overwriting existing non-VesperOS files in --bin-dir during --activate.")

    p_down = _add_sub(sub, "down", "Cleanly deactivate VesperOS-managed shims, verified shell profile block, and up receipt.")
    p_down.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_down.add_argument("--force", action="store_true", default=False, help="Force removal of modified profile blocks or shims retaining managed marker.")
    p_down.add_argument("--dry-run", action="store_true", default=False, help="Preview deactivation without modifying disk.")

    p_exec = _add_sub(sub, "exec", "Run a command behind the process-boundary output pager and retry-loop breaker.", aliases=("run",))
    p_exec.add_argument("--threshold-bytes", type=int, default=4096, help="Minimum UTF-8 bytes before folding output (default: 4096).")
    p_exec.add_argument("--threshold-lines", type=int, default=80, help="Minimum lines before folding output (default: 80).")
    p_exec.add_argument("--allow-retry", action="store_true", default=False, help="Bypass the 3rd-run identical-failure retry breaker once.")
    p_exec.add_argument("--force-fold", action="store_true", default=False, help="Fold non-binary output regardless of size thresholds.")
    p_exec.add_argument("--json-meta", action="store_true", default=False, help="Emit structured JSON execution metadata instead of terminal text.")
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command and arguments to execute (optionally preceded by '--').")

    p_page = _add_sub(sub, "page", "Read back a SHA-256 verified lossless output page by page_id (--lines, --grep, --raw, or --verify).")
    p_page.add_argument("page_id", type=str, help="Page identifier printed by 'vesper exec' (pg-* or 64-hex SHA-256).")
    pm = p_page.add_mutually_exclusive_group()
    pm.add_argument("--lines", type=str, default=None, help="1-based inclusive line range START:END or START-END (e.g. 1:80).")
    pm.add_argument("--grep", type=str, default=None, help="Case-insensitive regex (or literal fallback) filter with line numbers.")
    pm.add_argument("--raw", action="store_true", default=False, help="Emit raw page text bounded by --max-bytes.")
    p_page.add_argument("--verify", action="store_true", default=False, help="Cryptographically verify stored page SHA-256 against ledger/metadata before output.")
    p_page.add_argument("--max-bytes", type=int, default=0, help="Maximum UTF-8 bytes to emit (0 for unbounded; default: 0).")

    p_card = _add_sub(sub, "card", "Print cache-honest tactical token savings badge or write a 0600 dark industrial SVG card.", aliases=("gain",))
    p_card.add_argument("--svg", type=Path, default=None, help="Write an atomic 0600 pure-ASCII self-contained dark industrial SVG badge to this path.")

    p_srch = _add_sub(sub, "search", "Run Dual-FTS5 (porter + trigram) Reciprocal Rank Fusion recall search across folded output pages.")
    p_srch.add_argument("query", type=str, help="Search query string.")
    p_srch.add_argument("--ref", dest="ref_id", type=str, default=None, help="Optional 64-hex SHA-256 page reference filter.")
    p_srch.add_argument("--limit", type=int, default=10, help="Maximum number of ranked chunks to return (default: 10).")

    _add_sub(sub, "status", "Report 5-layer module readiness, brain.db 6-table counts, active undo snapshots, kill_all state, and privacy_lint result.")

    p_init = _add_sub(sub, "init-db", "Idempotently initialize SQLite WAL brain.db.")
    p_init.add_argument("--db", type=Path, default=None, help="Optional custom path for brain.db.")

    p_idx = _add_sub(sub, "index-atoms", "Incrementally index a Markdown knowledge atoms directory (read-only).")
    p_idx.add_argument("--dir", type=Path, required=True, help="Root directory of Markdown knowledge atoms to scan read-only.")
    p_idx.add_argument("--db", type=Path, default=None, help="Optional custom target brain.db path.")
    p_idx.add_argument("--no-prune", action="store_true", help="Keep historical database entries that are no longer present in the target directory.")

    p_int = _add_sub(sub, "intent", "Compile an intent capsule, recall top-3 atoms (<=600 B), and render a 7-line decision card.")
    p_int.add_argument("utterance", type=str, help="Natural-language command text (supports multi-action utterances).")
    p_int.add_argument("--speak", action="store_true", help="Synthesize an offline .aiff audio briefing via /usr/bin/say (macOS).")
    p_int.add_argument("--audio-out", type=Path, default=None, help="Target output path for the .aiff audio briefing.")

    p_undo = _add_sub(sub, "undo", "10-minute instant rollback journal operations (snapshot | restore | list | expire).")
    p_undo.add_argument("--journal", type=Path, default=None, help="Optional custom undo journal directory.")
    usub = p_undo.add_subparsers(dest="undo_action", required=True)
    for act, htxt in (
        ("snapshot", "Create an instant copy-on-write snapshot of a target file."),
        ("restore", "Atomically restore a file by action_id with SHA-256 verification."),
        ("list", "List all snapshots in the undo journal."),
        ("expire", "Clean up expired snapshot clones without touching original files."),
        ("tombstone-remove", "Move an allowlisted derived file into the 30-day same-volume tombstone vault."),
        ("tombstone-restore", "Restore a tombstoned file with SHA-256 and collision protection."),
        ("tombstone-list", "List tombstoned files in the ledger."),
        ("tombstone-prune", "Prune expired tombstones strictly inside the vault."),
    ):
        up = _add_sub(usub, act, htxt, prefix="leaf_")
        up.add_argument("--journal", type=Path, default=None, dest="leaf_journal", help="Optional custom undo journal directory.")
        if act == "snapshot":
            up.add_argument("target_pos", nargs="?", default=None, help="Target file path (positional).")
            up.add_argument("--target", type=Path, default=None, help="Target file path.")
            up.add_argument("--ttl", type=float, default=600.0, help="Snapshot TTL in seconds (default: 600).")
        elif act == "restore":
            up.add_argument("action_id_pos", nargs="?", default=None, help="Snapshot action_id (positional).")
            up.add_argument("--action-id", type=str, default=None, help="Snapshot action_id.")
            up.add_argument("--force", action="store_true", help="Allow restoring an expired snapshot.")
        elif act == "tombstone-remove":
            up.add_argument("--target", type=Path, required=True, help="Target file inside ephemeral-root.")
            up.add_argument("--ephemeral-root", type=Path, action="append", required=True, help="Explicit allowlisted ephemeral root directory.")
            up.add_argument("--reason", type=str, default="ephemeral_cleanup", help="Tombstone removal reason.")
            up.add_argument("--ttl-days", type=float, default=30.0, help="Retention TTL in days (minimum 30).")
        elif act == "tombstone-restore":
            up.add_argument("--tombstone-id", type=str, required=True, help="Tombstone ID to restore.")
        elif act == "tombstone-list":
            up.add_argument("--all", action="store_true", dest="include_inactive", help="Include restored and pruned entries.")

    p_arb = _add_sub(sub, "arbitrate", "Run the 4-gate constructive self-healing isolated git worktree arbiter.", aliases=("heal",))
    p_arb.add_argument("--repo", type=Path, default=Path("."), help="Target Git repository path.")
    p_arb.add_argument("--finding", type=str, required=True, help="Path to a finding.json file or an inline JSON string.")
    p_arb.add_argument("--base-ref", type=str, default="HEAD", help="Baseline Git ref (default: HEAD).")
    _add_sandbox_flags(p_arb)
    p_arb.add_argument("--immutable-path", action="append", default=[], dest="immutable_paths", help="Repeatable repo-relative path or glob pattern that patches must not modify, delete, rename, or create.")

    p_demo = _add_sub(sub, "nightwatch-demo", "Run a synthetic end-to-end 5-layer walkthrough and generate an offline cockpit HTML page.")
    p_demo.add_argument("--out", type=Path, required=True, help="Output directory for demo artifacts.")
    p_demo.add_argument("--no-audio", action="store_true", help="Skip /usr/bin/say audio file generation.")

    p_doc = _add_sub(sub, "doctor", "Run one-shot health checks (privacy lint, FTS5, redline guard self-tests, kernel engines, adapter probes, and activation coverage).")
    p_doc.add_argument("--require-active", action="store_true", default=False, help="Fail with exit code 2 unless activation_status is ACTIVE (also enabled when VESPER_REQUIRE_ACTIVE=1).")
    p_doc.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")

    p_priv = _add_sub(sub, "privacy-lint", "Run the Day-0 zero-privacy scan gate.")
    p_priv.add_argument("--root", type=Path, default=None, help="Target directory or file to scan (default: repository root).")
    p_priv.add_argument("--blocklist-file", type=Path, action="append", default=[], help="External plaintext sensitive-term blocklist file.")
    p_priv.add_argument("--blocklist-sha256", type=str, action="append", default=[], help="External SHA-256 blocklist JSON path or inline JSON.")

    p_tri = _add_sub(sub, "triage", "G7 human-attention firewall: classify non-redline escalations and summarize sanitized audit logs.")
    p_tri.add_argument("--text", type=str, default=None, help="Escalation text to classify.")
    p_tri.add_argument("--role", type=str, default="worker", help="Caller role (default: worker; coordinator/reviewer are exempt).")
    p_tri.add_argument("--policy", type=Path, default=None, help="Optional external JSON policy file (fail-closed on malformed files).")
    p_tri.add_argument("--audit-log", type=Path, default=None, help="Optional output path for the sanitized JSONL audit log.")
    p_tri.add_argument("--audit-summary", nargs="?", const="__DEFAULT__", default=None, help="Summarize a sanitized JSONL audit log (pass a file path, or omit to read state-dir/triage_audit.jsonl).")
    p_tri.add_argument("--since-hours", type=float, default=24.0, help="Audit summary lookback window in hours (default: 24).")

    p_cmp = _add_sub(sub, "compile-rules", "Compile thin multi-client rule shells and role cards from single-source JSON, or verify 1-byte drift.")
    p_cmp.add_argument("--source", type=Path, default=None, help="Single-source JSON constitution file path.")
    p_cmp.add_argument("--sample", action="store_true", help="Use the built-in zero-privacy sample constitution.")
    p_cmp.add_argument("--out", type=Path, default=None, help="Output sandbox directory (required unless --dry-run is set).")
    p_cmp.add_argument("--dry-run", action="store_true", help="Compile and validate in memory and compute manifest without writing to disk.")
    p_cmp.add_argument("--verify", type=Path, default=None, help="Check a compiled output directory for 1-byte drift or unmanaged files.")

    p_bn = _add_sub(sub, "scan-cache-bench", "Run the SQLite WAL content-addressed incremental scan cache 1,000-file benchmark.")
    p_bn.add_argument("--files", type=int, default=1000, help="Number of synthetic corpus files (default: 1000).")
    p_bn.add_argument("--rounds", type=int, default=5, help="Number of interleaved cold/warm rounds (default: 5).")
    p_bn.add_argument("--min-speedup", type=float, default=50.0, help="Minimum required warm-scan speedup ratio (default: 50.0).")
    p_bn.add_argument("--no-content-hash", action="store_true", help="Skip SHA-256 verification (anti-false-green hashing is enabled by default).")

    p_tk = _add_sub(sub, "event-tick", "Run a single zero-LLM-idle event kernel tick (persisted to brain.db).")
    p_tk.add_argument("--db", type=Path, default=None, help="Optional custom brain.db path (default: state-dir/brain.db).")
    p_tk.add_argument("--hooks", type=Path, default=None, help="Optional read-only command sensor hooks JSON config file.")
    p_tk.add_argument("--events-json", type=str, default=None, help="Optional events JSON file path or inline JSON for deterministic injection.")
    p_tk.add_argument("--batch-window", type=float, default=0.0, help="Batch aggregation window in seconds (default: 0).")
    p_tk.add_argument("--cooldown-sec", type=float, default=0.0, help="Sensor cooldown window in seconds (default: 0).")
    p_tk.add_argument("--dedupe-window-sec", type=float, default=300.0, help="Event fingerprint deduplication window in seconds (default: 300).")
    p_tk.add_argument("--max-wake-bytes", type=int, default=500, help="Maximum UTF-8 byte size for wake payloads (default: 500).")
    p_tk.add_argument("--force-flush", action="store_true", help="Force-flush any pending aggregated batch.")
    p_tk.add_argument("--now", type=float, default=None, help="Optional deterministic Unix timestamp in seconds.")

    p_sg = _add_sub(sub, "sign-envelope", "Cryptographically sign a G6 unlock envelope offline (hmac-sha256 / ssh-ed25519).")
    p_sg.add_argument("--input", type=Path, required=True, help="Path to the draft unlock envelope JSON file.")
    p_sg.add_argument("--alg", choices=("hmac-sha256", "ssh-ed25519"), required=True, help="Cryptographic signing algorithm.")
    p_sg.add_argument("--key-id", type=str, required=True, help="Signing key identifier or SSH principal name.")
    p_sg.add_argument("--key-file", type=Path, default=None, help="Path to an Ed25519 private key or HMAC secret file (HMAC also reads VESPER_ENVELOPE_HMAC_KEY).")
    p_sg.add_argument("--nonce", type=str, default=None, help="Optional custom random nonce (auto-generates a 128-bit random string if omitted).")
    p_sg.add_argument("--output", type=Path, default=None, help="Optional output path for the signed envelope (prints JSON to stdout if omitted).")

    p_hk = _add_sub(sub, "install-hooks", "Generate or safely merge Antigravity / Claude Code / Generic red-line hook configurations.")
    p_hk.add_argument("--client", choices=("antigravity", "claude-code", "generic"), required=True, help="Target agent client format.")
    p_hk.add_argument("--output", type=Path, default=None, help="Optional output JSON path (prints to stdout if omitted; never edits user home directories automatically).")
    p_hk.add_argument("--dry-run", action="store_true", help="Print valid hook configuration JSON to stdout without writing to disk.")
    p_hk.add_argument("--mode", choices=("interactive", "unattended"), default=None, help="Optional fixed supervision mode.")
    p_hk.add_argument("--protocol", choices=("auto", "antigravity", "claude-code", "generic"), default="auto", help="Hook protocol mode (defaults to matching --client).")

    p_tm = _add_sub(sub, "emit-timer", "Generate launchd (.plist) or systemd (.service + .timer) zero-idle scheduler templates.")
    p_tm.add_argument("--target", choices=("launchd", "systemd"), required=True, help="Target host scheduler type.")
    p_tm.add_argument("--interval", type=int, default=300, help="Tick interval in seconds (must be >= 10, default: 300).")
    p_tm.add_argument("--label", type=str, default=None, help="Job label (restricted to [A-Za-z0-9._-]+).")
    p_tm.add_argument("--output", type=Path, default=None, help="Optional output path (file for launchd, directory for systemd; prints to stdout if omitted).")

    p_jit = _add_sub(sub, "jit", "JIT incremental crystallizer (observe | promote | check | deopt | run | status).")
    p_jit.add_argument("--db", type=Path, default=None, help="Optional SQLite WAL ledger path.")
    jsub = p_jit.add_subparsers(dest="jit_action", required=True)
    for jact, jhelp in (("observe", "Record a verified task execution."), ("promote", "Promote an observed task to crystallized."), ("check", "Check for a 0-token receipt reuse hit."), ("deopt", "Deopt a crystallized task."), ("run", "Execute a crystallized tool with auto-deopt."), ("status", "Inspect JIT ledger status.")):
        jp = _add_sub(jsub, jact, jhelp, prefix="leaf_")
        jp.add_argument("--db", type=Path, default=None, dest="leaf_db", help="Optional SQLite WAL ledger path.")
        jp.add_argument("--task-key", required=(jact != "status"), default=None)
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

    p_trn = _add_sub(sub, "tournament", "APFS CoW offline 2-write 2-oracle tournament arena (run | immunity-list | immunity-add).")
    tsub = p_trn.add_subparsers(dest="tournament_action", required=True)
    p_tr = _add_sub(tsub, "run", "Run a tournament from a JSON spec file.", prefix="leaf_")
    p_tr.add_argument("--spec", type=Path, required=True)
    p_tr.add_argument("--immunity-bank", type=Path, default=None)
    p_tr.add_argument("--base-dir", type=Path, default=None)
    p_tr.add_argument("--timeout", type=float, default=15.0)
    _add_sub(tsub, "immunity-list", "List seeds in an Immunity Bank JSONL.", prefix="leaf_").add_argument("--bank", type=Path, default=None)
    p_tia = _add_sub(tsub, "immunity-add", "Add a failure replay seed to an Immunity Bank JSONL.", prefix="leaf_")
    p_tia.add_argument("--bank", type=Path, default=None)
    p_tia.add_argument("--oracle-id", required=True)
    p_tia.add_argument("--summary", required=True)
    p_tia.add_argument("--test-file", type=Path, default=None)
    p_tia.add_argument("--command-json", default=None)

    p_ev = _add_sub(sub, "evolve", "Self-evolution loop & guard (ruminate | ablate | principles | init | verify-receipt | check-diff | breaker-status | breaker-record | digest).")
    esub = p_ev.add_subparsers(dest="evolve_action", required=True)
    _add_ruminate_flags(_add_sub(esub, "ruminate", "Mine paired [ASSISTANT] + [USER] friction across independent local sessions (read-only).", prefix="leaf_"))
    _add_ablate_flags(_add_sub(esub, "ablate", "Generate blind position-swapped A/B ablation packs, score judgments, or run cost-gated live ablation.", prefix="leaf_"))
    _add_principles_flags(_add_sub(esub, "principles", "Verify PRINCIPLES.md binary trade-offs and GOALS.md 4-element anti-gaming gate.", prefix="leaf_"))
    p_einit = _add_sub(esub, "init", "Write minimal valid PRINCIPLES.md and GOALS.md starter files in workspace.", prefix="leaf_")
    p_einit.add_argument("--workspace", type=Path, default=None, help="Target workspace directory.")
    p_einit.add_argument("--force", action="store_true", default=False, help="Allow overwriting existing PRINCIPLES.md / GOALS.md.")
    p_evr = _add_sub(esub, "verify-receipt", "Verify an offline multi-vendor council receipt JSON.", prefix="leaf_")
    p_evr.add_argument("--receipt", "--council-receipt", dest="receipt", type=Path, required=True)
    p_evr.add_argument("--expected-source-sha256", default=None)
    p_evr.add_argument("--diff-file", type=Path, default=None, help="Optional diff file whose SHA-256 must match the receipt.")
    p_evr.add_argument("--min-vendors", type=int, default=2)
    p_ecd = _add_sub(esub, "check-diff", "Verify touched paths against frozen hot-path locks.", prefix="leaf_")
    p_ecd.add_argument("--diff-json", type=Path, required=True)
    p_ecd.add_argument("--unlock-envelope", type=Path, default=None)
    p_ecd.add_argument("--nonce-db", type=Path, default=None)
    p_ebs = _add_sub(esub, "breaker-status", "Inspect circuit breaker status for canonical targets.", prefix="leaf_")
    p_ebs.add_argument("--db", type=Path, default=None)
    p_ebs.add_argument("--target", action="append", required=True)
    p_ebs.add_argument("--change-class", required=True)
    p_ebr = _add_sub(esub, "breaker-record", "Record a failure or success on the circuit breaker.", prefix="leaf_")
    p_ebr.add_argument("--db", type=Path, default=None)
    p_ebr.add_argument("--target", action="append", required=True)
    p_ebr.add_argument("--change-class", required=True)
    p_ebr.add_argument("--outcome", choices=("failure", "success"), required=True)
    p_ebr.add_argument("--reason", default="cli_recorded")
    p_ebr.add_argument("--cooldown", type=float, default=3600.0)
    p_edg = _add_sub(esub, "digest", "Generate a 1-card 3-line morning digest (default HOLD).", prefix="leaf_")
    p_edg.add_argument("--input", type=Path, default=None)
    for dflag, dtype in (("--crystallized", int), ("--wins", int), ("--tokens-saved", int), ("--seconds-saved", float), ("--silenced", int), ("--circuit-broken", int)):
        p_edg.add_argument(dflag, type=dtype, default=dtype(0))

    # Top-level Poteto aliases
    _add_ruminate_flags(_add_sub(sub, "ruminate", "Alias for 'vesper evolve ruminate': mine cross-session paired friction candidates."))
    _add_ablate_flags(_add_sub(sub, "ablate", "Alias for 'vesper evolve ablate': blind position-swapped A/B rule ablation."))
    _add_principles_flags(_add_sub(sub, "principles", "Alias for 'vesper evolve principles': verify PRINCIPLES.md and GOALS.md gates."))

    # Zero-key anti-recursion multi-model council
    p_cn = _add_sub(sub, "council", "Zero-key anti-recursion multi-model CLI council (models | ask | review).")
    csub = p_cn.add_subparsers(dest="council_action", required=True)
    p_cm = _add_sub(csub, "models", "Discover available local model CLIs with anti-spoofing vendor provenance.", prefix="leaf_")
    p_cm.add_argument("--workspace", type=Path, default=None, help="Target workspace directory.")
    p_cm.add_argument("--probe", action="store_true", default=False, help="Probe available CLIs with '<exe> --help' under 5s timeout.")
    p_ca = _add_sub(csub, "ask", "Run blind independent R1 prompts across local model CLIs or export an offline pack.", prefix="leaf_")
    p_ca.add_argument("--prompt-file", type=Path, required=True, help="Input prompt file path.")
    p_ca.add_argument("--models", type=str, default=None, help="Comma-separated model names to run.")
    p_ca.add_argument("--workspace", type=Path, default=None, help="Target workspace directory.")
    p_ca.add_argument("--timeout-sec", type=float, default=120.0, help="Per-model wall-clock timeout in seconds (default: 120).")
    p_ca.add_argument("--export-pack", type=Path, default=None, help="Export sanitized offline prompt bundle without spawning models.")
    p_ca.add_argument("--no-state", action="store_true", default=False, help="Skip writing state artifacts and ledger events.")
    p_cr = _add_sub(csub, "review", "Run independent adversarial code review and emit an honest heterogeneity-tiered receipt.", prefix="leaf_")
    p_cr.add_argument("--diff-file", type=Path, required=True, help="Unified diff file to review.")
    p_cr.add_argument("--spec-file", type=Path, default=None, help="Optional specification file for review context.")
    p_cr.add_argument("--author-vendor", type=str, default=None, help="Author model vendor family (e.g. anthropic, openai, google).")
    p_cr.add_argument("--reviewer-models", type=str, default=None, help="Comma-separated reviewer model names.")
    p_cr.add_argument("--require-heterogeneous", action="store_true", default=False, help="Exit 2 unless review achieves heterogeneous_verified tier.")
    p_cr.add_argument("--out-receipt", type=Path, default=None, help="Optional output path for the 0600 review receipt JSON.")
    p_cr.add_argument("--workspace", type=Path, default=None, help="Target workspace directory.")
    p_cr.add_argument("--timeout-sec", type=float, default=120.0, help="Per-reviewer wall-clock timeout in seconds (default: 120).")
    p_cr.add_argument("--export-pack", type=Path, default=None, help="Export sanitized offline review pack with diff_sha256 without spawning models.")
    p_cr.add_argument("--no-state", action="store_true", default=False, help="Skip writing state artifacts and ledger events.")

    p_sh = _add_sub(sub, "install-shims", "Generate fail-closed POSIX command shims routing PATH-resolved commands through redline_guard.py.")
    p_sh.add_argument("commands", nargs="*", help="Command name(s) to wrap (e.g. rm git curl).")
    p_sh.add_argument("--preset", choices=("recommended", "writes"), default=None, help="Wrap the recommended 13-command write preset (rm mv cp dd truncate sed tee ln install rsync patch tar unzip).")
    p_sh.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file.")
    p_sh.add_argument("--mode", choices=("auto", "interactive", "unattended"), default="auto", help="Supervision mode passed to redline_guard.py (default: auto).")
    p_sh.add_argument("--output-dir", type=Path, default=None, help="Target directory for executable shims (defaults to dry-run preview when omitted).")
    p_sh.add_argument("--dry-run", action="store_true", help="Preview generated shims without writing files to disk.")
    p_sh.add_argument("--force", action="store_true", help="Allow overwriting existing non-VesperOS files in --output-dir.")

    p_ru = _add_sub(sub, "rules", "Mechanical displacement receipt (38 runtime locks), 3-bucket prose scanner, compiler, AST mutation gate, and ledger tools.")
    p_ru.add_argument("--all", action="store_true", default=False, dest="rules_all", help="Expand all 38 factory runtime locks in the receipt.")
    p_ru.add_argument("--workspace-only", action="store_true", default=False, dest="rules_workspace_only", help="Scan workspace rule files only (skip home host files).")
    p_ru.add_argument("--svg", type=Path, default=None, dest="rules_svg", help="Write share-safe 0600 dark industrial SVG receipt card.")
    p_ru.add_argument("--diff", action="store_true", default=False, dest="rules_diff", help="Show read-only '-' preview lines with file:line -> lock_id.")
    p_ru.add_argument("--repo", "--workspace", type=Path, default=None, dest="rules_repo", help="Target workspace directory (default: current directory).")
    p_ru.add_argument("--file", type=Path, action="append", default=None, dest="rules_files", help="Explicit rule file path to scan (repeatable).")
    p_ru.add_argument("--ledger", type=Path, default=None, dest="rules_ledger", help="Optional explicit rule_ledger.json path.")
    rsub = p_ru.add_subparsers(dest="rules_action", required=False)
    p_rl = _add_sub(rsub, "list", "Print the 38-lock mechanical displacement receipt and local 3-bucket prose audit.", prefix="leaf_")
    p_rl.add_argument("--all", action="store_true", default=False, help="Expand all 38 factory runtime locks.")
    p_rl.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace rule files only.")
    p_rl.add_argument("--svg", type=Path, default=None, help="Write share-safe 0600 dark industrial SVG receipt card.")
    p_rl.add_argument("--diff", action="store_true", default=False, help="Show read-only '-' preview lines with file:line -> lock_id.")
    p_rl.add_argument("--repo", "--workspace", type=Path, default=None, help="Target workspace directory.")
    p_rl.add_argument("--file", type=Path, action="append", default=None, dest="files", help="Explicit rule file path to scan (repeatable).")
    p_rl.add_argument("--ledger", type=Path, default=None, help="Optional explicit rule_ledger.json path.")
    p_rs = _add_sub(rsub, "scan", "Run 3-bucket workspace/host prose audit, or scan an explicit Markdown prompt file.", prefix="leaf_")
    p_rs.add_argument("prompt_file", nargs="?", type=Path, default=None, help="Optional Markdown prompt file (omit to run 3-bucket workspace/host scan).")
    p_rs.add_argument("--repo", "--workspace", type=Path, default=None, help="Optional repository root for relative path reporting.")
    p_rs.add_argument("--file", type=Path, action="append", default=None, dest="files", help="Explicit rule file path to scan (repeatable).")
    p_rs.add_argument("--diff", action="store_true", default=False, help="Show read-only '-' removable preview lines.")
    p_rs.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace rule files only.")
    p_rc = _add_sub(rsub, "compile", "Compile a declarative mechanical rule_spec JSON into a stdlib validator and unittest suite.", prefix="leaf_")
    p_rc.add_argument("--spec", type=Path, required=True, help="Path to declarative rule_spec JSON file.")
    p_rc.add_argument("--rule-id", type=str, required=True, help="Unique rule identifier.")
    p_rc.add_argument("--validator-out", type=Path, required=True, help="Repo-relative output path for generated validator script.")
    p_rc.add_argument("--test-out", type=Path, required=True, help="Repo-relative output path for generated unittest suite.")
    p_rc.add_argument("--finding-out", type=Path, default=None, help="Optional repo-relative output path for generated finding.json.")
    p_rc.add_argument("--source-file", type=str, default=None, help="Optional repo-relative source prompt file path.")
    p_rc.add_argument("--line-start", type=int, default=1, help="1-based inclusive starting line in source file.")
    p_rc.add_argument("--line-end", type=int, default=1, help="1-based inclusive ending line in source file.")
    p_rc.add_argument("--title", type=str, default=None, help="Optional human-readable rule title.")
    p_rc.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_rm = _add_sub(rsub, "mutate", "Run pure-stdlib AST hollow-validator lint and single-site mutation testing.", prefix="leaf_")
    p_rm.add_argument("--validator", type=Path, required=True, help="Repo-relative path to validator script.")
    p_rm.add_argument("--test", type=Path, action="append", required=True, dest="tests", help="Repo-relative test path (repeatable).")
    p_rm.add_argument("--min-score", type=float, default=0.80, help="Minimum mutation kill score in (0, 1.0] (default: 0.80).")
    p_rm.add_argument("--timeout", type=float, default=15.0, help="Per-mutant test timeout in seconds (default: 15.0).")
    p_rm.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_rr = _add_sub(rsub, "report", "Print dual-ledger displacement receipt, or quantify shrinkage from an explicit --ledger.", prefix="leaf_")
    p_rr.add_argument("--ledger", type=Path, default=None, help="Optional path to rule_ledger.json (omit for dual-ledger displacement receipt).")
    p_rr.add_argument("--baseline-bytes", type=int, default=None, help="Optional pre-shrink prompt byte total.")
    p_rr.add_argument("--repo", "--workspace", type=Path, default=None, help="Target repository directory.")
    p_rr.add_argument("--file", type=Path, action="append", default=None, dest="files", help="Explicit rule file path to scan (repeatable).")
    p_rr.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace rule files only.")
    p_rr.add_argument("--all", action="store_true", default=False, help="Expand all 38 factory runtime locks.")
    p_rr.add_argument("--diff", action="store_true", default=False, help="Show read-only '-' removable preview lines.")
    p_rr.add_argument("--svg", type=Path, default=None, help="Write share-safe 0600 dark industrial SVG receipt card.")
    p_rv = _add_sub(rsub, "verify", "Verify rule_ledger.json schema, containment, and 1-byte source/validator drift.", prefix="leaf_")
    p_rv.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rv.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_rg = _add_sub(rsub, "gate", "Verify rule ledger, run AST mutation testing, and gate codifiable findings with mandatory immutable test_paths.", prefix="leaf_")
    p_rg.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rg.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p_rg.add_argument("--base-ref", type=str, default="HEAD", help="Git base ref for isolated arbitration (default: HEAD).")
    _add_sandbox_flags(p_rg)
    p_rg.add_argument("--skip-mutation", action="store_true", default=False, help="Skip AST mutation gate (legacy fast smoke checks only).")
    p_rg.add_argument("--min-mutation-score", type=float, default=0.80, help="Minimum AST mutation kill score in (0, 1.0] (default: 0.80).")
    p_rg.add_argument("--receipt-out", type=Path, default=None, help="Optional output path to write bound gate_receipt JSON for explicit promotion.")
    p_rh = _add_sub(rsub, "hash-slice", "Compute deterministic UTF-8 LF-normalized SHA-256 of a 1-based inclusive line range.", prefix="leaf_")
    p_rh.add_argument("--file", type=Path, required=True, help="Source document file path.")
    p_rh.add_argument("--line-start", type=int, required=True, help="1-based inclusive starting line number.")
    p_rh.add_argument("--line-end", type=int, required=True, help="1-based inclusive ending line number.")
    p_ri = _add_sub(rsub, "init-spec", "Generate a starter declarative rule_spec JSON template.", prefix="leaf_")
    p_ri.add_argument("--kind", choices=("forbid_command_pattern", "forbid_path", "forbid_regex_in_files", "max_file_bytes", "require_file_exists", "require_json_keys"), default="forbid_path", help="Declarative mechanical rule kind (default: forbid_path).")
    p_ri.add_argument("--output", type=Path, default=None, help="Optional output file path for the generated spec JSON.")
    p_ra = _add_sub(rsub, "apply", "Transactionally compile, mutation-test, register ledger, verify, and gate a declarative rule spec.", prefix="leaf_")
    p_ra.add_argument("--spec", type=Path, required=True, help="Path to declarative rule_spec JSON file.")
    p_ra.add_argument("--repo", type=Path, required=True, help="Target repository directory.")
    p_ra.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_ra.add_argument("--out-dir", type=Path, default=None, help="Optional repo-relative output directory for generated files.")
    p_ra.add_argument("--source-file", type=str, default=None, help="Explicit repo-relative source prompt file path.")
    p_ra.add_argument("--no-source", "--pure-spec", action="store_true", default=False, dest="no_source", help="Register rule in sourceless pure-spec mode (skips clause-evaporation check).")
    p_ra.add_argument("--receipt-out", type=Path, default=None, help="Optional output path to write bound gate_receipt JSON.")
    p_ra.add_argument("--dry-run", action="store_true", default=False, help="Preview planned output paths without writing files.")
    p_ra.add_argument("--min-mutation-score", type=float, default=0.80, help="Minimum AST mutation kill score in (0, 1.0] (default: 0.80).")
    p_rp = _add_sub(rsub, "promote", "Explicitly promote a gated rule from pending to verified with operator authorization.", prefix="leaf_")
    p_rp.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rp.add_argument("--rule-id", type=str, required=True, help="Rule identifier to promote.")
    p_rp.add_argument("--gate-receipt", type=Path, required=True, help="Path to bound gate_receipt JSON file.")
    p_rp.add_argument("--repo", type=Path, default=None, help="Optional repository directory for live validator verification.")
    p_rp.add_argument("--unlock-envelope", type=Path, default=None, help="Optional signed G6 unlock envelope path.")
    p_rp.add_argument("--approval-token-file", type=Path, default=None, help="Optional read-only CI approval token file bound to ir_sha256.")
    p_rd = _add_sub(rsub, "demote", "Explicitly demote a verified rule back to pending with operator authorization.", prefix="leaf_")
    p_rd.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")
    p_rd.add_argument("--rule-id", type=str, required=True, help="Rule identifier to demote.")
    p_rd.add_argument("--unlock-envelope", type=Path, default=None, help="Optional signed G6 unlock envelope path.")
    p_rd.add_argument("--approval-token-file", type=Path, default=None, help="Optional read-only CI approval token file bound to ir_sha256.")
    p_rsh = _add_sub(rsub, "show", "Inspect one rule's origin, status, canonical IR, hashes, and enforcement scope.", prefix="leaf_")
    p_rsh.add_argument("rule_id", type=str, help="Rule identifier to inspect.")
    p_rsh.add_argument("--ledger", type=Path, required=True, help="Path to rule_ledger.json.")

    p_pol = _add_sub(sub, "policy", "Validate VesperOS protected_paths.json policy files (validate).")
    _add_sub(p_pol.add_subparsers(dest="policy_action", required=True), "validate", "Strictly validate a protected_paths.json policy file against runtime rules.", prefix="leaf_").add_argument("file", type=Path, help="Path to protected_paths.json policy file.")

    p_act = _add_sub(sub, "activate", "Non-destructively install VesperOS host editor hooks (Claude Code / Cursor) or transactional PATH shims.")
    p_act.add_argument("--host", type=str, default=None, help="Target host editor for hook merge: claude, cursor, or all (default: all).")
    p_act.add_argument("--home", type=Path, default=None, help="Target home directory override (default: $VESPER_HOME_OVERRIDE or $HOME).")
    p_act.add_argument("--bin-path", type=Path, default=None, help="Explicit vesper executable path recorded in host hook commands.")
    p_act.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file (validated before any write).")
    p_act.add_argument("--commands", nargs="+", default=None, help="Command name(s) to wrap (default: rm mv cp dd).")
    p_act.add_argument("--preset", choices=("recommended", "writes"), default=None, help="Wrap the recommended 13-command write preset (rm mv cp dd truncate sed tee ln install rsync patch tar unzip).")
    p_act.add_argument("--rule-ledger", type=Path, default=None, help="Optional rule_ledger.json path pinned for G8 runtime enforcement.")
    p_act.add_argument("--mode", choices=("auto", "interactive", "unattended"), default=None, help="Supervision mode passed to redline_guard.py (default: auto).")
    p_act.add_argument("--bin-dir", type=Path, default=None, help="Target shim directory (default: $XDG_DATA_HOME/vesper/shims or ~/.local/share/vesper/shims).")
    p_act.add_argument("--state-file", type=Path, default=None, help="Activation state file path (default: $XDG_STATE_HOME/vesper/activation.json).")
    p_act.add_argument("--profile", type=Path, default=None, help="Target POSIX shell profile file (default: auto-detected .zshrc/.bashrc/.profile).")
    p_act.add_argument("--no-profile", action="store_true", default=False, help="Skip modifying any shell profile file.")
    p_act.add_argument("--persist-hint", action="store_true", default=False, help="Emit container entrypoint restore script and Dockerfile ENV PATH snippet without editing files.")
    p_act.add_argument("--print-env", action="store_true", default=False, help="Emit POSIX export statements suitable for eval.")
    p_act.add_argument("--dry-run", action="store_true", default=False, help="Preview activation plan without writing files.")
    p_act.add_argument("--force", action="store_true", default=False, help="Allow overwriting existing non-VesperOS files in --bin-dir.")

    p_de = _add_sub(sub, "deactivate", "Idempotently remove VesperOS host editor hooks (or managed PATH shims when --state-file/--force is passed).", aliases=("disable",))
    p_de.add_argument("--host", type=str, default=None, help="Target host editor for hook removal: claude, cursor, or all (default: all).")
    p_de.add_argument("--home", type=Path, default=None, help="Target home directory override (default: $VESPER_HOME_OVERRIDE or $HOME).")
    p_de.add_argument("--state-file", type=Path, default=None, help="Activation state file path (default: $XDG_STATE_HOME/vesper/activation.json).")
    p_de.add_argument("--force", action="store_true", default=False, help="Remove modified profile blocks and recorded shims that retain the managed marker.")
    p_de.add_argument("--dry-run", action="store_true", default=False, help="Preview deactivation actions without modifying disk.")

    p_un = _add_sub(sub, "uninstall", "Deactivate host hooks, remove VesperOS binaries, and preserve user state data unless --purge-data.")
    p_un.add_argument("--home", type=Path, default=None, help="Target home directory override (default: $VESPER_HOME_OVERRIDE or $HOME).")
    p_un.add_argument("--bin-dir", type=Path, default=None, help="Target binary directory (default: <home>/.local/bin).")
    p_un.add_argument("--purge-data", action="store_true", default=False, help="Explicitly remove <state_dir> (<home>/.vesper) user audit logs, CAS blobs, and VTX history.")
    p_un.add_argument("--dry-run", action="store_true", default=False, help="Preview uninstall actions without modifying disk.")

    p_ha = _add_sub(sub, "harden", "Reversibly harden static defense files with a WAL journal (chmod a-w or user-reversible immutable flags; never schg).")
    p_ha.add_argument("--level", choices=("standard", "immutable"), default="immutable", help="Hardening level: standard (chmod a-w) or immutable (auto-probe uchg/chattr +i with honest degradation).")
    p_ha.add_argument("--protected", type=Path, action="append", default=[], help="Explicit regular file path to harden in addition to static defense files (repeatable).")
    p_ha.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_ha.add_argument("--harden-state", type=Path, default=None, help="Optional custom harden_state.json WAL path.")
    p_ha.add_argument("--dry-run", action="store_true", default=False, help="Preview files to harden without modifying disk.")

    p_uh = _add_sub(sub, "unharden", "Reversibly restore hardened flags and modes in reverse order verifying file identity (works even when policy.json is corrupt).")
    p_uh.add_argument("--recover", action="store_true", default=False, help="Recover incomplete planned/applying WAL entries after interruption.")
    p_uh.add_argument("--for-envelope", type=Path, default=None, help="Restrict unharden strictly to targets granted by a signed G6 unlock envelope.")
    p_uh.add_argument("--harden-state", type=Path, default=None, help="Optional custom harden_state.json WAL path.")
    p_uh.add_argument("--dry-run", action="store_true", default=False, help="Preview unharden restoration without modifying disk.")

    p_au = _add_sub(sub, "audit", "Run a one-shot zero-daemon security audit (defense manifest SHA, shims, PATH shadow, G8 integrity, harden flags, unlock envelopes, redlines.json).")
    p_au.add_argument("--state-file", type=Path, default=None, help="Optional custom activation.json state file path.")
    p_au.add_argument("--harden-state", type=Path, default=None, help="Optional custom harden_state.json WAL path.")
    p_au.add_argument("--ledger", type=Path, default=None, help="Optional rule_ledger.json path to audit.")
    p_au.add_argument("--redlines", type=Path, default=None, help="Optional redlines.json path to audit.")
    p_au.add_argument("--unlock-envelope", type=Path, default=None, help="Optional unlock envelope path to inspect for expiration.")

    p_xr = _add_sub(sub, "xray", "Run a 10-second zero-write Context X-Ray receipt (disk static, optional local session telemetry, share-safe SVG card).")
    p_xr.add_argument("path", nargs="?", type=Path, default=Path("."), help="Target workspace directory to inspect read-only (default: current directory).")
    p_xr.add_argument("--days", type=int, default=7, help="Lookback window in days for local session telemetry logs (default: 7).")
    p_xr.add_argument("--host", choices=("auto", "claude-code", "codex", "cursor", "antigravity", "all"), default="auto", help="Host target filter (default: auto).")
    p_xr.add_argument("--workspace-only", action="store_true", default=False, help="Scan workspace files only without inspecting home directory host files.")
    p_xr.add_argument("--no-sessions", action="store_true", default=False, help="Skip scanning local JSONL session telemetry logs.")
    p_xr.add_argument("--sessions-dir", type=Path, default=None, help="Optional explicit directory containing local JSONL session logs.")
    p_xr.add_argument("--share", action="store_true", default=False, help="Anonymize output by stripping all paths, usernames, repo names, and raw text.")
    p_xr.add_argument("--svg", type=Path, default=None, help="Write a share-safe standalone dark-theme SVG receipt card to this path.")
    p_xr.add_argument("--svg-aspect", choices=("16:9", "4:5"), default="16:9", help="SVG card aspect ratio (default: 16:9).")
    p_xr.add_argument("--max-seconds", type=float, default=8.0, help="Soft time budget in seconds before returning a partial report (default: 8.0).")
    p_xr.add_argument("--max-files", type=int, default=500, help="Maximum number of files to inspect before returning a partial report (default: 500).")

    p_sl = _add_sub(sub, "slim", "Lossless memory, skill DMI, and 4-client managed-block rule slimmer with conflict-safe undo (memory | skills | rules | undo | status).")
    ssub = p_sl.add_subparsers(dest="slim_action", required=True)
    p_sm = _add_sub(ssub, "memory", "Plan or apply verbatim offloading of non-pinned entries from a Markdown memory file.", prefix="leaf_")
    p_sm.add_argument("target_file", type=Path, help="Target Markdown memory file (e.g. MEMORY.md).")
    p_sm.add_argument("--target-bytes", type=int, default=3500, help="Target resident UTF-8 byte ceiling (default: 3500).")
    p_sm.add_argument("--out-dir", type=Path, default=None, help="Archive directory inside the source directory (default: <target_dir>/memory).")
    p_sm.add_argument("--min-entry-bytes", type=int, default=140, help="Minimum entry byte size eligible for offloading (default: 140).")
    smm = p_sm.add_mutually_exclusive_group()
    smm.add_argument("--plan", action="store_true", default=False, help="Preview offload plan and diff without modifying disk (default).")
    smm.add_argument("--apply", action="store_true", default=False, help="Apply lossless offload atomically with conservation proof and journal.")
    p_sk = _add_sub(ssub, "skills", "Plan or apply disable-model-invocation: true on SKILL.md files without altering body prose.", prefix="leaf_")
    p_sk.add_argument("skills_dir", type=Path, help="Root directory containing skill subdirectories with SKILL.md files.")
    p_sk.add_argument("--skill", action="extend", nargs="+", default=[], dest="skills", help="Specific skill name(s) to mark manual-only (repeatable).")
    p_sk.add_argument("--all-non-dmi", action="store_true", default=False, help="Target all discovered skills not already marked disable-model-invocation: true.")
    skm = p_sk.add_mutually_exclusive_group()
    skm.add_argument("--plan", action="store_true", default=False, help="Preview SKILL.md frontmatter diff without modifying disk (default).")
    skm.add_argument("--apply", action="store_true", default=False, help="Apply frontmatter updates atomically with conflict-safe slim_journal undo.")
    p_sr = _add_sub(ssub, "rules", "Render single-source rules JSON into 4-client managed blocks preserving all surrounding user content.", prefix="leaf_")
    p_sr.add_argument("--spec", type=Path, required=True, help="Single-source rules JSON file path (simple rules list or constitution JSON).")
    p_sr.add_argument("--targets", type=str, default="claude,codex,cursor,gemini", help="Comma-separated targets from claude,codex,cursor,gemini (default: all 4).")
    p_sr.add_argument("--workspace", type=Path, default=None, help="Target workspace directory (default: current directory).")
    srm = p_sr.add_mutually_exclusive_group()
    srm.add_argument("--plan", action="store_true", default=False, help="Preview managed-block diff without modifying disk (default).")
    srm.add_argument("--apply", action="store_true", default=False, help="Apply managed-block updates atomically with conflict-safe slim_journal undo.")
    p_su = _add_sub(ssub, "undo", "Conflict-safely restore a previously applied slim transaction to exact pre-apply bytes.", prefix="leaf_")
    sumg = p_su.add_mutually_exclusive_group()
    sumg.add_argument("--tx", type=str, default=None, help="Specific slim transaction ID to undo.")
    sumg.add_argument("--latest", action="store_true", default=False, help="Undo the latest applied slim transaction (default when --tx is omitted).")
    p_su.add_argument("--force", action="store_true", default=False, help="Force restore even if touched files were modified after --apply.")
    _add_sub(ssub, "status", "Inspect slim journal transactions and total active saved bytes.", prefix="leaf_")

    p_ui = _add_sub(sub, "ui", "Serve the 127.0.0.1 5-lock read-only local cockpit or export a static offline HTML snapshot.")
    p_ui.add_argument("--port", type=int, default=0, help="Loopback port on 127.0.0.1 (0 picks an ephemeral port; default: 0).")
    p_ui.add_argument("--no-open", action="store_true", default=False, help="Do not launch a web browser automatically.")
    p_ui.add_argument("--idle-timeout", type=float, default=1800.0, help="Auto-shutdown timeout in seconds after last activity (default: 1800).")
    p_ui.add_argument("--export-html", type=Path, default=None, help="Export a self-contained 0600 offline HTML snapshot and exit without opening a socket.")
    p_ui.add_argument("--workspace", type=Path, default=None, help="Target workspace directory to inspect read-only (default: current directory).")

    p_tx = _add_sub(sub, "tx", "Layer 2.5 VTX speculative capability transactions (run | undo | read | status).")
    txsub = p_tx.add_subparsers(dest="tx_action", required=True)
    p_txr = _add_sub(txsub, "run", "Run a command inside a capability envelope with CoW staging, blast-radius guard, and causal folding.", prefix="leaf_")
    p_txr.add_argument("--tier", type=str, default="L1", help="Capability tier: L1 (speculative CoW write transaction, default) or L0 (zero-snapshot read-only).")
    p_txr.add_argument("--workspace", type=Path, default=None, help="Target workspace directory (default: current directory).")
    p_txr.add_argument("--max-deletes", type=int, default=25, help="Maximum deleted managed files before Blast-Radius Auto-Breaker aborts with exit 70 (default: 25).")
    p_txr.add_argument("--depends-on", action="append", default=[], help="Upstream transaction ID required to remain COMMITTED (repeatable; exits 75 if invalidated).")
    p_txr.add_argument("--threshold-bytes", type=int, default=4096, help="Minimum output bytes before causal anchor folding (default: 4096).")
    p_txr.add_argument("--threshold-lines", type=int, default=80, help="Minimum output lines before causal anchor folding (default: 80).")
    p_txr.add_argument("--force-fold", action="store_true", default=False, help="Force causal receipt folding even below byte and line thresholds.")
    p_txr.add_argument("--tx-id", type=str, default=None, help="Optional explicit transaction identifier.")
    p_txr.add_argument("command", nargs=argparse.REMAINDER, help="Command and arguments to execute (preceded by '--').")

    p_txu = _add_sub(txsub, "undo", "Revert <tx_id> with 19+1 MVCC human-edit protection, conflict diff disclosure, and --verify-cmd gate.", prefix="leaf_")
    p_txu.add_argument("tx_id", type=str, help="Transaction identifier to revert.")
    p_txu.add_argument("--workspace", type=Path, default=None, help="Optional workspace directory override.")
    p_txu.add_argument("--dry-run", action="store_true", default=False, help="Preview would_revert and would_preserve_conflicts without modifying disk.")
    p_txu.add_argument("--verify-cmd", type=str, default=None, help="Optional post-undo verification command required for deliverable_ready=true (exits 76 on failure).")
    p_txu.add_argument("--force", action="store_true", default=False, help="Force revert even when post-transaction human or sibling edits are detected.")

    p_txrd = _add_sub(txsub, "read", "Recall raw output lines from unified CAS (< 2 ms) with optional SHA-256 --verify.", prefix="leaf_")
    p_txrd.add_argument("tx_id", type=str, help="Transaction identifier (or 64-hex CAS blob SHA-256).")
    p_txrd.add_argument("--lines", type=str, default=None, help="1-based inclusive line range START:END or START-END.")
    p_txrd.add_argument("--grep", type=str, default=None, help="Case-insensitive regex (or literal fallback) line filter.")
    p_txrd.add_argument("--max-bytes", type=int, default=0, help="Maximum UTF-8 bytes to emit (0 for unbounded; default: 0).")
    p_txrd.add_argument("--verify", action="store_true", default=False, help="Cryptographically verify CAS blob and ledger/SQLite SHA-256 before output.")

    p_txs = _add_sub(txsub, "status", "List recent VTX transactions, delta counts, retained undo bytes, cap_backend, and lineage health.", prefix="leaf_")
    p_txs.add_argument("--workspace", type=Path, default=None, help="Optional workspace directory filter.")
    p_txs.add_argument("--limit", type=int, default=20, help="Maximum number of recent transactions to list (default: 20).")
    return parser


def format_help_all() -> str:
    groups = (
        "VesperOS Full Command Reference (Porcelain + Plumbing)\n"
        "======================================================\n\n"
        "1. Onboarding, Cockpit, VTX Transactions & Output Paging:\n"
        "   up, down, tx (run | undo | read | status), card (alias: gain), ui, exec (alias: run), page, search\n\n"
        "2. Context X-Ray & Lossless Slimming:\n"
        "   xray, slim (memory | skills | rules | undo | status)\n\n"
        "3. Self-Evolution Loop & Zero-Key Multi-Model Council:\n"
        "   evolve (ruminate | ablate | principles | init | verify-receipt | check-diff | breaker-status | breaker-record | digest),\n"
        "   ruminate, ablate, principles, council (models | ask | review)\n\n"
        "4. Guardrails, Activation, Hardening & Audit:\n"
        "   activate, deactivate (alias: disable), uninstall, doctor, audit, harden, unharden, install-hooks, install-shims, policy (validate), sign-envelope, privacy-lint, triage\n\n"
        "5. Prompt-to-Code Rules & Constitution Compiler:\n"
        "   rules (scan | compile | mutate | verify | gate | report | hash-slice | init-spec | apply | promote | demote | show), compile-rules\n\n"
        "6. Verification, Rollback & Local Event Kernel:\n"
        "   arbitrate (alias: heal), undo (snapshot | restore | list | expire | tombstone-*), status, init-db, index-atoms, intent, event-tick, emit-timer, scan-cache-bench, jit, tournament, nightwatch-demo\n\n"
    )
    return groups + build_parser().format_help()


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--help-all" in raw_args[: raw_args.index("--") if "--" in raw_args else None]:
        print(format_help_all())
        return 0
    parser = build_parser()
    try:
        args = parser.parse_args(raw_args)
    except _ArgumentError as exc:
        option_args = raw_args[: raw_args.index("--")] if "--" in raw_args else raw_args
        message = "Invalid X-Ray arguments in share mode" if {"xray", "--share"}.issubset(option_args) else str(exc)
        if "--json" in option_args:
            _emit_output({"ok": False, "error": message, "error_type": "ArgumentError"}, as_json=True)
            return 2
        exc.parser.print_usage(sys.stderr)
        exc.parser.exit(2, f"{exc.parser.prog}: error: {message}\n")

    as_json = bool(getattr(args, "root_as_json", False) or getattr(args, "sub_as_json", False) or getattr(args, "leaf_as_json", False))
    explicit_state_dir = getattr(args, "leaf_state_dir", None) or getattr(args, "sub_state_dir", None) or getattr(args, "root_state_dir", None)
    dispatch = {
        "up": cmd_up, "down": cmd_down, "card": cmd_card, "gain": cmd_card, "ui": cmd_ui,
        "exec": cmd_exec, "run": cmd_exec, "page": cmd_page, "search": cmd_search,
        "status": cmd_status, "init-db": cmd_init_db, "index-atoms": cmd_index_atoms, "intent": cmd_intent,
        "undo": cmd_undo, "arbitrate": cmd_arbitrate, "heal": cmd_arbitrate, "nightwatch-demo": cmd_nightwatch_demo,
        "doctor": cmd_doctor, "privacy-lint": cmd_privacy_lint, "triage": cmd_triage, "compile-rules": cmd_compile_rules,
        "scan-cache-bench": cmd_scan_cache_bench, "event-tick": cmd_event_tick, "sign-envelope": cmd_sign_envelope,
        "install-hooks": cmd_install_hooks, "emit-timer": cmd_emit_timer, "jit": cmd_jit, "tournament": cmd_tournament,
        "evolve": cmd_evolve, "ruminate": cmd_ruminate, "ablate": cmd_ablate, "principles": cmd_principles,
        "council": cmd_council, "install-shims": cmd_install_shims, "rules": cmd_rules, "policy": cmd_policy,
        "activate": cmd_activate, "deactivate": cmd_deactivate, "disable": cmd_deactivate, "uninstall": cmd_uninstall,
        "harden": cmd_harden, "unharden": cmd_unharden,
        "audit": cmd_audit, "xray": cmd_xray, "slim": cmd_slim, "tx": cmd_tx,
    }
    try:
        state_dir = _resolve_state_dir(explicit_state_dir)
        if args.subcmd in {"status", "init-db", "intent", "undo", "event-tick"} and state_dir.exists() and not state_dir.is_dir():
            raise NotADirectoryError(f"State path is not a directory: {state_dir}")
        if args.subcmd == "triage":
            parent = next(path for path in (state_dir, *state_dir.parents) if path.exists())
            if not parent.is_dir():
                raise NotADirectoryError(f"State path is not a directory: {parent}")
        return dispatch[args.subcmd](args, state_dir=state_dir, as_json=as_json)
    except Exception as exc:
        msg = "X-Ray failed in share mode" if args.subcmd == "xray" and args.share else str(exc)
        force_json = as_json or args.subcmd in _ALWAYS_JSON_SUBCMDS or (
            args.subcmd == "evolve" and getattr(args, "evolve_action", None) in _LEGACY_EVOLVE_JSON_ACTIONS
        )
        rc = int(getattr(exc, "exit_code", 1)) if isinstance(getattr(exc, "exit_code", None), int) else 1
        _emit_output({"ok": False, "error": msg, "error_type": type(exc).__name__}, as_json=force_json, plain_text=f"error: {msg}")
        return rc


if __name__ == "__main__":
    sys.exit(main())
