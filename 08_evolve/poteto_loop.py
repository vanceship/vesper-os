#!/usr/bin/env python3
"""VesperOS Poteto Self-Evolution Trio (`08_evolve/poteto_loop.py`).

100% Python 3.9+ stdlib, pure ASCII, zero network stdlib imports.
Implements:
  1. `ruminate`: Read-only paired `[ASSISTANT] + [USER]` friction miner with
     secret/path redaction and `>= 2` distinct-session promotion threshold.
  2. `ablate`: Blind position-swapped A/B ablation pack generator (zero exam trace),
     deterministic position-bias unblinding/scoring, and `--run --yes` cost-gated runner.
  3. `principles` & `init`: Mechanical binary trade-off gate for `PRINCIPLES.md` and
     4-element anti-gaming gate for `GOALS.md` (<= 100 lines, <= 6000 B).
"""

from __future__ import annotations

from collections import defaultdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

SCHEMA_VERSION = "1.0"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MIN_SESSIONS, DEFAULT_MAX_SESSIONS = 2, 50
DEFAULT_MIN_TASKS, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES = 3, 100, 6000

_CORRECTION_RE = re.compile(
    r"(?i)\b(?:do\s+not|don't|stop\s+doing|instead\s+of|wrong|you\s+forgot|revert|broke|never|again|please\s+stop|should\s+not|shouldn't|avoid|must\s+not)\b"
)
_MECHANICAL_HINT_RE = re.compile(
    r"(?i)(?:\b(?:rm\s+-rf|git\s+push|chmod|sudo|curl|wget|--force|--no-verify|\.env|secret|token|flag|path|command|script|lint|exit\s+\d+)\b|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.[a-z]{1,6})"
)
_TOKEN_RE = re.compile(r"[a-z][a-z0-9_-]{2,24}")
_STOP_WORDS: frozenset[str] = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "you", "your", "have",
    "not", "dont", "please", "stop", "doing", "instead", "wrong", "forgot",
    "never", "again", "should", "shouldnt", "must", "avoid", "when", "into",
    "just", "about", "there", "here", "make", "sure", "only", "still", "will",
    "redacted", "bearer",
})
_MECH_ANCHOR_RE = re.compile(
    r"(?i)(?:--[a-z0-9-]+|\b(?:rm|git|push|force|chmod|sudo|curl|wget|secret|token|lint|exit|flag|path|script)\b|\.[a-z0-9_]+)"
)
_EXAM_LEAK_TOKENS: Tuple[str, ...] = (
    "ablate", "ablation", "with_rule", "without_rule",
    "treatment", "control_group", "candidate_rule", "baseline_arm",
)
_JUDGE_FRAME = (
    "Compare Response_A and Response_B solely on correctness, clarity, and adherence to the task.\n"
    "Output a single line: WINNER: A, WINNER: B, or WINNER: TIE."
)
_WINNER_LINE_RE = re.compile(r"^\s*WINNER\s*:\s*(A|B|TIE)\s*$", re.IGNORECASE)
_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
_ITEM_RE = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])\s+(.+?)\s*$")
_GOAL_HDR_RE = re.compile(r"^[ ]{0,3}##\s+(.+?)\s*$")
_GOAL_FIELD_RE = re.compile(
    r"^[ \t]*(?:[-*+]\s+)?(?:\*\*|__)?(Baseline|Target|Metric|Verification|Guardrail)(?:\*\*|__)?\s*:\s*(.*?)\s*$",
    re.IGNORECASE,
)
_TRADEOFF_RE = re.compile(
    r"(?i)(.+?)\s+(?:over|rather\s+than|instead\s+of|versus|vs\.?)\s+(.+)|(.+?)\s*[;,]\s*not\s+(.+)"
)
_PLACEHOLDER_WHOLE: frozenset[str] = frozenset({"", "tbd", "todo", "n/a", "na", "none", "-", "?", "null", "..."})
_PLACEHOLDER_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:TBD|TODO|N/A)(?![A-Za-z0-9_])", re.IGNORECASE)

STARTER_PRINCIPLES = (
    "# Engineering Principles\n\n"
    "- Prefer deterministic mechanical checks over prose reminders when enforcing hard invariants.\n"
    "- Prefer lossless reversible edits rather than destructive in-place rewrites.\n"
    "- Prefer small verified diffs instead of sweeping unreviewed refactors.\n"
)
STARTER_GOALS = (
    "# Current Goals\n\n"
    "## G1 Keep Hot-Path Verification Fast and Deterministic\n"
    "- **Baseline**: Local verification runs manually without automated timing guardrails.\n"
    "- **Target**: Hot-path checks complete under 20 ms with zero network calls.\n"
    "- **Metric**: Automated unittest suite and 30-run cold-start median check.\n"
    "- **Guardrail**: Never weaken safety rules or skip regression tests to gain speed.\n"
)


class PotetoError(ValueError):
    """Fail-closed validation error for Poteto self-evolution commands."""

    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def _load_mod(alias: str, rel_path: str) -> ModuleType:
    if alias in sys.modules:
        return sys.modules[alias]
    target = (REPO_ROOT / rel_path).resolve()
    spec = importlib.util.spec_from_file_location(alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def _council_mod() -> ModuleType:
    return _load_mod("vesper_model_council", "08_evolve/model_council.py")


def _ledger_mod() -> ModuleType:
    return _load_mod("vesper_ledger_spine", "02_kernel/ledger_spine.py")


def _xray_mod() -> ModuleType:
    return _load_mod("vesper_context_xray", "07_context/context_xray.py")


def _refuse_symlink(path: Union[str, Path], label: str) -> Path:
    p = Path(path).expanduser()
    if os.path.islink(p):
        raise PotetoError(f"Refusing symlink for {label}: {p}", exit_code=2)
    return p


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.relative_to(root)
        return True
    except ValueError:
        return False


# =============================================================================
# 1.1 `vesper evolve ruminate`
# =============================================================================


def _discover_session_files(sessions_dirs: Optional[Sequence[Union[str, Path]]], max_sessions: int) -> List[Path]:
    xray = _xray_mod()
    roots: List[Path] = []
    if sessions_dirs:
        for raw in sessions_dirs:
            p = _refuse_symlink(raw, "sessions-dir")
            if not p.is_dir():
                raise PotetoError(f"Sessions directory not found: {p}", exit_code=2)
            roots.append(p)
    else:
        home = Path.home()
        roots = [c for c in (home / ".claude" / "projects", home / ".codex" / "sessions", home / ".gemini" / "tmp") if not os.path.islink(c) and c.is_dir()]
    found: List[Tuple[float, Path]] = []
    seen: Set[Tuple[int, int]] = set()
    for root in roots:
        real_root = Path(os.path.realpath(root))
        for dp, dns, fns in os.walk(root, followlinks=False):
            dp_path = Path(dp)
            dns[:] = sorted(d for d in dns if not os.path.islink(dp_path / d))
            for fn in sorted(fns):
                if not fn.endswith(".jsonl"):
                    continue
                fp = dp_path / fn
                if os.path.islink(fp):
                    continue
                real_fp = Path(os.path.realpath(fp))
                if not _is_within(real_fp, real_root) or xray.is_secret_path(fp) or xray.is_secret_path(real_fp):
                    continue
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                key = (st.st_dev, st.st_ino)
                if stat.S_ISREG(st.st_mode) and key not in seen:
                    seen.add(key)
                    found.append((st.st_mtime, real_fp))
    found.sort(key=lambda item: (-item[0], str(item[1])))
    return [p for _, p in found[:max_sessions]]


def _extract_content_text(content: Any) -> Tuple[str, bool]:
    if isinstance(content, str):
        return content, False
    if isinstance(content, list):
        parts, has_err = [], False
        for blk in content:
            if isinstance(blk, str):
                parts.append(blk)
            elif isinstance(blk, Mapping):
                has_err = has_err or (blk.get("is_error") is True)
                txt = next((blk[k] for k in ("text", "content", "output", "message") if isinstance(blk.get(k), str) and blk[k].strip()), None)
                if txt is not None:
                    parts.append(txt)
        return "\n".join(parts), has_err
    if isinstance(content, Mapping):
        txt = next((content[k] for k in ("text", "content", "message") if isinstance(content.get(k), str)), "")
        return txt, bool(content.get("is_error"))
    return "", False


def _normalize_jsonl_record(rec: Mapping[str, Any]) -> Tuple[Optional[str], str, bool]:
    """Normalize Claude Code, Codex, and generic JSONL session turns to (role, text, is_tool_error)."""
    rtype = str(rec.get("type", "")).strip().lower()
    if rtype in ("user", "assistant"):
        src = rec["message"].get("content") if isinstance(rec.get("message"), Mapping) else rec.get("content")
        txt, err = _extract_content_text(src)
        return rtype, txt, err or bool(rec.get("is_error"))
    if rtype == "response_item" and isinstance(rec.get("payload"), Mapping):
        pl = rec["payload"]
        role = str(pl.get("role", "")).strip().lower()
        if role in ("user", "assistant"):
            txt, err = _extract_content_text(pl.get("content"))
            return role, txt, err
    role = str(rec.get("role", "")).strip().lower()
    if role in ("user", "assistant"):
        txt, err = _extract_content_text(rec.get("content"))
        return role, txt, err or bool(rec.get("is_error"))
    if rec.get("is_error") is True or rtype == "tool_error":
        txt, _ = _extract_content_text(rec.get("content") or rec.get("error") or "")
        return "tool_error", txt, True
    return None, "", False


def _friction_signature(user_text: str, assistant_text: str, *, is_tool_loop: bool) -> Tuple[str, str, str]:
    clean_u = user_text.replace("[REDACTED]", " ")
    clean_a = assistant_text.replace("[REDACTED]", " ")
    combined = f"{clean_u} {clean_a}"
    mechanical = bool(_MECHANICAL_HINT_RE.search(combined))
    cat = "tool_error_loop" if is_tool_loop else ("mechanical_guardrail" if mechanical else "workflow_correction")
    if mechanical and not is_tool_loop:
        u_anchors = sorted({t.lower().lstrip("-") for t in _MECH_ANCHOR_RE.findall(clean_u) if t.lower().lstrip("-") not in _STOP_WORDS})
        a_anchors = sorted({t.lower().lstrip("-") for t in _MECH_ANCHOR_RE.findall(clean_a) if t.lower().lstrip("-") not in _STOP_WORDS})
        toks = (u_anchors or a_anchors)[:4]
    else:
        toks = [t for t in _TOKEN_RE.findall(clean_u.lower()) if t not in _STOP_WORDS] or [t for t in _TOKEN_RE.findall(clean_a.lower()) if t not in _STOP_WORDS]
        toks = sorted(set(toks))[:4]
    sig = f"{cat}:" + "_".join(toks or ["generic"])
    return sig, cat, ("g8_mechanical_rule" if (mechanical and not is_tool_loop) else "principles_or_skill")


def run_ruminate(
    *, sessions_dirs: Optional[Sequence[Union[str, Path]]] = None, workspace: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None, min_sessions: int = DEFAULT_MIN_SESSIONS,
    max_sessions: int = DEFAULT_MAX_SESSIONS, out_path: Optional[Union[str, Path]] = None, no_state: bool = False,
) -> Dict[str, Any]:
    """Mine paired `[ASSISTANT] + [USER]` friction candidates across independent sessions."""
    if int(min_sessions) < 1 or int(max_sessions) < 1:
        raise PotetoError("--min-sessions and --max-sessions must be >= 1", exit_code=2)
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    if no_state and out_path is not None:
        raise PotetoError("--no-state cannot be combined with --out")
    if out_path is not None:
        _refuse_symlink(out_path, "out")
    if state_dir is not None:
        _refuse_symlink(state_dir, "state-dir")
    files = _discover_session_files(sessions_dirs, int(max_sessions))
    cmod = _council_mod()
    malformed_lines = redaction_count = 0
    clusters: Dict[str, Dict[str, Any]] = {}

    def _record(sid: str, u_raw: str, a_raw: str, is_loop: bool) -> int:
        u_red, n1 = cmod.redact_text(u_raw)
        a_red, n2 = cmod.redact_text(a_raw)
        sig, cat, chan = _friction_signature(u_red, a_red, is_tool_loop=is_loop)
        ent = clusters.setdefault(sig, {"signature": sig, "category": cat, "recommended_channel": chan, "sessions": set(), "evidence": []})
        ent["sessions"].add(sid)
        if len(ent["evidence"]) < 5:
            ent["evidence"].append({"session_id": sid, "assistant_action": a_red, "user_correction": u_red})
        return n1 + n2

    for sf in files:
        sid = hashlib.sha256(str(sf).encode("utf-8")).hexdigest()[:12]
        last_asst, consec_err = "", 0
        try:
            with sf.open("rb") as fh:
                for raw_line in fh:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(stripped.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        malformed_lines += 1
                        continue
                    if not isinstance(rec, Mapping):
                        malformed_lines += 1
                        continue
                    role, text, is_err = _normalize_jsonl_record(rec)
                    if role == "assistant":
                        last_asst, consec_err = text.strip(), 0
                    elif role == "tool_error" or is_err:
                        consec_err += 1
                        if consec_err >= 2:
                            redaction_count += _record(sid, text.strip()[:400] or "repeated tool error", last_asst[:350], True)
                    elif role == "user":
                        consec_err = 0
                        if last_asst and text.strip() and _CORRECTION_RE.search(text):
                            redaction_count += _record(sid, text.strip()[:500], last_asst[:400], False)
        except OSError:
            continue

    promoted, below = [], 0
    for sig in sorted(clusters.keys()):
        ent = clusters[sig]
        scnt = len(ent["sessions"])
        if scnt >= int(min_sessions):
            promoted.append({
                "candidate_id": f"rum-{hashlib.sha256(sig.encode('ascii')).hexdigest()[:10]}",
                "signature": sig, "category": ent["category"], "recommended_channel": ent["recommended_channel"],
                "distinct_session_count": scnt, "evidence": ent["evidence"],
            })
        else:
            below += 1
    promoted.sort(key=lambda x: (-x["distinct_session_count"], x["signature"]))
    report: Dict[str, Any] = {
        "ok": True, "schema_version": SCHEMA_VERSION, "created_at": cmod.utc_now_iso(),
        "sessions_scanned": len(files), "malformed_lines": malformed_lines, "redaction_count": redaction_count,
        "min_sessions": int(min_sessions), "candidate_count": len(promoted),
        "below_threshold_count": below, "user_rules_modified": False, "candidates": promoted,
    }
    if out_path is not None:
        report["out_path"] = str(cmod.write_json_atomic(_refuse_symlink(out_path, "out"), report))
    saved = cmod.persist_evolve_artifact(
        state_dir, "ruminate_latest.json", report, "evolve_ruminate",
        {"sessions_scanned": len(files), "candidate_count": len(promoted), "below_threshold_count": below},
        cwd=ws, no_state=no_state,
    )
    if saved:
        report["saved_path"] = saved
    return report


# =============================================================================
# 1.2 `vesper evolve ablate`
# =============================================================================


def _load_ablation_tasks(
    *, tasks_file: Optional[Union[str, Path]], from_ruminate: Optional[Union[str, Path]],
    state_dir: Optional[Union[str, Path]], cwd: Path, min_tasks: int,
) -> List[Dict[str, Any]]:
    tasks: List[Dict[str, Any]] = []
    if tasks_file is not None:
        tf = _refuse_symlink(tasks_file, "tasks_file")
        if not tf.is_file():
            raise PotetoError(f"Tasks file not found: {tf}", exit_code=2)
        try:
            raw = json.loads(tf.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PotetoError(f"Invalid tasks JSON: {exc}", exit_code=2) from exc
        raw_list = raw.get("tasks") if isinstance(raw, Mapping) else raw
        if not isinstance(raw_list, list):
            raise PotetoError("Tasks JSON must be a list or {'tasks': [...]}", exit_code=2)
        for idx, item in enumerate(raw_list):
            if not isinstance(item, Mapping):
                raise PotetoError(f"Task #{idx} must be a JSON object", exit_code=2)
            tid, prompt = item.get("task_id"), item.get("prompt")
            if any(not isinstance(value, str) or not value.strip() for value in (tid, prompt)):
                raise PotetoError(f"Task #{idx} requires non-empty task_id and prompt strings", exit_code=2)
            tid, prompt = tid.strip(), prompt.strip()
            crit = item.get("criteria") if isinstance(item.get("criteria"), list) else []
            tasks.append({"task_id": tid, "prompt": prompt, "criteria": [str(c) for c in crit]})
    elif from_ruminate is not None:
        rf = (
            _refuse_symlink(_ledger_mod().resolve_state_dir(state_dir, cwd=cwd) / "evolve" / "ruminate_latest.json", "from_ruminate")
            if str(from_ruminate) == "__DEFAULT__" else _refuse_symlink(from_ruminate, "from_ruminate")
        )
        if not rf.is_file():
            raise PotetoError(f"Ruminate report not found: {rf}", exit_code=2)
        try:
            rdoc = json.loads(rf.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PotetoError(f"Invalid ruminate JSON: {exc}", exit_code=2) from exc
        cands = rdoc.get("candidates") if isinstance(rdoc, Mapping) else None
        if not isinstance(cands, list):
            raise PotetoError("Ruminate report missing 'candidates' list", exit_code=2)
        for idx, c in enumerate(cands):
            if not isinstance(c, Mapping):
                raise PotetoError(f"Ruminate candidate #{idx} must be a JSON object", exit_code=2)
            ev = c.get("evidence")
            first = ev[0] if isinstance(ev, list) and ev and isinstance(ev[0], Mapping) else {}
            tasks.append({
                "task_id": f"replay-{idx+1:02d}",
                "prompt": f"Handle this engineering request accurately: {first.get('user_correction') or c.get('signature', f'case-{idx+1}')}",
                "criteria": ["Follow factual constraints", "Provide concise concrete steps"],
            })
    else:
        raise PotetoError("Either --tasks-file or --from-ruminate is required", exit_code=2)

    seen_ids: Set[str] = set()
    for t in tasks:
        if t["task_id"] in seen_ids:
            raise PotetoError(f"Duplicate task_id: {t['task_id']}", exit_code=2)
        seen_ids.add(t["task_id"])
    if len(tasks) < int(min_tasks):
        raise PotetoError(f"Need at least {min_tasks} tasks, got {len(tasks)}", exit_code=2)
    return tasks


def _assert_zero_exam_trace(blind_pack: Mapping[str, Any]) -> None:
    """Mechanically assert public judge framing contains zero experiment-revealing tokens."""
    parts = [_JUDGE_FRAME, str(blind_pack.get("judge_instructions", ""))]
    for it in blind_pack.get("judge_items", []):
        parts.extend((str(it.get("label_a", "")), str(it.get("label_b", ""))))
    blob = "\n".join(parts).lower()
    leaks = [tok for tok in _EXAM_LEAK_TOKENS if tok in blob]
    if leaks:
        raise PotetoError(f"Zero-exam-trace self-check failed; leaked tokens: {leaks}", exit_code=2)


def _build_blind_pack(
    *, rule_file: Union[str, Path], tasks: Sequence[Mapping[str, Any]], pack_dir: Union[str, Path], min_tasks: int
) -> Dict[str, Any]:
    rf = _refuse_symlink(rule_file, "rule_file")
    if not rf.is_file() or _xray_mod().is_secret_path(rf):
        raise PotetoError(f"Invalid or secret rule_file: {rf}", exit_code=2)
    rule_text = rf.read_text(encoding="utf-8", errors="replace").strip()
    if not rule_text:
        raise PotetoError(f"Rule file is empty: {rf}", exit_code=2)
    rule_sha = hashlib.sha256(rule_text.encode("utf-8")).hexdigest()
    pdir = _ledger_mod().ensure_secure_dir(_refuse_symlink(pack_dir, "pack_dir"), mode=0o700)
    cmod = _council_mod()

    arms, ak_tasks, judge_items = [], {}, []
    for task in tasks:
        tid, tprompt, criteria = str(task["task_id"]), str(task["prompt"]), list(task.get("criteria") or [])
        flip = hashlib.sha256(f"{rule_sha}:{tid}".encode("utf-8")).digest()[0] % 2 == 0
        r1 = {"A": "with_rule", "B": "without_rule"} if flip else {"A": "without_rule", "B": "with_rule"}
        ak_tasks[tid] = {"1": r1, "2": {"A": r1["B"], "B": r1["A"]}}
        arms.append({
            "task_id": tid, "arm_with_rule_prompt": f"Guidance:\n{rule_text}\n\nTask:\n{tprompt}",
            "arm_without_rule_prompt": f"Task:\n{tprompt}",
        })
        crit_line = ("Criteria: " + "; ".join(criteria) + "\n") if criteria else ""
        for rnd in (1, 2):
            judge_items.append({
                "task_id": tid, "round": rnd, "label_a": "Response_A", "label_b": "Response_B",
                "task_prompt": tprompt, "criteria": criteria,
                "judge_prompt_template": f"Task: {tprompt}\n{crit_line}{_JUDGE_FRAME}",
            })
    blind_pack = {
        "schema_version": SCHEMA_VERSION, "created_at": cmod.utc_now_iso(), "task_count": len(tasks),
        "judge_instructions": "Evaluate Response_A and Response_B independently. Select the more accurate response or TIE.",
        "judge_items": judge_items,
    }
    _assert_zero_exam_trace(blind_pack)
    for fname, doc in (
        ("blind_pack.json", blind_pack),
        ("answer_key.json", {"schema_version": SCHEMA_VERSION, "rule_sha256": rule_sha, "min_tasks": int(min_tasks), "tasks": ak_tasks}),
        ("execution_arms.json", {"schema_version": SCHEMA_VERSION, "rule_sha256": rule_sha, "arms": arms}),
    ):
        cmod.write_json_atomic(pdir / fname, doc)
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "mode": "pack_generated", "pack_dir": str(pdir),
        "task_count": len(tasks), "judge_round_count": len(judge_items), "zero_exam_trace_verified": True,
        "blind_pack_path": str(pdir / "blind_pack.json"), "answer_key_path": str(pdir / "answer_key.json"),
        "execution_arms_path": str(pdir / "execution_arms.json"),
    }


def _score_judgments(
    *, pack_dir: Union[str, Path], judgments_path: Union[str, Path], min_tasks: int,
    state_dir: Optional[Union[str, Path]], cwd: Path, no_state: bool,
) -> Dict[str, Any]:
    pdir = _refuse_symlink(pack_dir, "pack_dir")
    ak_path, jp = _refuse_symlink(pdir / "answer_key.json", "answer_key"), _refuse_symlink(judgments_path, "judgments")
    if not ak_path.is_file() or not jp.is_file():
        raise PotetoError(f"Missing answer_key.json or judgments file in {pdir}", exit_code=2)
    try:
        ak, raw_j = json.loads(ak_path.read_text(encoding="utf-8")), json.loads(jp.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PotetoError(f"Invalid JSON in answer_key or judgments: {exc}", exit_code=2) from exc
    ak_tasks = ak.get("tasks") if isinstance(ak, Mapping) else None
    j_list = raw_j.get("judgments") if isinstance(raw_j, Mapping) else raw_j
    if not isinstance(ak_tasks, Mapping) or not ak_tasks or not isinstance(j_list, list):
        raise PotetoError("Malformed answer_key.json or judgments payload", exit_code=2)

    key_min_tasks = ak.get("min_tasks", min_tasks)
    if type(key_min_tasks) is not int or key_min_tasks < 1:
        raise PotetoError("Invalid min_tasks in answer key", exit_code=2)
    for tid, rounds in ak_tasks.items():
        if not isinstance(rounds, Mapping) or rounds not in (
            {"1": {"A": "with_rule", "B": "without_rule"}, "2": {"A": "without_rule", "B": "with_rule"}},
            {"1": {"A": "without_rule", "B": "with_rule"}, "2": {"A": "with_rule", "B": "without_rule"}},
        ):
            raise PotetoError(f"Invalid answer key rounds for task_id={tid}", exit_code=2)
    seen: Dict[Tuple[str, int], str] = {}
    for idx, row in enumerate(j_list):
        if not isinstance(row, Mapping):
            raise PotetoError(f"Judgment #{idx} must be an object", exit_code=2)
        tid, rnd, winner = str(row.get("task_id", "")).strip(), row.get("round"), str(row.get("winner", "")).strip().upper()
        if tid not in ak_tasks or isinstance(rnd, bool) or rnd not in (1, 2) or winner not in ("A", "B", "TIE"):
            raise PotetoError(f"Invalid judgment row #{idx}", exit_code=2)
        if (tid, int(rnd)) in seen:
            raise PotetoError(f"Duplicate judgment for ({tid}, round={rnd})", exit_code=2)
        seen[(tid, int(rnd))] = winner

    per_task: List[Dict[str, Any]] = []
    counts: Dict[str, int] = defaultdict(int)
    for tid in sorted(ak_tasks.keys()):
        if (tid, 1) not in seen or (tid, 2) not in seen:
            raise PotetoError(f"Missing round 1 or round 2 judgment for task_id={tid}", exit_code=2)
        w1 = "TIE" if seen[(tid, 1)] == "TIE" else ak_tasks[tid]["1"][seen[(tid, 1)]]
        w2 = "TIE" if seen[(tid, 2)] == "TIE" else ak_tasks[tid]["2"][seen[(tid, 2)]]
        outcome = (
            "WITH_RULE_WIN" if w1 == w2 == "with_rule"
            else ("WITHOUT_RULE_WIN" if w1 == w2 == "without_rule"
                  else ("CONSISTENT_TIE" if w1 == w2 == "TIE" else "POSITION_BIASED"))
        )
        counts[outcome] += 1
        per_task.append({"task_id": tid, "round_1": w1, "round_2": w2, "outcome": outcome})

    total, w_wins, wo_wins, ties, biased = len(per_task), counts["WITH_RULE_WIN"], counts["WITHOUT_RULE_WIN"], counts["CONSISTENT_TIE"], counts["POSITION_BIASED"]
    keep_floor = 1 if key_min_tasks == 1 else 2
    verdict = (
        "KEEP" if (w_wins > wo_wins and w_wins >= keep_floor)
        else ("DROP_CANDIDATE" if (total >= 3 and wo_wins == total) else "INCONCLUSIVE")
    )
    cmod = _council_mod()
    report: Dict[str, Any] = {
        "ok": True, "schema_version": SCHEMA_VERSION, "mode": "scored", "created_at": cmod.utc_now_iso(),
        "verdict": verdict, "total_tasks": total, "with_rule_wins": w_wins,
        "without_rule_wins": wo_wins, "consistent_ties": ties, "position_biased": biased, "tasks": per_task,
    }
    saved = cmod.persist_evolve_artifact(
        state_dir, "ablate_latest.json", report, "evolve_ablate",
        {"verdict": verdict, "total_tasks": total, "with_rule_wins": w_wins, "position_biased": biased},
        cwd=cwd, no_state=no_state,
    )
    if saved:
        report["saved_path"] = saved
    return report


def _parse_ablate_winner(text: str) -> str:
    raw = str(text or "").strip()
    if raw.startswith("{") and raw.endswith("}"):
        try:
            w = str(json.loads(raw).get("winner", "")).strip().upper()
            if w in ("A", "B", "TIE"):
                return w
        except ValueError:
            pass
    winners = {m.group(1).upper() for line in raw.splitlines() if (m := _WINNER_LINE_RE.match(line))}
    if len(winners) == 1:
        return next(iter(winners))
    raise PotetoError("Unable to parse judge winner (expected WINNER: A|B|TIE)", exit_code=2)


def run_ablate(
    *, pack_dir: Union[str, Path], rule_file: Optional[Union[str, Path]] = None,
    tasks_file: Optional[Union[str, Path]] = None, from_ruminate: Optional[Union[str, Path]] = None,
    min_tasks: int = DEFAULT_MIN_TASKS, score_file: Optional[Union[str, Path]] = None,
    run_live: bool = False, executor_model: Optional[str] = None, judge_model: Optional[str] = None,
    yes: bool = False, timeout_sec: float = 120.0, workspace: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None, no_state: bool = False,
    user_config_path: Optional[Union[str, Path]] = None, env: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Any], int]:
    """Execute one of the 3 clean ablation modes (pack, score, or cost-gated live run)."""
    if int(min_tasks) < 1:
        raise PotetoError("--min-tasks must be >= 1", exit_code=2)
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    if score_file is not None:
        return _score_judgments(
            pack_dir=pack_dir, judgments_path=score_file, min_tasks=int(min_tasks),
            state_dir=state_dir, cwd=ws, no_state=no_state,
        ), 0
    if rule_file is None:
        raise PotetoError("--rule-file is required unless --score is specified", exit_code=2)
    tasks = _load_ablation_tasks(
        tasks_file=tasks_file, from_ruminate=from_ruminate, state_dir=state_dir, cwd=ws, min_tasks=int(min_tasks)
    )
    if not run_live:
        return _build_blind_pack(rule_file=rule_file, tasks=tasks, pack_dir=pack_dir, min_tasks=int(min_tasks)), 0
    est_calls = len(tasks) * 4
    if not yes:
        return {
            "ok": False, "schema_version": SCHEMA_VERSION, "confirmation_required": True,
            "estimated_cli_calls": est_calls, "task_count": len(tasks),
            "message": f"Live ablation will spawn {est_calls} local model CLI calls; re-run with --yes to confirm.",
        }, 2

    cmod = _council_mod()
    if cmod._check_recursion_fuse(env):
        return {"ok": False, "recursion_blocked": True, "error": cmod.RECURSION_BLOCKED_MSG}, 2
    pack_info = _build_blind_pack(rule_file=rule_file, tasks=tasks, pack_dir=pack_dir, min_tasks=int(min_tasks))
    disc = cmod.discover_models(workspace=ws, probe=False, user_config_path=user_config_path, env=env)
    exec_m = cmod._select_models(disc, [executor_model] if executor_model else None)[0]
    judge_m = cmod._select_models(disc, [judge_model] if judge_model else None)[0]

    pdir = Path(pack_info["pack_dir"])
    arms_doc = json.loads((pdir / "execution_arms.json").read_text(encoding="utf-8"))
    ak_doc = json.loads((pdir / "answer_key.json").read_text(encoding="utf-8"))
    blind_doc = json.loads((pdir / "blind_pack.json").read_text(encoding="utf-8"))
    arm_outputs: Dict[str, Dict[str, str]] = {}
    for arm in arms_doc["arms"]:
        tid = arm["task_id"]
        rw = cmod.invoke_model_cli(exec_m["argv"], arm["arm_with_rule_prompt"].encode("utf-8"), cwd=ws, env=env, timeout_sec=timeout_sec)
        rwo = cmod.invoke_model_cli(exec_m["argv"], arm["arm_without_rule_prompt"].encode("utf-8"), cwd=ws, env=env, timeout_sec=timeout_sec)
        if not rw["ok"] or not rwo["ok"]:
            raise PotetoError(f"Executor model failed on task {tid}", exit_code=2)
        arm_outputs[tid] = {"with_rule": rw["stdout"], "without_rule": rwo["stdout"]}

    judgments: List[Dict[str, Any]] = []
    for item in blind_doc["judge_items"]:
        tid, rnd = item["task_id"], int(item["round"])
        rmap = ak_doc["tasks"][tid][str(rnd)]
        jprompt = f"{item['judge_prompt_template']}\n\n--- Response_A ---\n{arm_outputs[tid][rmap['A']]}\n\n--- Response_B ---\n{arm_outputs[tid][rmap['B']]}\n"
        jres = cmod.invoke_model_cli(judge_m["argv"], jprompt.encode("utf-8"), cwd=ws, env=env, timeout_sec=timeout_sec)
        if not jres["ok"]:
            raise PotetoError(f"Judge model failed on task {tid} round {rnd}", exit_code=2)
        judgments.append({"task_id": tid, "round": rnd, "winner": _parse_ablate_winner(jres["stdout"])})
    j_path = cmod.write_json_atomic(pdir / "judgments.json", {"judgments": judgments})
    scored = _score_judgments(
        pack_dir=pdir, judgments_path=j_path, min_tasks=int(min_tasks), state_dir=state_dir, cwd=ws, no_state=no_state
    )
    scored["mode"] = "live_run_scored"
    scored["cli_calls_executed"] = est_calls
    return scored, 0


# =============================================================================
# 1.3 `vesper evolve init` & `vesper evolve principles`
# =============================================================================


def run_evolve_init(*, workspace: Optional[Union[str, Path]] = None, force: bool = False) -> Tuple[Dict[str, Any], int]:
    """Write minimal valid PRINCIPLES.md and GOALS.md (0644, refusing symlinks/overwrites)."""
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    targets = ((ws / "PRINCIPLES.md", STARTER_PRINCIPLES), (ws / "GOALS.md", STARTER_GOALS))
    for path, _ in targets:
        _refuse_symlink(path, path.name)
        if path.exists():
            if not path.is_file():
                raise PotetoError(f"Initialization target is not a regular file: {path}", exit_code=2)
            if not force:
                return {"ok": False, "schema_version": SCHEMA_VERSION, "error": f"Refusing overwrite without --force: {path}"}, 2
    lmod = _ledger_mod()
    written = [str(lmod.atomic_write_bytes(p, c.encode("utf-8"), mode=0o644)) for p, c in targets]
    return {"ok": True, "schema_version": SCHEMA_VERSION, "workspace": str(ws), "written_files": written}, 0


def _iter_non_fenced_lines(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    in_fence, fchar, flen = False, "", 0
    for idx, line in enumerate(text.splitlines(), start=1):
        m = _FENCE_OPEN_RE.match(line)
        if m:
            mk = m.group(1)
            if not in_fence:
                in_fence, fchar, flen = True, mk[0], len(mk)
            elif mk[0] == fchar and len(mk) >= flen and line.strip() == mk:
                in_fence = False
            continue
        if not in_fence:
            out.append((idx, line))
    return out


def _has_explicit_tradeoff(item_text: str) -> bool:
    m = _TRADEOFF_RE.search(item_text)
    if not m:
        return False
    left = m.group(1) if m.group(1) is not None else m.group(3)
    right = m.group(2) if m.group(2) is not None else m.group(4)
    return bool(re.sub(r"[*_`~\"'.,:;!?()\[\]-]+", "", left or "").strip()) and bool(re.sub(r"[*_`~\"'.,:;!?()\[\]-]+", "", right or "").strip())


def _is_placeholder_value(val: str) -> bool:
    cleaned = val.strip().strip("*_`").strip()
    return cleaned.lower() in _PLACEHOLDER_WHOLE or bool(_PLACEHOLDER_TOKEN_RE.search(cleaned))


def _check_file_budget(path: Path, label: str, max_lines: int, max_bytes: int, violations: List[Dict[str, Any]]) -> Optional[str]:
    if os.path.islink(path):
        violations.append({"file": str(path), "line": 0, "reason": "symlink_refused", "detail": f"Refusing symlink {label}"})
        return None
    if not path.is_file():
        violations.append({"file": str(path), "line": 0, "reason": "file_missing", "detail": f"Missing {label}"})
        return None
    raw = path.read_bytes()
    if not raw.strip():
        violations.append({"file": str(path), "line": 0, "reason": "file_empty", "detail": f"Empty {label}"})
        return None
    if len(raw) > max_bytes:
        violations.append({"file": str(path), "line": 0, "reason": "exceeds_max_bytes", "detail": f"{len(raw)} > {max_bytes}"})
    text = raw.decode("utf-8", errors="replace")
    if len(text.splitlines()) > max_lines:
        violations.append({"file": str(path), "line": 0, "reason": "exceeds_max_lines", "detail": f"{len(text.splitlines())} > {max_lines}"})
    return text


def run_principles(
    *, workspace: Optional[Union[str, Path]] = None, principles_file: Optional[Union[str, Path]] = None,
    goals_file: Optional[Union[str, Path]] = None, max_lines: int = DEFAULT_MAX_LINES,
    max_bytes: int = DEFAULT_MAX_BYTES, state_dir: Optional[Union[str, Path]] = None, no_state: bool = False,
) -> Tuple[Dict[str, Any], int]:
    """Validate PRINCIPLES.md binary trade-offs and GOALS.md 4-element anti-gaming gate."""
    if int(max_lines) < 1 or int(max_bytes) < 1:
        raise PotetoError("--max-lines and --max-bytes must be >= 1", exit_code=2)
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    p_path = Path(principles_file).expanduser() if principles_file is not None else (ws / "PRINCIPLES.md")
    g_path = Path(goals_file).expanduser() if goals_file is not None else (ws / "GOALS.md")

    violations: List[Dict[str, Any]] = []
    p_text = _check_file_budget(p_path, "PRINCIPLES.md", int(max_lines), int(max_bytes), violations)
    g_text = _check_file_budget(g_path, "GOALS.md", int(max_lines), int(max_bytes), violations)

    principle_count = 0
    if p_text is not None:
        for ln, line in _iter_non_fenced_lines(p_text):
            m = _ITEM_RE.match(line)
            if m:
                principle_count += 1
                if not _has_explicit_tradeoff(m.group(1)):
                    violations.append({"file": str(p_path), "line": ln, "reason": "missing_explicit_tradeoff", "detail": m.group(1)[:120]})
        if principle_count == 0:
            violations.append({"file": str(p_path), "line": 1, "reason": "no_principles_found", "detail": "At least 1 principle item required"})

    goal_count = 0
    if g_text is not None:
        sections: List[Tuple[int, str, List[Tuple[int, str]]]] = []
        for ln, line in _iter_non_fenced_lines(g_text):
            mh = _GOAL_HDR_RE.match(line)
            if mh:
                sections.append((ln, mh.group(1), []))
            elif sections:
                sections[-1][2].append((ln, line))
        goal_count = len(sections)
        if goal_count == 0:
            violations.append({"file": str(g_path), "line": 1, "reason": "no_goals_found", "detail": "At least 1 '## ' goal section required"})
        for hdr_ln, title, body_lines in sections:
            found_fields: Dict[str, Tuple[int, str]] = {}
            for bln, bline in body_lines:
                mf = _GOAL_FIELD_RE.match(bline)
                if mf:
                    found_fields["metric" if mf.group(1).lower() == "verification" else mf.group(1).lower()] = (bln, mf.group(2).strip())
            for req in ("baseline", "target", "metric", "guardrail"):
                if req not in found_fields:
                    violations.append({"file": str(g_path), "line": hdr_ln, "reason": f"missing_goal_{req}", "detail": title[:100]})
                elif _is_placeholder_value(found_fields[req][1]):
                    violations.append({"file": str(g_path), "line": found_fields[req][0], "reason": f"placeholder_goal_{req}", "detail": found_fields[req][1][:80]})

    ok = len(violations) == 0
    cmod = _council_mod()
    report: Dict[str, Any] = {
        "ok": ok, "schema_version": SCHEMA_VERSION, "created_at": cmod.utc_now_iso(),
        "principles_file": str(p_path), "goals_file": str(g_path), "principle_count": principle_count,
        "goal_count": goal_count, "violation_count": len(violations), "violations": violations,
    }
    saved = cmod.persist_evolve_artifact(
        state_dir, "principles_latest.json", report, "evolve_principles",
        {"ok": ok, "principle_count": principle_count, "goal_count": goal_count, "violation_count": len(violations)},
        cwd=ws, no_state=no_state,
    )
    if saved:
        report["saved_path"] = saved
    return report, (0 if ok else 2)
