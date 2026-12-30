#!/usr/bin/env python3
"""VesperOS G7 Human-Attention Firewall (`03_guards/escalation_triage.py`).

Pure-stdlib deterministic triage kernel protecting human attention from routine
self-healing, operational recovery, and untagged worker escalations.

Core capabilities:
  - `load_policy(policy_path=None)`: Loads built-in defaults merged with
    `00_constitution/redlines.json` (`escalation_triage`) and optional external
    JSON override. Strictly validates schema and fails closed (`TriagePolicyError`)
    on malformed or unsafe policy files.
  - `classify_escalation(text, actor_role="worker", policy=None)`:
      * Exempt roles (`coordinator`, `reviewer`) bypass directly (`ESCALATE_TO_HUMAN`).
      * Missing valid `[RED-1..5]` tag or routine self-healing signals ->
        `DELEGATE_TO_COORDINATOR`.
      * Anti-disguise verification: even when a `[RED-1..5]` tag is attached, if
        the body matches routine self-healing without genuine red-light hard
        action evidence (or lacks any genuine red-light action evidence), it is
        still blocked (`DELEGATE_TO_COORDINATOR`).
      * Only genuine red-light escalations with explicit valid tags pass to human
        (`ESCALATE_TO_HUMAN`).
  - `append_audit_event(event_path, ...)` & `summarize_audit_events(event_path, since_hours=24)`:
    Redacted JSONL audit ledger (never stores raw sensitive bodies or secrets;
    records only timestamps, actor role, decision, reason_code, matched tags,
    redacted category label, and SHA-256 summary hash).
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import json
import math
import sys
import os
from pathlib import Path
import re
import time
import unicodedata
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
import uuid


SCHEMA_VERSION = "1.1.0"
_CANONICAL_TAGS = frozenset(f"RED-{n}" for n in range(1, 6))
DECISION_ESCALATE = "ESCALATE_TO_HUMAN"
DECISION_DELEGATE = "DELEGATE_TO_COORDINATOR"

DEFAULT_CONSTITUTION_PATH = Path(__file__).resolve().parents[1] / "00_constitution" / "redlines.json"

DEFAULT_POLICY: Dict[str, Any] = {
    "policy_version": "1.1.0",
    "exempt_roles": ["coordinator", "reviewer"],
    "default_actor_role": "worker",
    "role_path_patterns": {
        "coordinator": ["/coordinator/", "/coordinator_workspace", "role=coordinator"],
        "reviewer": ["/reviewer/", "/reviewer_workspace", "role=reviewer"],
    },
    "cli_trigger_patterns": [
        r"(?:^|\s)--status(?:=|\s+)['\"]?needs-you['\"]?(?=\s|$)",
        r"(?:^|\s)--status(?:=|\s+)['\"]?needs_you['\"]?(?=\s|$)",
        r"\bneeds_you\b",
        r"(?:^|[;&|\s])(?:[A-Za-z0-9_.-]+\s+)?escalate(?:\s|$)",
    ],
    "redline_tags": {
        "RED-1": {
            "name": "financial_and_authorization",
            "summary": "资金支付、付费采购、计费变更或第三方账号/OAuth 授权",
        },
        "RED-2": {
            "name": "irreversible_deletion_and_core_infra",
            "summary": "不可逆删除、核心数据口径变更或核心生产基础设施修改",
        },
        "RED-3": {
            "name": "outbound_send_or_duplicate_risk",
            "summary": "新的对外发送、公开发布或疑似重复外发风险",
        },
        "RED-4": {
            "name": "strategy_constitution_or_role_mutation",
            "summary": "战略方向调整、宪法核红线变更或智能体角色规则修改",
        },
        "RED-5": {
            "name": "high_risk_blocker_or_review_dispute",
            "summary": "高危安全阻塞、越权风险或跨角色审查严重分歧",
        },
    },
    "routine_self_heal_signals": {
        "schema_compat": [
            "schema兼容",
            "schema 兼容",
            "列名兼容",
            "字段兼容",
            "列名映射",
            "字段映射",
            "schema drift",
            "column alias",
            "column rename",
            "schema compatibility",
            "backward compatible column",
        ],
        "offline_backfill": [
            "离线回填",
            "补库",
            "历史补录",
            "数据补齐",
            "增量回填",
            "offline backfill",
            "backfill job",
            "re-index offline",
        ],
        "routine_check_upgrade": [
            "常规检查升级",
            "巡检升级",
            "巡检规则微调",
            "告警降噪",
            "lint 规则微调",
            "routine check upgrade",
            "linter upgrade",
            "healthcheck tweak",
        ],
        "clean_state_retry": [
            "例行重试",
            "干净态重试",
            "已验证干净态",
            "幂等重试",
            "断点续跑",
            "定时任务重试",
            "clean state retry",
            "idempotent retry",
            "routine retry",
        ],
        "minor_tool_upgrade": [
            "工具小版本升级",
            "依赖小版本升级",
            "小版本升级",
            "补丁版本升级",
            "minor upgrade",
            "patch version bump",
            "minor tool bump",
        ],
        "cache_conn_troubleshoot": [
            "缓存清理",
            "缓存刷新",
            "连接排障",
            "连接池重试",
            "网络抖动恢复",
            "临时锁清理",
            "cache refresh",
            "cache clear",
            "connection pool reset",
            "transient connection retry",
        ],
    },
    "redline_action_signals": {
        "RED-1": [
            "付款",
            "支付",
            "打款",
            "扣款",
            "续费",
            "下单",
            "采购",
            "充值",
            "账单",
            "付费套餐",
            "第三方授权",
            "oauth",
            "billing",
            "payment",
            "purchase",
            "charge",
            "third-party auth",
            "grant external permission",
        ],
        "RED-2": [
            "不可逆删除",
            "物理删除",
            "永久删除",
            "清空表",
            "删表",
            "删库",
            "核心数据口径",
            "修改口径",
            "核心基础设施",
            "生产数据库",
            "生产集群",
            "drop table",
            "truncate table",
            "irreversible delete",
            "delete production data",
            "core data definition",
            "core infra change",
            "production infrastructure",
        ],
        "RED-3": [
            "对外发送",
            "群发",
            "发邮件",
            "公开发布",
            "外部推送",
            "重复外发",
            "疑似重复发送",
            "发送给客户",
            "外部公告",
            "outbound send",
            "external email",
            "public publish",
            "duplicate outbound",
            "broadcast message",
            "external webhook",
        ],
        "RED-4": [
            "修改宪法",
            "宪法变更",
            "修改红线",
            "改红灯规则",
            "角色规则变更",
            "修改人设",
            "战略变更",
            "战略调整",
            "soul.md",
            "redlines.json",
            "constitution change",
            "redline policy change",
            "role rule change",
            "strategy pivot",
            "governance change",
        ],
        "RED-5": [
            "高危阻塞",
            "安全阻塞",
            "审查分歧",
            "复审分歧",
            "异构审查冲突",
            "安全漏洞",
            "越权",
            "提权",
            "密钥泄露",
            "绕过沙盒",
            "high-risk blocker",
            "security blocker",
            "review dispute",
            "reviewer disagreement",
            "privilege escalation",
            "sandbox bypass",
            "credential leak",
        ],
    },
    "suggested_delegate_command": (
        "vesper.py triage --role worker --text '<summary>' --json "
        "(or delegate to coordinator queue instead of interrupting human)"
    ),
}

_CATEGORY_LABELS_ZH: Mapping[str, str] = {
    "schema_compat": "schema/列名兼容",
    "offline_backfill": "离线回填/补库",
    "routine_check_upgrade": "常规检查升级",
    "clean_state_retry": "干净态例行重试",
    "minor_tool_upgrade": "工具小版本升级",
    "cache_conn_troubleshoot": "缓存/连接排障",
    "missing_redline_tag": "缺失红灯标签",
    "disguised_routine_tag": "伪装红灯标签",
    "empty_escalation": "空上报内容",
    "policy_error": "策略校验失败",
}

_TAG_BRACKET_RE = re.compile(
    r"(?:\[|【|\()(?P<tag>RED-[1-5])(?:\]|】|\))|(?:^|[\s:：;；,])(?P<bare>RED-[1-5])(?=[\s:：;；,]|$)",
    re.IGNORECASE,
)


class TriagePolicyError(ValueError):
    """Raised when an external or constitution G7 triage policy is invalid (fail-closed)."""


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_str_list(value: Any, field_name: str, *, allow_empty: bool = False) -> List[str]:
    if not isinstance(value, list):
        raise TriagePolicyError(f"Policy field {field_name!r} must be a list of strings")
    cleaned: List[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise TriagePolicyError(f"Policy field {field_name!r} contains empty or non-string entry")
        cleaned.append(item.strip())
    if not allow_empty and not cleaned:
        raise TriagePolicyError(f"Policy field {field_name!r} must not be empty")
    return cleaned


def _validate_signal_map(value: Any, field_name: str) -> Dict[str, List[str]]:
    if not isinstance(value, Mapping) or not value:
        raise TriagePolicyError(f"Policy field {field_name!r} must be a non-empty object")
    out: Dict[str, List[str]] = {}
    for key, terms in value.items():
        if not isinstance(key, str) or not key.strip():
            raise TriagePolicyError(f"Policy field {field_name!r} contains invalid key")
        out[key.strip()] = _validate_str_list(terms, f"{field_name}.{key}", allow_empty=False)
    return out


def validate_policy(policy: Any) -> Dict[str, Any]:
    """Validate and normalize a G7 escalation triage policy dict (fail-closed)."""
    if not isinstance(policy, Mapping):
        raise TriagePolicyError("Triage policy must be a JSON object")

    exempt_roles = [r.lower() for r in _validate_str_list(policy.get("exempt_roles"), "exempt_roles", allow_empty=True)]
    default_role = policy.get("default_actor_role", "worker")
    if not isinstance(default_role, str) or not default_role.strip():
        raise TriagePolicyError("Policy field 'default_actor_role' must be a non-empty string")

    policy_version = policy.get("policy_version", SCHEMA_VERSION)
    if not isinstance(policy_version, str) or not policy_version.strip():
        raise TriagePolicyError("Policy field 'policy_version' must be a non-empty string")

    raw_tags = policy.get("redline_tags")
    if not isinstance(raw_tags, Mapping) or not raw_tags:
        raise TriagePolicyError("Policy field 'redline_tags' must be a non-empty object")
    norm_tags: Dict[str, Dict[str, str]] = {}
    for tag_k, tag_v in raw_tags.items():
        if not isinstance(tag_k, str) or tag_k.strip() not in _CANONICAL_TAGS:
            raise TriagePolicyError(f"Invalid redline tag key: {tag_k!r}")
        if isinstance(tag_v, Mapping):
            name = tag_v.get("name")
            summary = tag_v.get("summary")
            if not isinstance(name, str) or not name.strip() or not isinstance(summary, str) or not summary.strip():
                raise TriagePolicyError(f"Redline tag {tag_k!r} requires non-empty string name and summary")
            norm_tags[tag_k.strip()] = {"name": name.strip(), "summary": summary.strip()}
        elif isinstance(tag_v, str) and tag_v.strip():
            norm_tags[tag_k.strip()] = {"name": tag_k.strip().lower(), "summary": tag_v.strip()}
        else:
            raise TriagePolicyError(f"Redline tag {tag_k!r} has invalid metadata")

    cli_patterns = _validate_str_list(policy.get("cli_trigger_patterns"), "cli_trigger_patterns", allow_empty=False)
    for pat in cli_patterns:
        try:
            re.compile(pat, re.IGNORECASE)
        except re.error as exc:
            raise TriagePolicyError(f"Invalid regex in cli_trigger_patterns: {pat!r} ({exc})") from exc

    routine_signals = _validate_signal_map(policy.get("routine_self_heal_signals"), "routine_self_heal_signals")
    redline_signals = _validate_signal_map(policy.get("redline_action_signals"), "redline_action_signals")

    if redline_signals.keys() != norm_tags.keys():
        raise TriagePolicyError("redline_action_signals must cover exactly the configured redline_tags")

    role_path_patterns: Dict[str, List[str]] = {}
    raw_role_paths = policy.get("role_path_patterns", {})
    if not isinstance(raw_role_paths, Mapping):
        raise TriagePolicyError("Policy field 'role_path_patterns' must be an object")
    for rk, rv in raw_role_paths.items():
        if not isinstance(rk, str) or not rk.strip():
            raise TriagePolicyError("Policy field 'role_path_patterns' contains invalid role key")
        role_path_patterns[rk.strip().lower()] = _validate_str_list(
            rv, f"role_path_patterns.{rk}", allow_empty=True
        )

    suggested_cmd = policy.get("suggested_delegate_command", DEFAULT_POLICY["suggested_delegate_command"])
    if not isinstance(suggested_cmd, str) or not suggested_cmd.strip():
        raise TriagePolicyError("Policy field 'suggested_delegate_command' must be a non-empty string")

    return {
        "policy_version": policy_version.strip(),
        "exempt_roles": exempt_roles,
        "default_actor_role": default_role.strip().lower(),
        "role_path_patterns": role_path_patterns,
        "cli_trigger_patterns": cli_patterns,
        "redline_tags": norm_tags,
        "routine_self_heal_signals": routine_signals,
        "redline_action_signals": redline_signals,
        "suggested_delegate_command": suggested_cmd.strip(),
    }


def _merge_policy(base: Mapping[str, Any], override: Mapping[str, Any]) -> Dict[str, Any]:
    merged: Dict[str, Any] = copy.deepcopy(dict(base))
    for key, val in override.items():
        if key == "description" and isinstance(val, str):
            continue
        if key not in DEFAULT_POLICY:
            raise TriagePolicyError("Unknown or invalid field in escalation triage policy")
        if key in ("routine_self_heal_signals", "redline_action_signals", "role_path_patterns", "redline_tags"):
            if not isinstance(val, Mapping):
                raise TriagePolicyError(f"Override field {key!r} must be a JSON object")
            target = dict(merged.get(key, {}))
            for sub_k, sub_v in val.items():
                target[sub_k] = copy.deepcopy(sub_v)
            merged[key] = target
        else:
            merged[key] = copy.deepcopy(val)
    return merged


_DEFAULT_POLICY_CACHE: Optional[Tuple[Optional[Tuple[int, int]], Dict[str, Any]]] = None


def load_policy(policy_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Load G7 escalation triage policy (built-in + constitution + optional external override).

    Fail-closed: raises `TriagePolicyError` if an explicit `policy_path` does not exist,
    cannot be parsed as JSON, or violates policy schema constraints.
    """
    global _DEFAULT_POLICY_CACHE

    eff_path: Optional[Path] = None
    if policy_path is not None:
        eff_path = Path(policy_path).expanduser()
    else:
        env_p = os.environ.get("VESPER_TRIAGE_POLICY", "").strip()
        if env_p:
            eff_path = Path(env_p).expanduser()

    const_sig: Optional[Tuple[int, int]] = None
    if DEFAULT_CONSTITUTION_PATH.is_file():
        st = DEFAULT_CONSTITUTION_PATH.stat()
        const_sig = (int(st.st_mtime_ns), int(st.st_size))

    if eff_path is None and _DEFAULT_POLICY_CACHE is not None and _DEFAULT_POLICY_CACHE[0] == const_sig:
        return copy.deepcopy(_DEFAULT_POLICY_CACHE[1])

    base = copy.deepcopy(DEFAULT_POLICY)

    if DEFAULT_CONSTITUTION_PATH.is_file():
        try:
            const_data = json.loads(DEFAULT_CONSTITUTION_PATH.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise TriagePolicyError(f"Failed to parse constitution redlines.json: {exc}") from exc
        if isinstance(const_data, Mapping) and "escalation_triage" in const_data:
            triage_section = const_data["escalation_triage"]
            if not isinstance(triage_section, Mapping):
                raise TriagePolicyError("Constitution escalation_triage section must be an object")
            base = _merge_policy(base, triage_section)

    if eff_path is not None:
        if not eff_path.is_file():
            raise TriagePolicyError(f"External triage policy file not found: {eff_path.name}")
        try:
            raw_override = json.loads(eff_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise TriagePolicyError(f"Failed to parse external triage policy: {exc}") from exc
        if not isinstance(raw_override, Mapping):
            raise TriagePolicyError("External triage policy root must be a JSON object")
        # Support either top-level policy dict or wrapped `{"escalation_triage": {...}}`
        if "escalation_triage" in raw_override:
            section = raw_override["escalation_triage"]
            if not isinstance(section, Mapping):
                raise TriagePolicyError("External escalation_triage section must be an object")
            if len(raw_override) != 1:
                raise TriagePolicyError("Wrapped external policy must contain only escalation_triage")
            raw_override = section
        base = _merge_policy(base, raw_override)

    validated = validate_policy(base)
    if eff_path is None:
        _DEFAULT_POLICY_CACHE = (const_sig, copy.deepcopy(validated))
    return validated


def matches_cli_escalation_trigger(command_text: str, policy: Optional[Mapping[str, Any]] = None) -> bool:
    """Return True iff `command_text` matches any configured human-escalation CLI trigger."""
    if not isinstance(command_text, str) or not command_text.strip():
        return False
    pol = validate_policy(policy) if policy is not None else load_policy()
    for pattern in pol["cli_trigger_patterns"]:
        if re.search(pattern, command_text, re.IGNORECASE):
            return True
    return False


def infer_actor_role(
    payload: Optional[Mapping[str, Any]] = None,
    *,
    policy: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve caller role from payload.actorRole -> VESPER_ACTOR_ROLE -> cwd/workspacePaths -> default."""
    pol = validate_policy(policy) if policy is not None else load_policy()
    eff_env = os.environ if env is None else env

    if isinstance(payload, Mapping):
        for key in ("actorRole", "actor_role", "role"):
            raw = payload.get(key)
            if isinstance(raw, str) and raw.strip():
                return raw.strip().lower()

    env_role = str(eff_env.get("VESPER_ACTOR_ROLE", "")).strip()
    if env_role:
        return env_role.lower()

    candidate_paths: List[str] = []
    if isinstance(payload, Mapping):
        if isinstance(payload.get("cwd"), str):
            candidate_paths.append(str(payload["cwd"]))
        ws = payload.get("workspacePaths")
        if isinstance(ws, Sequence) and not isinstance(ws, (str, bytes)):
            for item in ws:
                if isinstance(item, str):
                    candidate_paths.append(item)

    role_patterns = pol.get("role_path_patterns", {})
    for raw_path in candidate_paths:
        norm = raw_path.replace("\\", "/").lower()
        for role_name, markers in role_patterns.items():
            for marker in markers:
                if marker.lower() in norm:
                    return role_name.lower()

    return str(pol.get("default_actor_role", "worker")).lower()


def _extract_valid_tags(text: str, valid_tags: Mapping[str, Any]) -> List[str]:
    found: List[str] = []
    for match in _TAG_BRACKET_RE.finditer(text):
        raw = (match.group("tag") or match.group("bare") or "").upper()
        if raw in valid_tags and raw not in found:
            found.append(raw)
    return found


def _normalize_match_text(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).split())


def _match_signal_categories(text_lower: str, signal_map: Mapping[str, Sequence[str]]) -> List[str]:
    matched: List[str] = []
    for category, terms in signal_map.items():
        for term in terms:
            t_low = _normalize_match_text(term).lower()
            if not t_low:
                continue
            if re.match(r"^[a-z0-9 _-]+$", t_low):
                # Word-boundary matching for ASCII phrases prevents substring false positives.
                if re.search(rf"(?<![a-z0-9]){re.escape(t_low)}(?![a-z0-9])", text_lower):
                    matched.append(f"{category}:{term}")
                    break
            else:
                if t_low in text_lower:
                    matched.append(f"{category}:{term}")
                    break
    return matched


def classify_escalation(
    text: str,
    actor_role: str = "worker",
    policy: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministically classify an escalation request under G7 Human-Attention Firewall."""
    pol = validate_policy(policy) if policy is not None else load_policy()
    norm_role = (actor_role or pol["default_actor_role"]).strip().lower() or "worker"
    suggested_cmd = pol["suggested_delegate_command"]

    cleaned_text = _normalize_match_text(str(text or ""))

    # 1. Exempt roles (coordinator / reviewer) pass directly.
    if norm_role in pol["exempt_roles"]:
        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_ESCALATE,
            "allowed_to_human": True,
            "actor_role": norm_role,
            "exempt_role": True,
            "matched_tags": _extract_valid_tags(cleaned_text, pol["redline_tags"]),
            "matched_routine_signals": [],
            "matched_redline_signals": [],
            "reason_code": "EXEMPT_ROLE_BYPASS",
            "reason": f"Role {norm_role!r} is exempt under G7 policy and may escalate directly to human.",
            "suggested_command": "",
        }

    if not cleaned_text:
        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_DELEGATE,
            "allowed_to_human": False,
            "actor_role": norm_role,
            "exempt_role": False,
            "matched_tags": [],
            "matched_routine_signals": [],
            "matched_redline_signals": [],
            "reason_code": "EMPTY_ESCALATION_TEXT",
            "reason": "Escalation text is empty; human attention is protected. Delegate to coordinator with concrete context.",
            "suggested_command": suggested_cmd,
        }

    lowered = cleaned_text.lower()
    matched_tags = _extract_valid_tags(cleaned_text, pol["redline_tags"])
    matched_routine = _match_signal_categories(lowered, pol["routine_self_heal_signals"])
    matched_redline = _match_signal_categories(lowered, pol["redline_action_signals"])

    # 2. No explicit valid [RED-1..5] tag -> always delegate to coordinator.
    if not matched_tags:
        if matched_routine:
            cats = sorted({sig.split(":", 1)[0] for sig in matched_routine})
            return {
                "schema_version": SCHEMA_VERSION,
                "decision": DECISION_DELEGATE,
                "allowed_to_human": False,
                "actor_role": norm_role,
                "exempt_role": False,
                "matched_tags": [],
                "matched_routine_signals": matched_routine,
                "matched_redline_signals": matched_redline,
                "reason_code": "ROUTINE_SELF_HEAL_BLOCKED",
                "reason": (
                    f"Matched routine self-healing signals ({', '.join(cats)}) without valid [RED-1..5] tag; "
                    "handle autonomously or delegate to coordinator."
                ),
                "suggested_command": suggested_cmd,
            }
        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_DELEGATE,
            "allowed_to_human": False,
            "actor_role": norm_role,
            "exempt_role": False,
            "matched_tags": [],
            "matched_routine_signals": [],
            "matched_redline_signals": matched_redline,
            "reason_code": "MISSING_REDLINE_TAG",
            "reason": (
                "Worker escalation missing explicit valid [RED-1..5] tag; "
                "default-delegated to coordinator to protect human attention."
            ),
            "suggested_command": suggested_cmd,
        }

    action_tags = {signal.partition(":")[0] for signal in matched_redline}
    verified_tags = [tag for tag in matched_tags if tag in action_tags]

    # 3. Tagged with [RED-1..5]: enforce anti-disguise verification.
    #    If the content is routine self-healing without genuine red-light hard action evidence
    #    (or has no genuine red-light hard action evidence at all), block it.
    if matched_routine and not verified_tags:
        cats = sorted({sig.split(":", 1)[0] for sig in matched_routine})
        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_DELEGATE,
            "allowed_to_human": False,
            "actor_role": norm_role,
            "exempt_role": False,
            "matched_tags": matched_tags,
            "matched_routine_signals": matched_routine,
            "matched_redline_signals": [],
            "reason_code": "DISGUISED_TAG_ROUTINE_BLOCKED",
            "reason": (
                f"Disguised redline tag ({', '.join(matched_tags)}) detected on routine self-healing "
                f"content ({', '.join(cats)}) with no genuine red-light action; delegated to coordinator."
            ),
            "suggested_command": suggested_cmd,
        }

    if not verified_tags:
        return {
            "schema_version": SCHEMA_VERSION,
            "decision": DECISION_DELEGATE,
            "allowed_to_human": False,
            "actor_role": norm_role,
            "exempt_role": False,
            "matched_tags": matched_tags,
            "matched_routine_signals": matched_routine,
            "matched_redline_signals": [],
            "reason_code": "DISGUISED_TAG_ROUTINE_BLOCKED",
            "reason": (
                f"Tag ({', '.join(matched_tags)}) lacks concrete red-light hard action evidence; "
                "delegated to coordinator for verification."
            ),
            "suggested_command": suggested_cmd,
        }

    # 4. Genuine red-light escalation with explicit valid tag -> allow to human.
    return {
        "schema_version": SCHEMA_VERSION,
        "decision": DECISION_ESCALATE,
        "allowed_to_human": True,
        "actor_role": norm_role,
        "exempt_role": False,
        "matched_tags": matched_tags,
        "matched_routine_signals": matched_routine,
        "matched_redline_signals": matched_redline,
        "reason_code": "GENUINE_REDLINE_TAGGED",
        "reason": (
            f"Verified genuine red-light escalation ({', '.join(verified_tags)}) "
            "approved to interrupt human."
        ),
        "suggested_command": "",
    }


_AUDIT_ROLES = frozenset({"worker", "coordinator", "reviewer"})
_AUDIT_REASONS = frozenset({
    "EXEMPT_ROLE_BYPASS", "GENUINE_REDLINE_TAGGED", "MISSING_REDLINE_TAG",
    "ROUTINE_SELF_HEAL_BLOCKED", "DISGUISED_TAG_ROUTINE_BLOCKED", "EMPTY_ESCALATION_TEXT",
    "POLICY_LOAD_ERROR",
})
_AUDIT_SOURCES = frozenset({"escalation_triage", "vesper_cli_triage", "redline_guard_g7"})
_AUDIT_CATEGORIES = frozenset(_CATEGORY_LABELS_ZH) | {
    "redline_verified", "exempt_other", *(f"redline_{tag}" for tag in DEFAULT_POLICY["redline_tags"]),
    *(f"exempt_{role}" for role in _AUDIT_ROLES),
}


def _audit_label(value: Any, allowed: frozenset[str], fallback: str) -> str:
    return value if isinstance(value, str) and value in allowed else fallback


def _derive_redacted_category(triage_result: Mapping[str, Any]) -> str:
    reason_code = str(triage_result.get("reason_code", ""))
    routine_sigs = triage_result.get("matched_routine_signals") or []
    tags = triage_result.get("matched_tags") or []

    if reason_code == "EXEMPT_ROLE_BYPASS":
        role = _audit_label(triage_result.get("actor_role"), _AUDIT_ROLES, "other")
        return f"exempt_{role}"
    if reason_code == "GENUINE_REDLINE_TAGGED":
        signals = triage_result.get("matched_redline_signals") or []
        signal_tags = {str(signal).partition(":")[0] for signal in signals}
        return next((f"redline_{tag}" for tag in tags if tag in signal_tags), "redline_verified")
    if routine_sigs:
        first_cat = str(routine_sigs[0]).split(":", 1)[0].strip()
        if first_cat:
            return first_cat
    if reason_code == "DISGUISED_TAG_ROUTINE_BLOCKED":
        return "disguised_routine_tag"
    if reason_code == "MISSING_REDLINE_TAG":
        return "missing_redline_tag"
    if reason_code == "EMPTY_ESCALATION_TEXT":
        return "empty_escalation"
    return "policy_error"


def append_audit_event(
    event_path: Union[str, Path],
    triage_result: Mapping[str, Any],
    *,
    raw_text_for_hash: str = "",
    source: str = "escalation_triage",
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Append a strictly redacted AttentionShieldEvent record to a JSONL audit ledger.

    Never persists raw escalation bodies, paths, or credentials; stores only metadata
    and a SHA-256 digest of the input for deduplication.
    """
    ts = float(time.time() if now is None else now)
    digest = hashlib.sha256(str(raw_text_for_hash or "").encode("utf-8")).hexdigest()
    record: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"g7_{int(ts * 1000)}_{uuid.uuid4().hex[:8]}",
        "timestamp": ts,
        "timestamp_iso": _utc_iso(ts),
        "actor_role": _audit_label(triage_result.get("actor_role", "worker"), _AUDIT_ROLES, "other"),
        "decision": _audit_label(triage_result.get("decision"), frozenset({DECISION_DELEGATE, DECISION_ESCALATE}), DECISION_DELEGATE),
        "reason_code": _audit_label(triage_result.get("reason_code"), _AUDIT_REASONS, "POLICY_LOAD_ERROR"),
        "matched_tags": sorted({tag for tag in (triage_result.get("matched_tags") or ())
                                if isinstance(tag, str) and tag in DEFAULT_POLICY["redline_tags"]}),
        "category": _audit_label(_derive_redacted_category(triage_result), _AUDIT_CATEGORIES, "other"),
        "summary_sha256": digest,
        "source": _audit_label(source, _AUDIT_SOURCES, "escalation_triage"),
    }

    target = Path(event_path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def format_shield_summary_line(summary: Mapping[str, Any]) -> str:
    """Render a compact single-line Chinese attention-shield summary safe for decision cards."""
    since_hours = summary.get("since_hours", 24)
    blocked = int(summary.get("blocked_count", 0))
    escalated = int(summary.get("escalated_count", 0))
    by_cat = summary.get("by_category") or {}

    if blocked == 0 and escalated == 0:
        return f"近{since_hours:g}h后台拦截0件非红灯上报，协调器静默值守正常"

    blocked_parts: List[str] = []
    if isinstance(by_cat, Mapping):
        for cat, cnt in sorted(by_cat.items(), key=lambda kv: (-int(kv[1]), str(kv[0]))):
            if str(cat).startswith(("redline_", "exempt_")):
                continue
            label = _CATEGORY_LABELS_ZH.get(str(cat), str(cat))
            blocked_parts.append(f"{label}×{int(cnt)}")
            if len(blocked_parts) >= 3:
                break

    if blocked > 0:
        detail = f"（{'、'.join(blocked_parts)}）" if blocked_parts else ""
        return f"近{since_hours:g}h后台拦截{blocked}件非红灯上报转交协调器{detail}，放行红灯{escalated}件"
    return f"近{since_hours:g}h后台拦截0件非红灯上报，放行红灯{escalated}件"


def summarize_audit_events(
    event_path: Union[str, Path],
    *,
    since_hours: float = 24.0,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Aggregate redacted G7 AttentionShieldEvent JSONL records within the trailing window."""
    if (isinstance(since_hours, bool) or not isinstance(since_hours, (int, float))
            or since_hours <= 0 or since_hours > sys.float_info.max / 3600
            or not math.isfinite(since_hours)):
        raise ValueError("since_hours must be positive with a finite window in seconds")

    now_ts = float(time.time() if now is None else now)
    cutoff = now_ts - float(since_hours) * 3600.0
    target = Path(event_path).expanduser().resolve()

    total_events = 0
    blocked_count = 0
    escalated_count = 0
    exempt_count = 0
    malformed_lines = 0
    by_category: Dict[str, int] = {}
    by_reason_code: Dict[str, int] = {}
    by_role: Dict[str, int] = {}
    recent_blocked: List[Tuple[float, str]] = []

    if target.is_file():
        for raw_line in target.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue
            if not isinstance(rec, Mapping):
                malformed_lines += 1
                continue
            ts = rec.get("timestamp")
            decision = rec.get("decision")
            if (isinstance(ts, bool) or not isinstance(ts, (int, float))
                    or not 0 <= ts <= now_ts
                    or decision not in (DECISION_DELEGATE, DECISION_ESCALATE)):
                malformed_lines += 1
                continue
            if ts < cutoff:
                continue

            total_events += 1
            reason_code = _audit_label(rec.get("reason_code"), _AUDIT_REASONS, "unknown")
            category = _audit_label(rec.get("category"), _AUDIT_CATEGORIES, "other")
            role = _audit_label(rec.get("actor_role", "worker"), _AUDIT_ROLES, "other")

            if decision == DECISION_DELEGATE:
                blocked_count += 1
                recent_blocked.append((float(ts), category))
            elif decision == DECISION_ESCALATE:
                escalated_count += 1
                if reason_code == "EXEMPT_ROLE_BYPASS":
                    exempt_count += 1

            by_category[category] = by_category.get(category, 0) + 1
            by_reason_code[reason_code] = by_reason_code.get(reason_code, 0) + 1
            by_role[role] = by_role.get(role, 0) + 1

    recent_categories: List[str] = []
    for _, cat in sorted(recent_blocked, key=lambda item: item[0], reverse=True):
        if cat not in recent_categories:
            recent_categories.append(cat)
        if len(recent_categories) >= 5:
            break

    summary: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "audit_path": str(target),
        "since_hours": float(since_hours),
        "window_end_iso": _utc_iso(now_ts),
        "total_events": total_events,
        "blocked_count": blocked_count,
        "escalated_count": escalated_count,
        "exempt_count": exempt_count,
        "malformed_lines": malformed_lines,
        "by_category": by_category,
        "by_reason_code": by_reason_code,
        "by_role": by_role,
        "recent_categories": recent_categories,
    }
    summary["summary_text"] = format_shield_summary_line(summary)
    return summary


# ===========================================================================
# G7 Hook Evaluator Helpers (invoked on-demand by `redline_guard.py`)
# ===========================================================================

G7_MAX_FILE_BYTES = 65536
_G7_INLINE_TEXT_FLAGS: frozenset[str] = frozenset(
    {"--comment", "--body", "--reason", "--summary", "--text", "--message", "--title", "-m"}
)
_G7_FILE_FLAGS: frozenset[str] = frozenset({"--comment-file", "--body-file"})
_G7_CRITICAL_ROOT_PREFIXES: Tuple[str, ...] = (
    "/etc/",
    "/System/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/private/etc/",
)


def _is_path_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def safe_read_g7_text_file(
    raw_file_arg: str,
    cwd: Optional[str],
    workspace_paths: Sequence[str],
    is_secret_path: Any,
) -> Tuple[Optional[str], Optional[str]]:
    """Safely read `--comment-file` / `--body-file` with 64KB cap, realpath & G1/symlink checks."""
    import stat

    cleaned = raw_file_arg.strip().strip("'\"")
    if not cleaned:
        return None, "Empty file path provided to G7 escalation file flag"

    if is_secret_path(cleaned):
        return None, "Escalation file path touches G1 restricted secret pattern"
    if any(cleaned.startswith(pref) or cleaned == pref[:-1] for pref in _G7_CRITICAL_ROOT_PREFIXES):
        return None, "Escalation file path targets restricted system directory"

    expanded = Path(cleaned).expanduser()
    base_dir = Path(cwd).expanduser() if cwd else Path.cwd()
    candidate = expanded if expanded.is_absolute() else (base_dir / expanded)

    try:
        lst = os.lstat(candidate)
    except OSError:
        return None, "Escalation file does not exist or cannot be inspected"

    is_direct_symlink = stat.S_ISLNK(lst.st_mode)
    try:
        resolved = Path(os.path.realpath(str(candidate)))
    except OSError:
        return None, "Unable to resolve realpath for escalation file"

    resolved_str = str(resolved)
    if is_secret_path(resolved_str):
        return None, "Resolved escalation file realpath touches G1 restricted secret pattern"
    if any(resolved_str.startswith(pref) or resolved_str == pref[:-1] for pref in _G7_CRITICAL_ROOT_PREFIXES):
        return None, "Resolved escalation file realpath targets restricted system directory"

    allowed_roots: List[Path] = []
    if cwd:
        allowed_roots.append(Path(os.path.realpath(os.path.expanduser(cwd))))
    for ws in workspace_paths:
        if isinstance(ws, str) and ws.strip():
            allowed_roots.append(Path(os.path.realpath(os.path.expanduser(ws.strip()))))

    parent_real = Path(os.path.realpath(str(candidate.parent)))
    norm_abs = Path(os.path.abspath(str(candidate)))
    for alias in (Path("/tmp"), Path("/var")):
        if _is_path_within(norm_abs, alias):
            norm_abs = Path(os.path.realpath(alias)) / norm_abs.relative_to(alias)
            break
    has_symlink_redirect = is_direct_symlink or resolved != norm_abs
    if has_symlink_redirect:
        in_allowed_root = any(_is_path_within(resolved, root) for root in allowed_roots)
        in_same_parent = _is_path_within(resolved, parent_real)
        if not in_allowed_root and not in_same_parent:
            return None, "Symlink escape detected for escalation file outside allowed workspace boundary"
        if allowed_roots and not in_allowed_root:
            return None, "Symlink target escapes configured workspace/cwd boundary"

    try:
        st = os.stat(resolved)
    except OSError:
        return None, "Escalation file target is unreadable"
    if not stat.S_ISREG(st.st_mode):
        return None, "Escalation file target must be a regular file"
    if st.st_size > G7_MAX_FILE_BYTES:
        return None, f"Escalation file exceeds {G7_MAX_FILE_BYTES} byte hard limit"

    try:
        with resolved.open("rb") as fh:
            raw_bytes = fh.read(G7_MAX_FILE_BYTES + 1)
    except OSError:
        return None, "Failed to read escalation file"

    if len(raw_bytes) > G7_MAX_FILE_BYTES:
        return None, f"Escalation file exceeds {G7_MAX_FILE_BYTES} byte hard limit"

    return raw_bytes.decode("utf-8", errors="replace"), None


def extract_g7_escalation_inputs(cmd_text: str) -> Tuple[List[str], List[str]]:
    import shlex

    try:
        tokens = shlex.split(cmd_text, comments=True)
    except ValueError:
        return [cmd_text], []

    inline_texts: List[str] = []
    file_paths: List[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in _G7_INLINE_TEXT_FLAGS and idx + 1 < len(tokens):
            inline_texts.append(tokens[idx + 1])
            idx += 2
            continue
        if tok in _G7_FILE_FLAGS and idx + 1 < len(tokens):
            file_paths.append(tokens[idx + 1])
            idx += 2
            continue
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in _G7_INLINE_TEXT_FLAGS:
                inline_texts.append(val)
            elif flag in _G7_FILE_FLAGS:
                file_paths.append(val)
        idx += 1

    return inline_texts, file_paths


def evaluate_g7_hook(
    payload: Mapping[str, Any],
    cmd_text: str,
    cwd: Optional[str],
    now_ts: float,
    policy_path: Optional[str],
    is_secret_path: Any,
) -> Optional[Dict[str, Any]]:
    """Evaluate G7 Human-Attention Firewall on shell commands triggering human escalation."""
    try:
        policy = load_policy(policy_path=policy_path)
    except Exception as exc:
        return {
            "decision": "deny",
            "reason": f"[G7:ATTENTION_FIREWALL] Fail-closed: invalid triage policy ({type(exc).__name__}: {exc}).",
        }

    if not matches_cli_escalation_trigger(cmd_text, policy=policy):
        return None

    actor_role = infer_actor_role(payload, policy=policy)
    workspace_paths: List[str] = []
    raw_ws = payload.get("workspacePaths")
    if isinstance(raw_ws, Sequence) and not isinstance(raw_ws, (str, bytes)):
        workspace_paths = [str(item) for item in raw_ws if isinstance(item, str)]

    inline_texts, file_paths = extract_g7_escalation_inputs(cmd_text)
    file_contents: List[str] = []
    for fpath in file_paths:
        content, err = safe_read_g7_text_file(
            fpath,
            cwd=cwd,
            workspace_paths=workspace_paths,
            is_secret_path=is_secret_path,
        )
        if err is not None:
            return {
                "decision": "deny",
                "reason": (
                    f"[G7:ATTENTION_FIREWALL] Blocked unsafe escalation file input ({err}). "
                    f"Delegate to coordinator: {policy['suggested_delegate_command']}"
                ),
            }
        if content is not None:
            file_contents.append(content)

    messages = [*inline_texts, *file_contents] or [cmd_text]
    combined_text = "\n".join(messages)
    for message in messages:
        verdict = classify_escalation(message, actor_role=actor_role, policy=policy)
        if verdict["decision"] != DECISION_ESCALATE:
            break

    audit_log_path: Optional[str] = None
    if isinstance(payload.get("triageAuditLog"), str) and str(payload["triageAuditLog"]).strip():
        audit_log_path = str(payload["triageAuditLog"]).strip()
    elif os.environ.get("VESPER_TRIAGE_AUDIT_LOG", "").strip():
        audit_log_path = os.environ["VESPER_TRIAGE_AUDIT_LOG"].strip()

    if audit_log_path:
        try:
            append_audit_event(
                audit_log_path,
                verdict,
                raw_text_for_hash=combined_text,
                source="redline_guard_g7",
                now=now_ts,
            )
        except OSError:
            pass

    if verdict["decision"] != DECISION_ESCALATE:
        return {
            "decision": "deny",
            "reason": (
                f"[G7:ATTENTION_FIREWALL] ({verdict['reason_code']}) {verdict['reason']} "
                f"Suggested coordinator handoff: {verdict['suggested_command']}"
            ),
        }

    return None
