#!/usr/bin/env python3
"""VesperOS Context X-Ray: 10-second zero-write context tax receipt (`07_context/context_xray.py`).

Pure Python 3.9+ stdlib, strictly offline (zero network stdlib imports), read-only across
workspace and host paths (the sole allowed write is an explicit `--svg` target file,
refusing symlinks and writing atomically). Separates disk measurements, local session
telemetry, and recoverable previews honestly.
"""

from __future__ import annotations

import getpass
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from xml.sax.saxutils import escape as _xml_escape

SCHEMA_VERSION = "1.0"
VALID_HOSTS: Tuple[str, ...] = ("auto", "claude-code", "codex", "cursor", "antigravity", "all")
VALID_ASPECTS: Tuple[str, ...] = ("16:9", "4:5")

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_MAX_JSONL_BYTES = 24 * 1024 * 1024
_GIANT_TOOL_BYTES = 16384
_MCP_TOKENS_PER_SERVER = 450
_MEMORY_SLIM_THRESHOLD = 4000

_SECRET_TOKENS = ("secret", "token", "credential")
_SECRET_SUFFIXES = (".pem", ".key", ".p12")
_SECRET_EXACT = frozenset({".env", "wg0.conf"})
_SECRET_DIRS = frozenset({".ssh", ".aws"})

_TOML_MCP_RE = re.compile(r"^\s*\[\s*mcp_servers\.([A-Za-z0-9_.-]+|\"[^\"]+\"|'[^']+')\s*\]\s*(?:#.*)?$")
_ISO_DT_RE = re.compile(r"\b(?:20\d{2}-\d{2}-\d{2}|\d{2}:\d{2}(?::\d{2})?)\b")
_DYN_DATE_RE = re.compile(
    r"(?:(?:^|[\s(*_-])(?:today|updated|last\s+updated|current\s+time|current\s+date)\s*:"
    r"|\$\(date\b|\{\{\s*(?:date|timestamp)\s*\}\}|\$\{DATE\})",
    re.IGNORECASE,
)
_VOLATILE_PREFIX_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*)?(?:status|checkpoint|latest\s+run|progress|current\s+status)\s*:",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
_AT_IMPORT_RE = re.compile(
    r"(?:^|[\s(\[])@(\.?\.?/[A-Za-z0-9_./-]+\.(?:md|markdown|txt)|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.(?:md|markdown|txt))(?=$|[\s),;:\]])"
)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_BULLET_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_TABLE_SEP_RE = re.compile(r"^[\s|:-]+$")


class _ScanBudget:
    def __init__(self, max_seconds: float, max_files: int) -> None:
        self.start = time.monotonic()
        self.max_seconds = max(0.05, float(max_seconds))
        self.deadline = self.start + self.max_seconds
        self.max_files = max(1, int(max_files))
        self.files_scanned = 0
        self.partial = False
        self.coverage_gaps: List[str] = []

    def add_gap(self, msg: str) -> None:
        if msg not in self.coverage_gaps:
            self.coverage_gaps.append(msg)

    def can_continue(self) -> bool:
        if self.files_scanned >= self.max_files:
            self.partial = True
            self.add_gap(f"max_files limit reached ({self.max_files})")
            return False
        if time.monotonic() >= self.deadline:
            self.partial = True
            self.add_gap(f"max_seconds budget reached ({self.max_seconds:.2f}s)")
            return False
        return True

    def record_file(self) -> None:
        self.files_scanned += 1

    def elapsed_ms(self) -> float:
        return round((time.monotonic() - self.start) * 1000.0, 2)


def is_secret_path(path: Path) -> bool:
    """Return True if path matches strict secret/credential exclusion patterns."""
    name = path.name.lower()
    if name in _SECRET_EXACT or name.startswith(".env."):
        return True
    if any(name.endswith(s) for s in _SECRET_SUFFIXES) or any(t in name for t in _SECRET_TOKENS):
        return True
    return any(part.lower() in _SECRET_DIRS for part in path.parts)


def estimate_tokens_from_bytes(raw: bytes) -> int:
    """Heuristic token estimate: ASCII ~4 bytes/tok, non-ASCII/CJK ~2.2 bytes/tok."""
    if not raw:
        return 0
    ascii_b = sum(1 for b in raw if b < 128)
    non_ascii_b = len(raw) - ascii_b
    return max(1, int(round((ascii_b / 4.0) + (non_ascii_b / 2.2))))


def _safe_read_bytes(path: Path, max_bytes: int = _MAX_TEXT_BYTES) -> Optional[bytes]:
    if is_secret_path(path):
        return None
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError:
        return None
    if len(data) > max_bytes or b"\x00" in data[:4096]:
        return None
    return data


def _parse_frontmatter(text: str) -> Dict[str, Any]:
    """Pure-stdlib YAML-subset frontmatter parser for SKILL.md and Cursor .mdc."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    end_idx = next((i for i in range(1, min(len(lines), 120)) if lines[i].strip() in ("---", "...")), -1)
    if end_idx < 0:
        return {}
    out: Dict[str, Any] = {}
    i = 1
    while i < end_idx:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or ":" not in raw:
            i += 1
            continue
        key, rest = raw.split(":", 1)
        k, val = key.strip().lower(), rest.strip()
        if val in ("|", ">", "|-", ">-", "|+", ">+") or val == "":
            blk: List[str] = []
            j = i + 1
            while j < end_idx and (not lines[j] or lines[j][0].isspace()):
                if lines[j].strip():
                    blk.append(lines[j].strip())
                j += 1
            if blk or val != "":
                out[k] = " ".join(blk).strip()
                i = j
                continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        out[k] = val
        i += 1
    return out


def _as_bool(val: Any) -> bool:
    return val if isinstance(val, bool) else (isinstance(val, str) and val.strip().lower() in ("true", "yes", "1", "on"))


def _display_label(path: Path, workspace: Path, home: Path, scope: str) -> str:
    try:
        return path.relative_to(workspace).as_posix() if scope == "workspace" else f"~/{path.relative_to(home).as_posix()}"
    except ValueError:
        return path.name if scope == "workspace" else f"~/{path.name}"


def _host_allowed(target_host: str, requested_host: str) -> bool:
    return requested_host in ("auto", "all") or target_host == requested_host


def _discover_startup_targets(
    workspace: Path, home: Path, host_filter: str, workspace_only: bool
) -> List[Tuple[Path, str, str, str, str]]:
    out: List[Tuple[Path, str, str, str, str]] = []

    def _add(p: Path, host: str, cat: str, scope: str, ev: str) -> None:
        if _host_allowed(host, host_filter) and not is_secret_path(p) and p.is_file():
            out.append((p, host, cat, scope, ev))

    for rel, host, cat, ev in (
        ("CLAUDE.md", "claude-code", "rules", "confirmed_host_autoload"),
        ("CLAUDE.local.md", "claude-code", "rules", "confirmed_host_autoload"),
        (".claude/CLAUDE.md", "claude-code", "rules", "confirmed_host_autoload"),
        ("AGENTS.md", "codex", "rules", "confirmed_host_autoload"),
        ("AGENTS.override.md", "codex", "rules", "confirmed_host_autoload"),
        (".cursorrules", "cursor", "rules", "confirmed_host_autoload"),
        ("GEMINI.md", "antigravity", "rules", "confirmed_host_autoload"),
    ):
        _add(workspace / rel, host, cat, "workspace", ev)
    if host_filter in ("auto", "all"):
        _add(workspace / "SOUL.md", "generic", "rules", "workspace", "candidate_on_disk")
        _add(workspace / "MEMORY.md", "generic", "memory", "workspace", "candidate_on_disk")

    if _host_allowed("cursor", host_filter) and (workspace / ".cursor" / "rules").is_dir():
        try:
            for e in sorted((workspace / ".cursor" / "rules").iterdir(), key=lambda x: x.name):
                if e.suffix.lower() == ".mdc" and e.is_file() and not is_secret_path(e):
                    out.append((e, "cursor", "rules", "workspace", "confirmed_host_autoload"))
        except OSError:
            pass

    if not workspace_only:
        for rel, host in (
            (".claude/CLAUDE.md", "claude-code"),
            (".codex/AGENTS.md", "codex"),
            (".gemini/GEMINI.md", "antigravity"),
            (".gemini/config/GEMINI.md", "antigravity"),
        ):
            _add(home / rel, host, "rules", "host", "confirmed_host_autoload")
        proj_root = home / ".claude" / "projects"
        if _host_allowed("claude-code", host_filter) and proj_root.is_dir():
            try:
                for pdir in sorted(proj_root.iterdir(), key=lambda x: x.name):
                    mf = pdir / "memory" / "MEMORY.md"
                    if mf.is_file() and not is_secret_path(mf):
                        out.append((mf, "claude-code", "memory", "host", "confirmed_host_autoload"))
            except OSError:
                pass
    return out


def _discover_skills(
    workspace: Path, home: Path, host_filter: str, workspace_only: bool, budget: _ScanBudget
) -> Tuple[List[Dict[str, Any]], int]:
    roots: List[Tuple[Path, str, str]] = [
        (workspace / ".claude" / "skills", "claude-code", "workspace"),
        (workspace / ".agents" / "skills", "codex", "workspace"),
        (workspace / "skills", "generic", "workspace"),
    ]
    if not workspace_only:
        roots.extend([
            (home / ".claude" / "skills", "claude-code", "host"),
            (home / ".agents" / "skills", "codex", "host"),
            (home / ".gemini" / "skills", "antigravity", "host"),
            (home / ".codex" / "skills", "codex", "host"),
        ])

    seen_real: Set[str] = set()
    dedup_count = 0
    items: List[Dict[str, Any]] = []
    for base_dir, host, scope in roots:
        if not budget.can_continue() or (host != "generic" and not _host_allowed(host, host_filter)) or not base_dir.is_dir():
            continue
        try:
            children = sorted(base_dir.iterdir(), key=lambda x: x.name)
        except OSError:
            continue
        for child in children:
            if not budget.can_continue():
                break
            skill_md = child / "SKILL.md"
            if not skill_md.is_file() or is_secret_path(skill_md):
                continue
            try:
                rkey = os.path.realpath(str(skill_md))
            except OSError:
                continue
            if rkey in seen_real:
                dedup_count += 1
                continue
            seen_real.add(rkey)
            budget.record_file()
            raw = _safe_read_bytes(skill_md)
            if raw is None:
                continue
            fm = _parse_frontmatter(raw.decode("utf-8", errors="replace"))
            desc = str(fm.get("description") or "").strip()
            dmi = _as_bool(fm.get("disable-model-invocation")) or _as_bool(fm.get("disable_model_invocation"))
            desc_raw = desc.encode("utf-8")
            items.append({
                "rel_or_scope_label": _display_label(skill_md, workspace, home, scope),
                "host": host, "category": "skills", "scope": scope,
                "skill_name": str(fm.get("name") or child.name).strip(),
                "load_evidence": "manual_only_dmi" if dmi else "confirmed_host_autoload",
                "disable_model_invocation": dmi,
                "file_bytes": len(raw),
                "bytes": 0 if dmi else len(desc_raw),
                "est_tokens": 0 if dmi else estimate_tokens_from_bytes(desc_raw),
                "description_bytes": len(desc_raw),
            })
    return items, dedup_count


def _discover_mcp_servers(
    workspace: Path, home: Path, host_filter: str, workspace_only: bool, budget: _ScanBudget
) -> Dict[str, Any]:
    """Read ONLY server names/counts from MCP configs (never env/args/headers/URLs)."""
    targets: List[Tuple[Path, str, str]] = [
        (workspace / ".mcp.json", "claude-code", "workspace"),
        (workspace / ".claude" / "settings.json", "claude-code", "workspace"),
        (workspace / ".claude" / "settings.local.json", "claude-code", "workspace"),
    ]
    if not workspace_only:
        targets.extend([(home / ".claude.json", "claude-code", "host"), (home / ".cursor" / "mcp.json", "cursor", "host")])

    servers: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    sources = 0
    for cfg, host, scope in targets:
        if not budget.can_continue():
            break
        if not _host_allowed(host, host_filter) or not cfg.is_file() or is_secret_path(cfg):
            continue
        budget.record_file()
        raw = _safe_read_bytes(cfg)
        if raw is None:
            continue
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, TypeError):
            continue
        if not isinstance(parsed, dict):
            continue
        sources += 1
        for k in ("mcpServers", "mcp_servers"):
            blk = parsed.get(k)
            if isinstance(blk, dict):
                for name in sorted(blk.keys()):
                    if isinstance(name, str) and name.strip() and (scope, name.strip()) not in seen:
                        seen.add((scope, name.strip()))
                        servers.append({"name": name.strip(), "scope": scope, "host": host})

    if not workspace_only and _host_allowed("codex", host_filter) and budget.can_continue():
        ctoml = home / ".codex" / "config.toml"
        if ctoml.is_file() and not is_secret_path(ctoml):
            budget.record_file()
            raw = _safe_read_bytes(ctoml)
            if raw is not None:
                sources += 1
                for line in raw.decode("utf-8", errors="replace").splitlines():
                    m = _TOML_MCP_RE.match(line)
                    if m:
                        srv = m.group(1).strip().strip("\"'")
                        if srv and ("host", srv) not in seen:
                            seen.add(("host", srv))
                            servers.append({"name": srv, "scope": "host", "host": "codex"})

    return {
        "mcp_server_count": len(servers),
        "mcp_sources_scanned": sources,
        "mcp_servers": servers,
        "mcp_est_tokens": len(servers) * _MCP_TOKENS_PER_SERVER,
        "mcp_estimate_basis": "heuristic_mcp_estimate",
    }


def _analyze_static_text(
    file_records: Sequence[Tuple[Dict[str, Any], Path, str]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Detect exact duplicates, KV-cache breakers, and unresolved relative pointers."""
    clause_hits: Dict[str, List[Tuple[str, str, int, int]]] = {}
    breakers: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []

    for meta, fpath, text in file_records:
        label, scope = meta["rel_or_scope_label"], meta["scope"]
        lines = text.splitlines()
        prefix_cutoff = max(1, (max(1, len(lines)) + 1) // 2)
        in_fence, fence_ch, fence_len = False, "", 0

        for idx, line in enumerate(lines, start=1):
            fm = _FENCE_RE.match(line)
            if fm:
                mk = fm.group(1)
                if not in_fence:
                    in_fence, fence_ch, fence_len = True, mk[0], len(mk)
                elif mk[0] == fence_ch and len(mk) >= fence_len:
                    in_fence = False
                continue
            if in_fence:
                continue

            in_top = idx <= prefix_cutoff
            if _DYN_DATE_RE.search(line):
                breakers.append({"scope_label": label, "scope": scope, "line": idx, "pattern_kind": "dynamic_date_directive", "in_top_prefix": in_top})
            elif _ISO_DT_RE.search(line):
                breakers.append({"scope_label": label, "scope": scope, "line": idx, "pattern_kind": "iso_date_or_timestamp", "in_top_prefix": in_top})
            elif in_top and _VOLATILE_PREFIX_RE.search(line):
                breakers.append({"scope_label": label, "scope": scope, "line": idx, "pattern_kind": "volatile_status_in_prefix", "in_top_prefix": True})

            links = [m.group(1).replace("%20", " ") for m in _MD_LINK_RE.finditer(line)]
            links.extend(m.group(1) for m in _AT_IMPORT_RE.finditer(line))
            for raw_link in links:
                cleaned = raw_link.strip().strip("<>'\"")
                if not cleaned or cleaned.startswith(("#", "/")) or _SCHEME_RE.match(cleaned):
                    continue
                cleaned = cleaned.split("#", 1)[0].split("?", 1)[0].strip()
                if cleaned and "\x00" not in cleaned and not (fpath.parent / cleaned).exists():
                    unresolved.append({"scope_label": label, "scope": scope, "line": idx, "target": cleaned})

            stripped = _BULLET_RE.sub("", line).strip()
            if stripped and not _TABLE_SEP_RE.match(stripped):
                norm = " ".join(stripped.split()).lower()
                if len(norm) >= 24:
                    clause_hits.setdefault(norm, []).append((scope, label, idx, len(line.encode("utf-8"))))

    same_bytes, cross_bytes = 0, 0
    same_refs: List[Dict[str, Any]] = []
    cross_refs: List[Dict[str, Any]] = []
    for hits in clause_hits.values():
        if len(hits) < 2:
            continue
        by_scope: Dict[str, List[Tuple[str, int, int]]] = {}
        for sc, lbl, lno, blen in hits:
            by_scope.setdefault(sc, []).append((lbl, lno, blen))
        for sc, sc_hits in by_scope.items():
            if len(sc_hits) >= 2:
                extra = sum(x[2] for x in sc_hits[1:])
                same_bytes += extra
                same_refs.append({
                    "scope": sc, "count": len(sc_hits), "duplicate_bytes": extra,
                    "locations": [{"label": x[0], "line": x[1]} for x in sc_hits[:6]],
                })
        if "workspace" in by_scope and "host" in by_scope:
            wb = by_scope["workspace"][0][2]
            cross_bytes += wb
            cross_refs.append({
                "overlap_bytes": wb,
                "workspace": {"label": by_scope["workspace"][0][0], "line": by_scope["workspace"][0][1]},
                "host": {"label": by_scope["host"][0][0], "line": by_scope["host"][0][1]},
            })

    return {
        "same_scope_duplicate_bytes": same_bytes,
        "cross_scope_overlap_bytes": cross_bytes,
        "same_scope_clusters": same_refs[:20],
        "cross_scope_clusters": cross_refs[:20],
    }, breakers, unresolved


def _extract_usage_dict(obj: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    for cand in (
        obj.get("usage"),
        obj.get("message", {}).get("usage") if isinstance(obj.get("message"), Mapping) else None,
        obj.get("payload", {}).get("usage") if isinstance(obj.get("payload"), Mapping) else None,
        (obj.get("payload", {}).get("info") or {}).get("last_token_usage")
        if isinstance(obj.get("payload"), Mapping) and isinstance(obj.get("payload", {}).get("info"), Mapping)
        else None,
        obj.get("info", {}).get("last_token_usage") if isinstance(obj.get("info"), Mapping) else None,
    ):
        if isinstance(cand, Mapping):
            return cand
    return None


def _text_block_bytes(val: Any) -> int:
    if isinstance(val, str):
        return len(val.encode("utf-8"))
    if isinstance(val, list):
        return sum(len(b["text"].encode("utf-8")) for b in val if isinstance(b, Mapping) and isinstance(b.get("text"), str))
    return 0


def _inspect_tool_event(obj: Mapping[str, Any]) -> Tuple[int, bool]:
    """Return `(tool_output_bytes, is_error)` without storing any chat/tool text."""
    total_b, is_err = 0, False
    if str(obj.get("type") or "").lower() == "tool_result" or str(obj.get("role") or "").lower() == "tool":
        total_b += _text_block_bytes(obj.get("content"))
        ec = obj.get("exit_code")
        if obj.get("is_error") is True or str(obj.get("status") or "").lower() == "error" or (isinstance(ec, int) and ec != 0):
            is_err = True
    msg = obj.get("message")
    if isinstance(msg, Mapping) and isinstance(msg.get("content"), list):
        for blk in msg["content"]:
            if isinstance(blk, Mapping) and str(blk.get("type") or "").lower() == "tool_result":
                total_b += _text_block_bytes(blk.get("content"))
                if blk.get("is_error") is True:
                    is_err = True
    pl = obj.get("payload")
    if isinstance(pl, Mapping) and str(pl.get("type") or "").lower() == "function_call_output":
        total_b += _text_block_bytes(pl.get("output"))
        ec = pl.get("exit_code")
        if pl.get("is_error") is True or str(pl.get("status") or "").lower() == "error" or (isinstance(ec, int) and ec != 0):
            is_err = True
    return total_b, is_err


def _scan_sessions(
    home: Path, sessions_dir: Optional[Path], days: int, workspace_only: bool,
    no_sessions: bool, est_startup_tokens: int, budget: _ScanBudget,
) -> Dict[str, Any]:
    if no_sessions or (workspace_only and sessions_dir is None):
        return {
            "available": False, "billed_tokens": "unavailable",
            "reason": "disabled_by_flag" if no_sessions else "workspace_only_mode",
            "days": int(days), "sessions_analyzed": 0, "turns_analyzed": 0,
        }

    roots = [Path(sessions_dir).expanduser()] if sessions_dir is not None else [home / ".claude" / "projects", home / ".codex" / "sessions"]
    cutoff = time.time() - max(1, int(days)) * 86400.0
    jsonl_files: List[Tuple[float, Path]] = []
    for root in roots:
        if not budget.can_continue() or not root.is_dir():
            continue
        for dp, dns, fns in os.walk(root):
            dns[:] = sorted(d for d in dns if d not in (".git", "__pycache__", "node_modules"))
            if not budget.can_continue():
                break
            for fn in sorted(fns):
                if not fn.endswith(".jsonl"):
                    continue
                fp = Path(dp) / fn
                if is_secret_path(fp) or fp.is_symlink():
                    continue
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size <= _MAX_JSONL_BYTES and st.st_mtime >= cutoff:
                    jsonl_files.append((st.st_mtime, fp))

    jsonl_files.sort(key=lambda item: item[0], reverse=True)
    sessions = turns = t_in = t_crd = t_ccr = t_out = g_cnt = g_bytes = busts = retries = 0

    for _, jf in jsonl_files:
        if not budget.can_continue():
            break
        budget.record_file()
        f_turns, err_streak, had_data = 0, 0, False
        try:
            with jf.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    if not raw_line.strip():
                        continue
                    try:
                        obj = json.loads(raw_line)
                    except ValueError:
                        continue
                    if not isinstance(obj, Mapping):
                        continue
                    had_data = True
                    usage = _extract_usage_dict(obj)
                    if usage is not None:
                        inp = max(0, int(usage.get("input_tokens") or 0))
                        crd_raw = usage.get("cache_read_input_tokens")
                        crd = max(0, int(crd_raw if crd_raw is not None else (usage.get("cached_input_tokens") or 0)))
                        ccr = max(0, int(usage.get("cache_creation_input_tokens") or 0))
                        outp = max(0, int(usage.get("output_tokens") or 0))
                        if inp or crd or ccr or outp:
                            f_turns += 1
                            turns += 1
                            t_in += inp
                            t_crd += crd
                            t_ccr += ccr
                            t_out += outp
                            if f_turns >= 2 and ccr >= 1000 and crd <= int(ccr * 0.1):
                                busts += 1
                    tb, is_err = _inspect_tool_event(obj)
                    if tb >= _GIANT_TOOL_BYTES:
                        g_cnt += 1
                        g_bytes += tb
                    if is_err:
                        err_streak += 1
                        if err_streak == 2:
                            retries += 1
                    elif tb > 0:
                        err_streak = 0
        except OSError:
            continue
        if had_data:
            sessions += 1

    if sessions == 0:
        return {
            "available": False, "billed_tokens": "unavailable",
            "reason": "no_recent_session_logs_found",
            "days": int(days), "sessions_analyzed": 0, "turns_analyzed": 0,
        }

    return {
        "available": True, "days": int(days),
        "sessions_analyzed": sessions, "turns_analyzed": turns,
        "total_input_tokens": t_in, "total_cache_read_tokens": t_crd,
        "total_cache_creation_tokens": t_ccr, "total_output_tokens": t_out,
        "cache_hit_ratio": round(t_crd / max(1, t_in + t_crd + t_ccr), 4),
        "giant_tool_output_count": g_cnt, "giant_tool_output_bytes": g_bytes,
        "cache_bust_events": busts, "retry_loop_signals": retries,
        "projected_startup_repeat_tokens": est_startup_tokens * turns,
        "projection_basis": "est_startup_tokens * turns_analyzed",
    }


def _compute_grade(score: int) -> str:
    return next((g for t, g in ((95, "A+"), (85, "A"), (70, "B"), (55, "C"), (40, "D")) if score >= t), "F")


def _build_recoverable_preview(ds: Mapping[str, Any], st: Mapping[str, Any]) -> Dict[str, Any]:
    score = 100
    deductions: List[Dict[str, Any]] = []

    def _deduct(reason: str, pts: int) -> None:
        nonlocal score
        if pts > 0:
            score -= pts
            deductions.append({"reason": reason, "points": pts})

    est_tok = int(ds["est_startup_tokens"])
    exact_b = int(ds["exact_startup_bytes"])
    mcp_cnt, mcp_tok = int(ds["mcp"]["mcp_server_count"]), int(ds["mcp"]["mcp_est_tokens"])

    for thresh, pts, label in ((12000, 35, "gt_12000"), (8000, 25, "gt_8000"), (5000, 15, "gt_5000"), (2500, 8, "gt_2500"), (1200, 3, "gt_1200")):
        if est_tok > thresh:
            _deduct(f"startup_tokens_{label}", pts)
            break
    dup_b = int(ds["duplicates"]["same_scope_duplicate_bytes"]) + int(ds["duplicates"]["cross_scope_overlap_bytes"])
    dup_r = dup_b / max(1, exact_b)
    for thresh, pts, label in ((0.25, 20, "duplicate_ratio_ge_25pct"), (0.15, 12, "duplicate_ratio_ge_15pct"), (0.05, 6, "duplicate_ratio_ge_5pct")):
        if dup_r >= thresh:
            _deduct(label, pts)
            break
    else:
        if dup_b > 0:
            _deduct("duplicate_rules_present", 2)
    elig_mem = [{"label": f["rel_or_scope_label"], "bytes": int(f["bytes"]), "scope": f["scope"]}
                for f in ds["files"] if f["category"] == "memory" and int(f["bytes"]) > _MEMORY_SLIM_THRESHOLD]
    excess_mem = sum(max(0, m["bytes"] - 3500) for m in elig_mem)
    _deduct("bloated_memory_files", min(20, len(elig_mem) * 8))
    breakers = ds["cache_breakers"]
    top_cb = sum(1 for b in breakers if b.get("in_top_prefix"))
    _deduct("kv_cache_breakers", min(15, top_cb * 5 + (len(breakers) - top_cb) * 2))
    for thresh, pts, label in ((10, 15, "mcp_servers_gt_10"), (5, 8, "mcp_servers_gt_5"), (2, 3, "mcp_servers_gt_2")):
        if mcp_cnt > thresh:
            _deduct(label, pts)
            break

    if st.get("available"):
        _deduct("giant_tool_outputs", min(10, int(st.get("giant_tool_output_count") or 0) * 2))
        _deduct("session_cache_busts", min(10, int(st.get("cache_bust_events") or 0) * 3))
        _deduct("retry_loop_signals", min(5, int(st.get("retry_loop_signals") or 0) * 2))

    score = max(0, min(100, score))
    dmi_cands = sum(1 for s in ds["skills"] if not s["disable_model_invocation"] and int(s["bytes"]) > 0)
    act_skill_b = sum(int(s["bytes"]) for s in ds["skills"] if not s["disable_model_invocation"])
    rec_b = excess_mem + dup_b + int(act_skill_b * 0.5)
    headroom = round(min(45.0, (rec_b / max(1, exact_b + act_skill_b)) * 35.0), 1) if rec_b else 0.0

    return {
        "score": score, "grade": _compute_grade(score), "deductions": deductions,
        "turn0_window_200k_pct": round((est_tok + mcp_tok) / 200000.0 * 100.0, 2),
        "eligible_memory_files": elig_mem, "eligible_duplicate_bytes": dup_b,
        "cache_bust_count": len(breakers), "manual_dmi_candidates_count": dmi_cands,
        "est_5h_turn_headroom_gain_pct": headroom, "headroom_estimate_basis": "heuristic_estimate",
    }


def _anonymize_report(report: Mapping[str, Any], workspace: Path, home: Path) -> Dict[str, Any]:
    """Produce a strictly share-safe copy with zero absolute paths, usernames, or repo names."""
    data = json.loads(json.dumps(report))
    data["share_safe"] = True
    data["target_label"] = "workspace"
    label_map: Dict[str, str] = {}
    counts: Dict[str, int] = {}

    def _anon(scope: str, cat: str, orig: str) -> str:
        if orig not in label_map:
            k = f"{scope}_{cat}"
            counts[k] = counts.get(k, 0) + 1
            label_map[orig] = f"{k}#{counts[k]}"
        return label_map[orig]

    ds = data["disk_static"]
    for f in ds["files"]:
        f["rel_or_scope_label"] = _anon(f["scope"], f["category"], f["rel_or_scope_label"])
    for idx, sk in enumerate(ds["skills"], start=1):
        sk["rel_or_scope_label"] = _anon(sk["scope"], "skills", sk["rel_or_scope_label"])
        sk["skill_name"] = f"skill_{idx}"
    for idx, srv in enumerate(ds["mcp"]["mcp_servers"], start=1):
        srv["name"] = f"mcp_server_{idx}"
    for cl in ds["duplicates"]["same_scope_clusters"]:
        for loc in cl["locations"]:
            loc["label"] = label_map.get(loc["label"], f"{cl['scope']}_rules")
    for cl in ds["duplicates"]["cross_scope_clusters"]:
        cl["workspace"]["label"] = label_map.get(cl["workspace"]["label"], "workspace_rules")
        cl["host"]["label"] = label_map.get(cl["host"]["label"], "host_rules")
    for cb in ds["cache_breakers"]:
        cb["scope_label"] = label_map.get(cb["scope_label"], f"{cb['scope']}_rules")
    for idx, ptr in enumerate(ds["unresolved_pointers"], start=1):
        ptr["scope_label"] = label_map.get(ptr["scope_label"], f"{ptr['scope']}_rules")
        ptr["target"] = f"unresolved_ref_{idx}"
    for mf in data["recoverable_preview"]["eligible_memory_files"]:
        mf["label"] = label_map.get(mf["label"], f"{mf['scope']}_memory")

    tokens = sorted(
        {t.strip() for t in (str(workspace), str(workspace.resolve()), str(home), str(home.resolve()),
                             workspace.name, getpass.getuser(), os.environ.get("USER", ""), os.environ.get("LOGNAME", ""))
         if len(t.strip()) >= 2},
        key=len, reverse=True,
    )

    def _scrub(obj: Any) -> Any:
        if isinstance(obj, str):
            for tok in tokens:
                if tok in obj:
                    obj = obj.replace(tok, "<redacted>")
            return obj
        if isinstance(obj, list):
            return [_scrub(x) for x in obj]
        if isinstance(obj, dict):
            return {k: _scrub(v) for k, v in obj.items()}
        return obj

    return _scrub(data)


def render_svg_card(share_report: Mapping[str, Any], aspect: str = "16:9") -> str:
    """Render a standalone dark-theme high-contrast SVG card from an anonymized report."""
    if aspect not in VALID_ASPECTS:
        raise ValueError(f"Unsupported SVG aspect {aspect!r}; expected one of {VALID_ASPECTS}")
    is_tall = aspect == "4:5"
    w, h = (1080, 1350) if is_tall else (1200, 675)
    ds, st, rp = share_report["disk_static"], share_report["session_telemetry"], share_report["recoverable_preview"]
    score, grade = int(rp["score"]), str(rp["grade"])
    gcol = "#3FB950" if score >= 85 else ("#D29922" if score >= 55 else "#F85149")
    dmi_cnt = sum(1 for s in ds["skills"] if s["disable_model_invocation"])

    if st.get("available"):
        s_rows = [
            f"{st['sessions_analyzed']} sessions / {st['turns_analyzed']} turns ({st['days']}d)",
            f"Cache hit: {st['cache_hit_ratio']*100:.1f}% | Giant tools: {st['giant_tool_output_count']} | Busts: {st['cache_bust_events']}",
            f"Projected startup repeat: ~{st['projected_startup_repeat_tokens']:,} est tok",
        ]
    else:
        s_rows = ["Local session telemetry: unavailable", "Billed tokens: unavailable (disk-only scan)",
                  "Run without --no-sessions on a host with logs for telemetry"]

    def _txt(x: int, y: int, body: str, size: int = 20, fill: str = "#F0F6FC", weight: str = "400") -> str:
        return (f'<text x="{x}" y="{y}" fill="{fill}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" '
                f'font-size="{size}" font-weight="{weight}">{_xml_escape(body)}</text>')

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        f'<rect width="{w}" height="{h}" fill="#0D1117" rx="18"/>',
        f'<rect x="28" y="28" width="{w-56}" height="{h-56}" fill="#161B22" stroke="#30363D" stroke-width="2" rx="14"/>',
        _txt(64, 90, "VesperOS Context X-Ray Receipt", 34, "#F0F6FC", "700"),
        _txt(64, 126, f"Zero-Write Offline Audit | Share-Safe | Scan {share_report['elapsed_ms']} ms", 17, "#8B949E"),
        f'<rect x="{w-230}" y="54" width="166" height="92" fill="#0D1117" stroke="{gcol}" stroke-width="3" rx="12"/>',
        _txt(w - 204, 108, f"{grade}  {score}", 36, gcol, "700"),
        _txt(w - 204, 134, "BLOAT GRADE", 14, "#8B949E", "600"),
    ]
    l1_rows = [
        f"Startup Disk: {int(ds['exact_startup_bytes']):,} B (~{int(ds['est_startup_tokens']):,} est tok)",
        f"Skills: {len(ds['skills'])} unique ({dmi_cnt} manual DMI)",
        f"MCP Servers: {ds['mcp']['mcp_server_count']} (~{ds['mcp']['mcp_est_tokens']:,} heuristic tok)",
        f"Duplicates: {int(rp['eligible_duplicate_bytes']):,} B | Cache Breakers: {rp['cache_bust_count']}",
    ]
    l3_rows = [
        f"Turn-0 Share (200k window): {rp['turn0_window_200k_pct']:.2f}%",
        f"Slim-Eligible Memory (>4000 B): {len(rp['eligible_memory_files'])}",
        f"Manual DMI Candidates: {rp['manual_dmi_candidates_count']}",
        f"Est. 5h Headroom Gain: +{rp['est_5h_turn_headroom_gain_pct']:.1f}% (heuristic)",
    ]

    panels = (
        [(64, 180, w - 128, 300, "LEDGER 1: DISK STATIC (EXACT + HEURISTIC)", l1_rows, 48, 21),
         (64, 510, w - 128, 250, "LEDGER 2: LOCAL SESSION TELEMETRY", s_rows, 48, 21),
         (64, 790, w - 128, 320, "LEDGER 3: RECOVERABLE PREVIEW", l3_rows, 48, 21)]
        if is_tall else
        [(64, 172, 520, 230, "LEDGER 1: DISK STATIC (EXACT + HEURISTIC)", l1_rows, 36, 18),
         (612, 172, 524, 230, "LEDGER 3: RECOVERABLE PREVIEW", l3_rows, 36, 18),
         (64, 424, 1072, 148, "LEDGER 2: LOCAL SESSION TELEMETRY", s_rows, 32, 17)]
    )
    for bx, by, bw, bh, title, rows, step, fsz in panels:
        parts.append(f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" fill="#0D1117" stroke="#30363D" stroke-width="1.5" rx="10"/>')
        parts.append(_txt(bx + 22, by + 38, title, 16 if not is_tall else 18, "#58A6FF", "700"))
        for idx, row in enumerate(rows):
            parts.append(_txt(bx + 22, by + (86 if is_tall else 76) + idx * step, row, fsz, "#E6EDF3"))

    parts.append(_txt(64, h - (72 if is_tall else 59), "Next: vesper slim memory MEMORY.md --plan | vesper xray --share --svg card.svg", 16, "#8B949E"))
    parts.append("</svg>\n")
    return "\n".join(parts)


def write_svg_atomic(out_path: Path, svg_text: str) -> str:
    """Atomically write SVG refusing symlink destinations."""
    dest = Path(out_path).expanduser()
    if os.path.islink(dest) or (dest.exists() and dest.is_dir()):
        raise ValueError(f"Refusing invalid SVG destination: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vesper_xray_", suffix=".svg.tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(svg_text)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.islink(dest):
            raise ValueError(f"Refusing symlink destination: {dest}")
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return str(dest)


def format_terminal_receipt(report: Mapping[str, Any]) -> str:
    """Render crisp pure-English ASCII receipt distinguishing exact bytes, heuristics, and logs."""
    ds, st, rp = report["disk_static"], report["session_telemetry"], report["recoverable_preview"]
    bar, sep = "+" + "=" * 74 + "+", "+" + "-" * 74 + "+"
    _r = lambda t: f"| {t[:72]:<72} |"
    lines = [
        bar,
        _r(f"VESPER CONTEXT X-RAY RECEIPT   Grade: {rp['grade']} ({rp['score']}/100)   {report['elapsed_ms']} ms"),
        sep,
        _r(f"Scope: {report['target_label']} | Host: {report['host']} | Share-Safe: {report['share_safe']}"),
    ]
    if report.get("partial"):
        lines.append(_r(f"WARNING PARTIAL SCAN: {', '.join(report.get('coverage_gaps', []))[:52]}"))
    lines.extend([
        sep,
        _r("LEDGER 1 - DISK STATIC (Exact Bytes vs Heuristic Token Estimates)"),
        _r(f"  Startup files: {len(ds['files'])} files | {ds['exact_startup_bytes']:,} B exact (~{ds['est_startup_tokens']:,} est tok)"),
        _r(f"  Skills: {len(ds['skills'])} unique (dedup={ds['skill_symlink_dedup_count']}) | {ds['skill_injected_bytes']:,} B autoload"),
        _r(f"  MCP servers: {ds['mcp']['mcp_server_count']} (~{ds['mcp']['mcp_est_tokens']:,} heuristic_mcp_estimate tok; off-disk)"),
        _r(f"  Duplicates: same {ds['duplicates']['same_scope_duplicate_bytes']:,} B | cross {ds['duplicates']['cross_scope_overlap_bytes']:,} B"),
        _r(f"  KV-Cache breakers: {len(ds['cache_breakers'])} | Unresolved links: {len(ds['unresolved_pointers'])}"),
        sep,
        _r("LEDGER 2 - LOCAL SESSION TELEMETRY (Optional Numeric Counters Only)"),
    ])
    if st.get("available"):
        lines.extend([
            _r(f"  Analyzed: {st['sessions_analyzed']} sessions, {st['turns_analyzed']} turns (last {st['days']}d)"),
            _r(f"  Tokens: in={st['total_input_tokens']:,} cache_rd={st['total_cache_read_tokens']:,} cache_wr={st['total_cache_creation_tokens']:,}"),
            _r(f"  Cache hit: {st['cache_hit_ratio']*100:.1f}% | Giant tools: {st['giant_tool_output_count']} | Busts: {st['cache_bust_events']} | Retries: {st['retry_loop_signals']}"),
            _r(f"  Projected startup repeat: ~{st['projected_startup_repeat_tokens']:,} tok (projection)"),
        ])
    else:
        lines.append(_r(f"  Billed tokens: unavailable ({st.get('reason', 'no logs')})"))
    next_mem = rp["eligible_memory_files"][0]["label"] if rp["eligible_memory_files"] else "MEMORY.md"
    lines.extend([
        sep,
        _r("LEDGER 3 - RECOVERABLE PREVIEW & NEXT STEPS"),
        _r(f"  Turn-0 200k window: {rp['turn0_window_200k_pct']:.2f}% | Est 5h headroom: +{rp['est_5h_turn_headroom_gain_pct']:.1f}% (heuristic)"),
        _r(f"  Slim-eligible memory (>4000 B): {len(rp['eligible_memory_files'])} | Manual DMI candidates: {rp['manual_dmi_candidates_count']}"),
        _r(f"  Next: vesper slim memory {next_mem} --plan"),
        _r("  Share: vesper xray --share --svg context_card.svg"),
        bar,
    ])
    return "\n".join(lines)


def run_xray(
    path: Optional[Path] = None, *, days: int = 7, host: str = "auto",
    workspace_only: bool = False, no_sessions: bool = False, sessions_dir: Optional[Path] = None,
    share: bool = False, svg_out: Optional[Path] = None, svg_aspect: str = "16:9",
    max_seconds: float = 8.0, max_files: int = 500, home_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute read-only Context X-Ray across workspace, host config, and optional local logs."""
    if host not in VALID_HOSTS:
        raise ValueError(f"Unsupported --host {host!r}; expected one of {VALID_HOSTS}")
    if svg_aspect not in VALID_ASPECTS:
        raise ValueError(f"Unsupported --svg-aspect {svg_aspect!r}; expected one of {VALID_ASPECTS}")
    workspace = Path(path or ".").expanduser().resolve()
    if not workspace.is_dir():
        raise FileNotFoundError(f"Workspace path is not an existing directory: {workspace}")
    home = Path(home_dir).expanduser().resolve() if home_dir is not None else Path.home().resolve()

    budget = _ScanBudget(max_seconds=max_seconds, max_files=max_files)
    file_entries: List[Dict[str, Any]] = []
    text_records: List[Tuple[Dict[str, Any], Path, str]] = []
    seen_real: Set[str] = set()
    exact_bytes = est_tokens = 0

    for fpath, fhost, cat, scope, load_ev in _discover_startup_targets(workspace, home, host, workspace_only):
        if not budget.can_continue():
            break
        try:
            rkey = os.path.realpath(str(fpath))
        except OSError:
            continue
        if rkey in seen_real:
            continue
        seen_real.add(rkey)
        budget.record_file()
        raw = _safe_read_bytes(fpath)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")
        if fpath.suffix.lower() == ".mdc":
            fm = _parse_frontmatter(text)
            if "alwaysapply" in fm and not _as_bool(fm.get("alwaysapply")):
                load_ev = "candidate_on_disk"
        f_est = estimate_tokens_from_bytes(raw)
        meta = {
            "rel_or_scope_label": _display_label(fpath, workspace, home, scope),
            "host": fhost, "category": cat, "scope": scope, "load_evidence": load_ev,
            "bytes": len(raw), "lines": len(text.splitlines()), "est_tokens": f_est,
            "token_estimate_basis": "heuristic_bytes_div_4_ascii_2.2_cjk",
        }
        file_entries.append(meta)
        text_records.append((meta, fpath, text))
        exact_bytes += len(raw)
        est_tokens += f_est

    skills, skill_dedup = _discover_skills(workspace, home, host, workspace_only, budget)
    sk_b = sum(int(s["bytes"]) for s in skills)
    sk_tok = sum(int(s["est_tokens"]) for s in skills)
    mcp_info = _discover_mcp_servers(workspace, home, host, workspace_only, budget)
    dup_info, breakers, unresolved = _analyze_static_text(text_records)

    total_est = est_tokens + sk_tok
    disk_static = {
        "files": file_entries, "skills": skills, "skill_symlink_dedup_count": skill_dedup,
        "exact_startup_bytes": exact_bytes, "est_startup_tokens": total_est,
        "skill_injected_bytes": sk_b, "skill_injected_est_tokens": sk_tok,
        "token_estimate_basis": "heuristic_bytes_div_4_ascii_2.2_cjk",
        "mcp": mcp_info, "duplicates": dup_info, "cache_breakers": breakers, "unresolved_pointers": unresolved,
    }
    sess = _scan_sessions(home, sessions_dir, days, workspace_only, no_sessions, total_est, budget)
    rec = _build_recoverable_preview(disk_static, sess)
    raw_report: Dict[str, Any] = {
        "ok": True, "schema_version": SCHEMA_VERSION, "host": host, "workspace_only": bool(workspace_only),
        "share_safe": False, "target_label": workspace.name or ".", "elapsed_ms": budget.elapsed_ms(),
        "files_scanned": budget.files_scanned, "partial": budget.partial, "coverage_gaps": list(budget.coverage_gaps),
        "disk_static": disk_static, "session_telemetry": sess, "recoverable_preview": rec,
    }
    anon = _anonymize_report(raw_report, workspace, home) if (share or svg_out is not None) else None
    out: Dict[str, Any] = anon if share and anon is not None else raw_report
    if svg_out is not None:
        assert anon is not None
        written = write_svg_atomic(Path(svg_out), render_svg_card(anon, aspect=svg_aspect))
        out["svg_written"] = Path(written).name if share else written
        out["svg_aspect"] = svg_aspect
    return out
