#!/usr/bin/env python3
"""VesperOS Mechanical Displacement Receipt (`05_engines/rule_receipt.py`).
Pure Python 3.9+ stdlib, pure ASCII, read-only 3-bucket prose audit & 0600 dark SVG.
"""

from __future__ import annotations

import importlib.util, json, os, re, stat, sys, tempfile, threading
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

REPO_ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH, MAX_HOST_RULE_BYTES = REPO_ROOT / "01_contracts" / "builtin_mechanical_catalog.json", 131072
WORKSPACE_RULE_PATHS: Tuple[str, ...] = (
    "CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md", "AGENTS.override.md",
    ".cursorrules", ".windsurfrules", "GEMINI.md", ".github/copilot-instructions.md",
)
GLOBAL_RULE_SPECS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("~/.claude/CLAUDE.md", (".claude", "CLAUDE.md")), ("~/.codex/AGENTS.md", (".codex", "AGENTS.md")),
    ("~/.gemini/GEMINI.md", (".gemini", "GEMINI.md")), ("~/.gemini/config/GEMINI.md", (".gemini", "config", "GEMINI.md")),
)
_PREVIEW_IDS: Tuple[str, ...] = (
    "G1:SECRET_ACCESS_BLOCKED", "G2:OUTBOUND_DENIED_UNATTENDED", "G3:DESTRUCTIVE_MUTATION_BLOCKED",
    "G5:HEAVY_CMD_FOLD_REWRITE", "G6:PROTECTED_CONSTITUTION_LOCKED", "STOP_QA:NO_MANUAL_SHIRK",
    "RET:RETRY_BREAKER_EXIT_125", "UI:READONLY_GET_ZERO_WRITE",
)
_RULE_ID_RE, _VALID_STATUSES = re.compile(r"^[A-Za-z0-9._-]+$"), frozenset({"pending", "verified", "drifted", "rejected"})
_FENCE_RE, _HEADING_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$"), re.compile(r"^\s*#{1,6}\s+\S")
_BULLET_RE, _TABLE_SEP_RE = re.compile(r"^(\s*)(?:[-*+]|\d+[.)])\s+\S"), re.compile(r"^\s*\|[\s:|-]+\|\s*$")
_EXC_CONT_RE = re.compile(
    r"(?i)^\s*(?:(?:unless|except|only\s+(?:when|if)|whitelist|allowlist)\b"
    r"|\u9664\u975e|\u9664\u4e86|\u4ec5\u5728|\u4ec5\u5f53|\u767d\u540d\u5355)"
)
_EXCEPTION_GUARD_RE = re.compile(r"(?i)(?:\b(?:unless|except|only\s+when|only\s+if|whitelist|allowlist)\b|\u9664\u975e|\u9664\u4e86|\u4ec5\u5728|\u4ec5\u5f53|\u9664\u5916|\u767d\u540d\u5355|\u4f8b\u5916)")
_TASTE_GUARD_RE = re.compile(r"(?i)(?:\b(?:prefer|idiomatic|architecture|clean\s+code)\b|\u54c1\u5473|\u4f18\u96c5|\u5c3d\u91cf)")
_BUILTIN_CUE_RE = re.compile(r"(?i)(?:\b(?:never|do\s+not|don't|must\s+not|shall\s+not|forbid|forbidden|prohibit|prohibited|disallow|disallowed|ban|banned|stop\s+(?:retrying\s+)?after|no\s+manual\s+steps|no\s+unattended)\b|\u4e25\u7981|\u7981|\u4e0d\u5f97(?!\u4e0d)|\u4e0d\u8981|\u5207\u52ff|\u7edd\u4e0d|\u4e0d\u5141\u8bb8|\u4e0d\u51c6|\u8fde\u8d25.{0,8}\u505c\u624b)")
_THRESHOLD_RE = re.compile(r"(?i)(?:<=|>=|\bmax(?:imum)?\s+\d+|\bmin(?:imum)?\s+\d+|\b\d+\s*(?:bytes?|kb|mb|lines?)\b)")

_LOAD_LOCK = sys.__dict__.setdefault("_vesper_mod_load_lock", threading.RLock())

def _load_sibling(alias: str, fname: str) -> ModuleType:
    with _LOAD_LOCK:
        if alias in sys.modules: return sys.modules[alias]
        spec = importlib.util.spec_from_file_location(alias, str(Path(__file__).resolve().parent / fname))
        if spec is None or spec.loader is None: raise ImportError(f"Unable to load {fname}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[alias] = mod
        spec.loader.exec_module(mod)
        return mod

class InvalidRuleFileError(ValueError):
    exit_code = 2


def _resolve_home_dir() -> Path:
    ov = os.environ.get("VESPER_HOME_OVERRIDE", "").strip()
    if ov:
        return Path(ov).expanduser()
    hm = os.environ.get("HOME", "").strip()
    if hm:
        return Path(hm).expanduser()
    return Path.home()


def _expand_tilde(p: Union[str, Path]) -> Path:
    s = str(p)
    if s == "~":
        return _resolve_home_dir()
    if s.startswith("~/"):
        return _resolve_home_dir() / s[2:]
    return Path(s)


def _ensure_no_symlink_components_py(path: Path) -> None:
    abs_p = path if path.is_absolute() else (Path.cwd() / path)
    parts = abs_p.parts
    acc = Path(parts[0])
    for idx, part in enumerate(parts[1:], 1):
        if part == "..":
            raise InvalidRuleFileError(f"Refusing parent traversal in rule path: {path}")
        if part == ".":
            continue
        acc = acc / part
        is_leaf = idx == len(parts) - 1
        if sys.platform == "darwin" and not is_leaf and str(acc) in ("/tmp", "/var"):
            continue
        try:
            st = os.lstat(acc)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise InvalidRuleFileError(f"Refusing symlink component '{acc}' in rule path: {path}")


def _active_version() -> str:
    v_py = REPO_ROOT / "vesper.py"
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', v_py.read_text(encoding="utf-8"), re.M) if v_py.is_file() else None
    return m.group(1) if m else "0.0.16"

def _read_regular_utf8_nofollow(base: Path, rel_parts: Sequence[str], max_bytes: int) -> Optional[Tuple[bytes, Tuple[int, int]]]:
    cur = base
    for part in rel_parts:
        cur = cur / part
        if os.path.islink(cur): return None
    try: fd = os.open(str(cur), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError: return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes: return None
        chunks, rem = [], max_bytes + 1
        while rem > 0:
            buf = os.read(fd, min(65536, rem))
            if not buf: break
            chunks.append(buf); rem -= len(buf)
        raw = b"".join(chunks)
        return None if (len(raw) > max_bytes or b"\x00" in raw or raw.decode("utf-8") is None) else (raw, (int(st.st_dev), int(st.st_ino)))
    except (OSError, UnicodeDecodeError): return None
    finally: os.close(fd)

def load_builtin_catalog(catalog_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    doc = json.loads((catalog_path or CATALOG_PATH).read_text(encoding="utf-8"))
    locks = doc.get("locks") if isinstance(doc, dict) and doc.get("schema_version") == "1.0" else None
    if not isinstance(locks, list): raise ValueError("Invalid builtin_mechanical_catalog.json schema")
    return [dict(item) for item in locks if isinstance(item, dict)]

def resolve_optional_ledger(workspace: Union[str, Path], explicit_ledger: Optional[Union[str, Path]] = None, *, workspace_only: bool = False) -> Dict[str, Any]:
    ws = _expand_tilde(workspace)
    home = _resolve_home_dir()
    inv = lambda p, w: {"ledger_status": "invalid", "ledger_path": p, "verified_custom_g8": 0, "draft_pending_g8": 0, "warning": w}
    if explicit_ledger is not None: cands = [_expand_tilde(explicit_ledger)]
    else:
        cands = [ws / ".vesper" / "rule_ledger.json", ws / "rule_ledger.json"]
        if not workspace_only:
            xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
            cfg = _expand_tilde(xdg) if xdg else (home / ".config")
            cands.extend([cfg / "vesper" / "rule_ledger.json", home / ".vesper" / "rule_ledger.json"])
    for cand in cands:
        try: lst = os.lstat(cand)
        except OSError:
            if explicit_ledger is not None: return inv(cand.name, "Explicit --ledger file not found or unreadable.")
            continue
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode): return inv(cand.name, "Ledger path must be a regular non-symlink file.")
        loaded = _read_regular_utf8_nofollow(cand.parent, (cand.name,), MAX_HOST_RULE_BYTES * 4)
        if loaded is None: return inv(cand.name, "Ledger file unreadable or exceeds size cap.")
        try:
            doc = json.loads(loaded[0].decode("utf-8"))
            rules = doc.get("rules") if isinstance(doc, dict) and doc.get("schema_version") == "1.0" else None
            if not isinstance(rules, list): raise ValueError("missing schema_version 1.0 or rules array")
            verified = draft = 0
            for r in rules:
                if not isinstance(r, dict) or not _RULE_ID_RE.fullmatch(str(r.get("rule_id", ""))) or not isinstance(r.get("codifiable"), bool):
                    raise ValueError("invalid rule entry in ledger")
                status = r.get("status")
                if r["codifiable"] and (not isinstance(status, str) or status not in _VALID_STATUSES):
                    raise ValueError("invalid codifiable rule status")
                verified += int(r["codifiable"] and status == "verified")
                draft += int(r["codifiable"] and status == "pending")
            return {"ledger_status": "ok", "ledger_path": cand.name, "verified_custom_g8": verified, "draft_pending_g8": draft, "warning": None}
        except ValueError as exc: return inv(cand.name, f"Invalid rule_ledger.json ignored ({exc}).")
    return {"ledger_status": "absent", "ledger_path": None, "verified_custom_g8": 0, "draft_pending_g8": 0, "warning": None}

def _extract_file_clauses(label: str, raw: bytes) -> Tuple[List[Dict[str, Any]], Dict[int, int]]:
    raw_lines = raw.splitlines(keepends=True)
    line_bytes, lines = {idx + 1: len(b) for idx, b in enumerate(raw_lines)}, [b.decode("utf-8").rstrip("\r\n") for b in raw_lines]
    clauses, fence, i, n = [], "", 0, len(lines)
    while i < n:
        ln, stripped = lines[i], lines[i].strip()
        fm = _FENCE_RE.match(ln)
        if fm:
            mk, suf = fm.groups()
            fence = "" if (fence and mk[0] == fence[0] and len(mk) >= len(fence) and not suf.strip()) else (fence or (mk if (mk[0] == "~" or "`" not in suf) else ""))
            i += 1; continue
        if fence or not stripped or stripped.startswith("<!--") or stripped in ("---", "***") or _HEADING_RE.match(stripped) or _TABLE_SEP_RE.match(stripped):
            i += 1; continue
        bm, start, j = _BULLET_RE.match(ln), i, i + 1
        if bm:
            base_ind = len(bm.group(1))
            while j < n and lines[j].strip() and not _FENCE_RE.match(lines[j]) and not _HEADING_RE.match(lines[j].strip()) and not _BULLET_RE.match(lines[j]) and (len(lines[j]) - len(lines[j].lstrip(" \t")) > base_ind): j += 1
        else:
            while j < n and lines[j].strip() and not _FENCE_RE.match(lines[j]) and not _HEADING_RE.match(lines[j].strip()) and not _BULLET_RE.match(lines[j]) and _EXC_CONT_RE.match(lines[j]): j += 1
        cleaned = re.sub(r"\s+", " ", " ".join(s.strip() for s in lines[start:j] if s.strip())).strip()
        if len(cleaned) >= 3:
            clauses.append({"file": label, "line_start": start + 1, "line_end": j, "byte_size": sum(line_bytes[k] for k in range(start + 1, j + 1)), "text": cleaned})
        i = j
    return clauses, line_bytes

def _normalize_explicit_file_label(raw_arg: Path, resolved_cand: Path, ws_abs: Path) -> str:
    if not raw_arg.is_absolute() and ".." not in raw_arg.parts:
        clean_parts = [p for p in raw_arg.parts if p not in ("", ".")]
        if clean_parts:
            return "/".join(clean_parts)
    try:
        rel = resolved_cand.relative_to(ws_abs)
        rel_parts = [p for p in rel.parts if p not in ("", ".")]
        if rel_parts:
            return "/".join(rel_parts)
    except ValueError:
        pass
    return resolved_cand.name or "RULE.md"


def _scan_explicit_files(workspace: Union[str, Path], explicit_files: Sequence[Union[str, Path]]) -> Dict[str, Any]:
    ws_exp = _expand_tilde(workspace)
    ws_abs = ws_exp if ws_exp.is_absolute() else (Path.cwd() / ws_exp)
    seen_inodes, files, all_clauses, line_map, total_b = set(), [], [], {}, 0
    for item in explicit_files:
        raw_p = Path(item)
        exp_p = _expand_tilde(raw_p)
        cand = exp_p if exp_p.is_absolute() else (ws_abs / exp_p)
        _ensure_no_symlink_components_py(cand)
        try:
            lst = os.lstat(cand)
        except OSError as exc:
            raise InvalidRuleFileError(f"Rule file not found: {raw_p}") from exc
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            raise InvalidRuleFileError(f"Rule file must be a regular non-symlink file: {raw_p}")
        loaded = _read_regular_utf8_nofollow(cand.parent, (cand.name,), MAX_HOST_RULE_BYTES)
        if loaded is None:
            raise InvalidRuleFileError(f"Rule file exceeds {MAX_HOST_RULE_BYTES} bytes or is not valid UTF-8 text: {raw_p}")
        if loaded[1] in seen_inodes:
            continue
        seen_inodes.add(loaded[1])
        label = _normalize_explicit_file_label(raw_p, cand, ws_abs)
        total_b += len(loaded[0])
        f_clauses, f_lbytes = _extract_file_clauses(label, loaded[0])
        files.append({"file": label, "bytes": len(loaded[0]), "clauses": len(f_clauses)})
        all_clauses.extend(f_clauses)
        for lno, bsz in f_lbytes.items():
            line_map[(label, lno)] = bsz
    return {"files": files, "clauses": all_clauses, "line_bytes": line_map, "turn0_total_bytes": total_b}


def scan_host_prose_rules(workspace: Union[str, Path], *, workspace_only: bool = False, explicit_files: Optional[Sequence[Union[str, Path]]] = None) -> Dict[str, Any]:
    if explicit_files:
        return _scan_explicit_files(workspace, explicit_files)
    ws = _expand_tilde(workspace)
    home = _resolve_home_dir()
    if os.path.islink(ws) or not ws.is_dir(): return {"files": [], "clauses": [], "line_bytes": {}, "turn0_total_bytes": 0}
    specs: List[Tuple[str, Path, Tuple[str, ...]]] = [(rel, ws, tuple(rel.split("/"))) for rel in WORKSPACE_RULE_PATHS]
    cdir = ws / ".cursor" / "rules"
    if not os.path.islink(ws / ".cursor") and not os.path.islink(cdir) and cdir.is_dir():
        specs.extend((f".cursor/rules/{p.name}", ws, (".cursor", "rules", p.name)) for p in sorted(cdir.iterdir(), key=lambda x: x.name) if p.name.endswith(".mdc") and not os.path.islink(p))
    if not workspace_only and not os.path.islink(home) and home.is_dir():
        specs.extend((lbl, home, parts) for lbl, parts in GLOBAL_RULE_SPECS)
    seen_inodes, files, all_clauses, line_map, total_b = set(), [], [], {}, 0
    for label, base, parts in specs:
        loaded = _read_regular_utf8_nofollow(base, parts, MAX_HOST_RULE_BYTES)
        if loaded is None or loaded[1] in seen_inodes: continue
        seen_inodes.add(loaded[1]); total_b += len(loaded[0])
        f_clauses, f_lbytes = _extract_file_clauses(label, loaded[0])
        files.append({"file": label, "bytes": len(loaded[0]), "clauses": len(f_clauses)}); all_clauses.extend(f_clauses)
        for lno, bsz in f_lbytes.items(): line_map[(label, lno)] = bsz
    return {"files": files, "clauses": all_clauses, "line_bytes": line_map, "turn0_total_bytes": total_b}

def _compile_anchor_patterns(catalog: Sequence[Mapping[str, Any]]) -> List[Tuple[str, List[re.Pattern[str]]]]:
    out: List[Tuple[str, List[re.Pattern[str]]]] = []
    for lock in catalog:
        pats: List[re.Pattern[str]] = []
        for a in (str(x) for x in (lock.get("cover_anchors") or ())):
            if a.startswith("re:"): pats.append(re.compile(a[3:], re.IGNORECASE))
            elif any(ord(c) >= 128 for c in a): pats.append(re.compile(re.escape(a), re.IGNORECASE))
            else:
                esc, lb, rb = r"\s+".join(re.escape(t) for t in a.split()), (r"(?<![A-Za-z0-9_])" if a[0].isalnum() or a[0] == "_" else ""), (r"(?![A-Za-z0-9_])" if a[-1].isalnum() or a[-1] == "_" else "")
                pats.append(re.compile(f"{lb}{esc}{rb}", re.IGNORECASE))
        if pats: out.append((str(lock["id"]), pats))
    return out

def build_rules_receipt(workspace: Union[str, Path] = Path("."), *, explicit_ledger: Optional[Union[str, Path]] = None, workspace_only: bool = False, explicit_files: Optional[Sequence[Union[str, Path]]] = None) -> Dict[str, Any]:
    lex, rc = _load_sibling("vesper_rule_lexicon", "_rule_lexicon.py"), _load_sibling("vesper_rule_crystallizer", "rule_crystallizer.py")
    catalog = load_builtin_catalog()
    anchor_index, ledger_info, scanned = _compile_anchor_patterns(catalog), resolve_optional_ledger(workspace, explicit_ledger, workspace_only=workspace_only), scan_host_prose_rules(workspace, workspace_only=workspace_only, explicit_files=explicit_files)
    buckets: Dict[str, List[Dict[str, Any]]] = {"COVERED_BY_BUILTIN": [], "CODIFIABLE_TO_G8": [], "KEEP_AS_PROSE": []}
    matched_lines: Dict[Tuple[str, int], List[str]] = {}
    for cl in scanned["clauses"]:
        txt, prose = cl["text"], lex.without_inline_literals(cl["text"])
        if _EXCEPTION_GUARD_RE.search(txt) or _TASTE_GUARD_RE.search(prose) or lex.has_subjective_cue(prose):
            buckets["KEEP_AS_PROSE"].append({**cl, "bucket": "KEEP_AS_PROSE", "guard": "exception_or_taste"}); continue
        subs, sub_locks, all_cov = (lex.split_clauses(txt) or [txt]), [], True
        for sub in subs:
            hits = [lid for lid, pats in anchor_index if any(p.search(sub) for p in pats)] if _BUILTIN_CUE_RE.search(sub) else []
            if not hits: all_cov = False; break
            sub_locks.extend(h for h in hits if h not in sub_locks)
        if all_cov and sub_locks:
            buckets["COVERED_BY_BUILTIN"].append({**cl, "bucket": "COVERED_BY_BUILTIN", "matched_locks": sub_locks})
            for lno in range(cl["line_start"], cl["line_end"] + 1):
                cur = matched_lines.setdefault((cl["file"], lno), []); cur.extend(h for h in sub_locks if h not in cur)
            continue
        _, is_cod, spec, _, _ = rc._classify_prompt_clause(txt)
        if is_cod or ((lex.has_mandatory_cue(prose) or bool(_BUILTIN_CUE_RE.search(prose))) and (lex.has_hard_anchor(lex.extract_hard_anchors(txt)) or bool(_THRESHOLD_RE.search(txt)))):
            buckets["CODIFIABLE_TO_G8"].append({**cl, "bucket": "CODIFIABLE_TO_G8", "suggested_kind": spec["kind"] if isinstance(spec, dict) else "forbid_command_pattern"})
        else: buckets["KEEP_AS_PROSE"].append({**cl, "bucket": "KEEP_AS_PROSE", "guard": "prose"})
    rem_bytes, t0_bytes, n_files = sum(scanned["line_bytes"].get(k, 0) for k in matched_lines), int(scanned["turn0_total_bytes"]), len(scanned["files"])
    b_state, b_label = ("CLEAN_ROOM", "38 LOCKS ARMED // CLEAN ROOM") if n_files == 0 else (("PURE_TASTE", "PURE TASTE // 0 SAFETY BLOAT") if rem_bytes == 0 else ("DISPLACEMENT_READY", f"-{len(matched_lines)} LINES / -{min(100, max(1, int(round(100.0 * rem_bytes / max(1, t0_bytes)))))}% PROSE BLOAT"))
    return {
        "ok": True, "schema_version": "1.0", "version": _active_version(), "workspace_only": bool(workspace_only), "badge_state": b_state, "badge_label": b_label,
        "factory_capability": {"outbound_locks": sum(1 for x in catalog if x.get("layer") == "outbound"), "return_cockpit_locks": sum(1 for x in catalog if x.get("layer") == "return_cockpit"), "total_factory_locks": len(catalog), "verified_custom_g8": ledger_info["verified_custom_g8"], "draft_pending_g8": ledger_info["draft_pending_g8"], "ledger_status": ledger_info["ledger_status"], "ledger_warning": ledger_info["warning"], "runtime_prompt_tokens": 0},
        "local_displacement": {"scanned_files_count": n_files, "scanned_files": scanned["files"], "turn0_total_bytes": t0_bytes, "turn0_total_tok_est": t0_bytes // 4, "removable_clause_count": len(buckets["COVERED_BY_BUILTIN"]), "removable_lines_count": len(matched_lines), "removable_bytes": rem_bytes, "removable_tok_per_turn": rem_bytes // 4, "codifiable_clause_count": len(buckets["CODIFIABLE_TO_G8"]), "keep_prose_clause_count": len(buckets["KEEP_AS_PROSE"]), "token_method": "utf8_bytes_div_4"},
        "buckets": buckets, "catalog": catalog,
    }

def summarize_cockpit_receipt(workspace: Union[str, Path]) -> Dict[str, Any]:
    r = build_rules_receipt(workspace, workspace_only=True)
    fc, ld = r["factory_capability"], r["local_displacement"]
    return {"badge_state": r["badge_state"], "badge_label": r["badge_label"], "total_factory_locks": fc["total_factory_locks"], "outbound_locks": fc["outbound_locks"], "return_cockpit_locks": fc["return_cockpit_locks"], "verified_custom_g8": fc["verified_custom_g8"], "draft_pending_g8": fc["draft_pending_g8"], "ledger_status": fc["ledger_status"], "scanned_files_count": ld["scanned_files_count"], "turn0_total_bytes": ld["turn0_total_bytes"], "removable_lines_count": ld["removable_lines_count"], "removable_bytes": ld["removable_bytes"], "removable_tok_per_turn": ld["removable_tok_per_turn"], "codifiable_clause_count": ld["codifiable_clause_count"], "keep_prose_clause_count": ld["keep_prose_clause_count"], "cli_hint": "vesper rules scan --diff"}

def format_rules_ascii(receipt: Mapping[str, Any], *, show_all: bool = False, show_diff: bool = False) -> str:
    fc, ld, cat, cov = receipt["factory_capability"], receipt["local_displacement"], receipt["catalog"], receipt["buckets"]["COVERED_BY_BUILTIN"]
    hits: Dict[str, int] = {}
    for it in cov:
        for lid in it.get("matched_locks", ()): hits[lid] = hits.get(lid, 0) + 1
    rows = list(cat) if show_all else [lk for lk in cat if lk["id"] in _PREVIEW_IDS][:8]
    lines = [
        f"VesperOS v{receipt['version']} // MECHANICAL DISPLACEMENT RECEIPT  [{receipt['badge_label']}]",
        f"LEDGER A (Factory) : {fc['total_factory_locks']} locks ({fc['outbound_locks']} outbound + {fc['return_cockpit_locks']} return/cockpit) | +{fc['verified_custom_g8']} verified G8 ({fc['draft_pending_g8']} draft) | 0 tok",
        f"LEDGER B (Local)   : {ld['scanned_files_count']} file(s), {ld['turn0_total_bytes']} B (~{ld['turn0_total_tok_est']} tok) | removable: {ld['removable_lines_count']} line(s), {ld['removable_bytes']} B (~{ld['removable_tok_per_turn']} tok/turn)",
        f"3-Bucket Audit     : {ld['removable_clause_count']} COVERED_BY_BUILTIN | {ld['codifiable_clause_count']} CODIFIABLE_TO_G8 | {ld['keep_prose_clause_count']} KEEP_AS_PROSE",
        "-" * 92, f"{'LOCK ID':<34} {'GATE':<4} {'ENFORCE':<13} {'STATE':<10} REPLACES PROSE PRAYER",
        *[f"{lk['id'][:33]:<34} {lk['gate']:<4} {lk['enforce']:<13} {('HIT(' + str(hits[lk['id']]) + ')' if lk['id'] in hits else 'ARMED'):<10} {lk['was_prose'][:44]}" for lk in rows], "-" * 92,
    ]
    if fc.get("ledger_warning"): lines.append(f"WARN  : {fc['ledger_warning']}")
    lines.extend(["Scope : 38 runtime locks only (0 repo-dev CI lints). Method: utf8_bytes_div_4. Read-only (0 writes).", "Next  : vesper rules --all | vesper rules scan --diff | vesper rules --svg rules-receipt.svg"])
    if show_diff:
        lines.extend([f"- [{it['file']}:{it['line_start']}" + (f"-{it['line_end']}" if it["line_end"] > it["line_start"] else "") + f" -> {','.join(it['matched_locks'])}] ({it['byte_size']} B) {it['text']}" for it in cov] or ["Diff  : (0 removable clauses matched; all scanned prose preserved)"])
    return "\n".join(lines)

def render_rules_svg(receipt: Mapping[str, Any]) -> str:
    fc, ld, st, badge = receipt["factory_capability"], receipt["local_displacement"], receipt["badge_state"], receipt["badge_label"]
    ac, ver = ("#10B981" if st == "PURE_TASTE" else ("#F59E0B" if st == "DISPLACEMENT_READY" else "#38BDF8")), re.sub(r"[^0-9A-Za-z._-]", "", str(receipt.get("version", "0.0.16")))
    return "\n".join([
        '<svg xmlns="http://www.w3.org/2000/svg" width="760" height="380" viewBox="0 0 760 380" role="img" aria-label="VesperOS Mechanical Displacement Receipt">',
        "  <style>.mono{font-family:'JetBrains Mono','SF Mono',Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}.lbl{fill:#94A3B8;font-size:12px}.val{fill:#F8FAFC;font-size:13px;font-weight:600}.sub{fill:#64748B;font-size:11px}</style>",
        f'  <rect x="0" y="0" width="760" height="380" fill="#0B0F14"/><rect x="16" y="16" width="728" height="348" rx="4" fill="#111821" stroke="#1E293B" stroke-width="1"/><rect x="16" y="16" width="728" height="3" fill="{ac}"/>',
        f'  <text x="36" y="48" class="mono" fill="#E2E8F0" font-size="13" font-weight="700">VESPEROS v{ver} // PRAYERS -&gt; BREAKERS RECEIPT</text><rect x="468" y="31" width="256" height="22" rx="2" fill="#0B0F14" stroke="{ac}" stroke-width="1"/><text x="596" y="46" text-anchor="middle" class="mono" fill="{ac}" font-size="10" font-weight="700">{badge}</text>',
        f'  <line x1="36" y1="66" x2="724" y2="66" stroke="#1E293B" stroke-width="1"/><text x="36" y="90" class="mono lbl">YOUR CLAUDE.MD STILL BEGS. THESE 38 LOCKS ALREADY DENY.</text><text x="36" y="128" class="mono" fill="{ac}" font-size="30" font-weight="700">{fc["total_factory_locks"]} Locks // -{ld["removable_bytes"]} B (-{ld["removable_tok_per_turn"]} tok/turn)</text>',
        f'  <rect x="36" y="148" width="336" height="172" rx="3" fill="#0B0F14" stroke="#1E293B" stroke-width="1"/><text x="52" y="174" class="mono" fill="#E2E8F0" font-size="12" font-weight="700">LEDGER A // FACTORY ARMED</text><text x="52" y="202" class="mono lbl">Outbound &amp; Stop Locks (G0-G8)</text><text x="356" y="202" text-anchor="end" class="mono val">{fc["outbound_locks"]}</text>',
        f'  <text x="52" y="230" class="mono lbl">Return, Breaker &amp; Cockpit Locks</text><text x="356" y="230" text-anchor="end" class="mono val">{fc["return_cockpit_locks"]}</text><text x="52" y="258" class="mono lbl">Verified Local G8 Locks</text><text x="356" y="258" text-anchor="end" class="mono val">+{fc["verified_custom_g8"]} ({fc["draft_pending_g8"]} draft)</text><text x="52" y="286" class="mono lbl">Runtime Prompt Token Tax</text><text x="356" y="286" text-anchor="end" class="mono" fill="#10B981" font-size="13" font-weight="700">0 tok</text>',
        f'  <rect x="388" y="148" width="336" height="172" rx="3" fill="#0B0F14" stroke="#1E293B" stroke-width="1"/><text x="404" y="174" class="mono" fill="#E2E8F0" font-size="12" font-weight="700">LEDGER B // LOCAL PROSE AUDIT</text><text x="404" y="202" class="mono lbl">Turn-0 Rule Files / Bytes</text><text x="708" y="202" text-anchor="end" class="mono val">{ld["scanned_files_count"]} files / {ld["turn0_total_bytes"]} B (~{ld["turn0_total_tok_est"]} tok)</text>',
        f'  <text x="404" y="230" class="mono lbl">Covered by Built-in (Removable)</text><text x="708" y="230" text-anchor="end" class="mono" fill="{ac}" font-size="13" font-weight="700">{ld["removable_lines_count"]} lines / {ld["removable_bytes"]} B</text><text x="404" y="258" class="mono lbl">Codifiable -&gt; G8 Candidates</text><text x="708" y="258" text-anchor="end" class="mono val">{ld["codifiable_clause_count"]} clauses</text><text x="404" y="286" class="mono lbl">Keep as Prose (Taste &amp; Exceptions)</text><text x="708" y="286" text-anchor="end" class="mono val">{ld["keep_prose_clause_count"]} clauses</text>',
        '  <text x="36" y="344" class="mono sub">Honest accounting: 0 repo-dev CI lints mixed in | Token est: utf8_bytes/4 | Share-safe (0 paths or raw prose)</text></svg>',
    ]) + "\n"

def write_rules_svg_0600(receipt: Mapping[str, Any], out_path: Union[str, Path]) -> Path:
    dest = Path(out_path).expanduser()
    if os.path.islink(dest) or (dest.exists() and dest.is_dir()): raise ValueError(f"Refusing invalid or symlink SVG target: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp_", dir=str(dest.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh: fh.write(render_rules_svg(receipt).encode("ascii")); fh.flush(); os.fsync(fh.fileno())
        os.replace(tmp_name, str(dest))
    except Exception:
        if os.path.exists(tmp_name): os.unlink(tmp_name)
        raise
    return dest
