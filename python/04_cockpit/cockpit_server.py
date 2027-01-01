#!/usr/bin/env python3
"""VesperOS 5-Lock Read-Only Local Cockpit (`python/04_cockpit/cockpit_server.py`).

100% Python 3.9+ stdlib, pure ASCII, 127.0.0.1 loopback-only.
Locks: (1) 04_cockpit-only network AST quarantine; (2) hardcoded 127.0.0.1 bind,
per-socket timeout, exact Host 403; (3) 256-bit #t=<token> bootstrap, X-Vesper-Token
header, Origin/Sec-Fetch-Site 403, strict CSP/no-CORS; (4) GET/HEAD-only 405, zero
disk writes, DOM textContent + JSON-script XSS immunity, secret redaction; (5) idle
auto-shutdown watchdog (--idle-timeout) and atomic 0600 --export-html.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hmac, http.server, importlib.util, json, math, os, secrets, socket, socketserver, stat, sys, threading, time, urllib.parse, webbrowser
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

SCHEMA_VERSION, VESPER_VERSION = "1.0", "0.0.14"
REPO_ROOT = Path(__file__).resolve().parent.parent
MAX_JSON_BYTES, MAX_RAW_PREVIEW_BYTES, MAX_PAGES_LISTED, SOCKET_TIMEOUT_SEC = 2 * 1024 * 1024, 65536, 20, 5.0
CSP_HEADER = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("Content-Security-Policy", CSP_HEADER), ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"),
)

class CockpitError(ValueError):
    """Fail-closed CLI or path validation error for `vesper ui`."""
    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code

_LOAD_LOCK = sys.__dict__.setdefault("_vesper_mod_load_lock", threading.RLock())

def _load_mod(alias: str, rel_path: str) -> ModuleType:
    with _LOAD_LOCK:  # ThreadingHTTPServer: never hand a half-initialized module to a concurrent request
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

def _refuse_symlink(raw: Union[str, Path], label: str) -> Path:
    p = Path(raw).expanduser()
    if os.path.islink(p):
        raise CockpitError(f"Refusing symlink for {label}: {p}", exit_code=2)
    return p

def validate_ui_options(
    *, port: int = 0, idle_timeout: float = 1800.0, workspace: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None, export_html: Optional[Union[str, Path]] = None,
) -> Tuple[int, float, Path, Path, Optional[Path]]:
    """Validate CLI inputs strictly (exit 2 on invalid port, timeout, or symlink paths)."""
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise CockpitError(f"Invalid --port {port!r}: expected integer in 0..65535", exit_code=2)
    if isinstance(idle_timeout, bool) or not isinstance(idle_timeout, (int, float)):
        raise CockpitError(f"Invalid --idle-timeout {idle_timeout!r}: expected positive number", exit_code=2)
    timeout_val = float(idle_timeout)
    if not math.isfinite(timeout_val) or timeout_val <= 0.0:
        raise CockpitError(f"Invalid --idle-timeout {idle_timeout!r}: must be finite and > 0", exit_code=2)
    ws = _refuse_symlink(workspace if workspace is not None else Path.cwd(), "--workspace").resolve()
    if not ws.is_dir():
        raise CockpitError(f"--workspace is not an existing directory: {ws}", exit_code=2)
    ledger_mod = _load_mod("vesper_ledger_spine", "02_kernel/ledger_spine.py")
    if state_dir is not None:
        sd_raw = _refuse_symlink(state_dir, "--state-dir")
        if sd_raw.exists() and not sd_raw.is_dir():
            raise CockpitError(f"--state-dir is not a directory: {sd_raw}", exit_code=2)
    try:
        eff_state = ledger_mod.resolve_state_dir(state_dir, cwd=ws)
    except ValueError as exc:
        raise CockpitError(str(exc), exit_code=2) from exc
    if eff_state.exists() and not eff_state.is_dir():
        raise CockpitError(f"Resolved state_dir is not a directory: {eff_state}", exit_code=2)
    exp_path: Optional[Path] = None
    if export_html is not None:
        exp_raw = _refuse_symlink(export_html, "--export-html")
        if exp_raw.exists() and exp_raw.is_dir():
            raise CockpitError(f"Invalid --export-html target: {exp_raw}", exit_code=2)
        exp_path = exp_raw.parent.resolve() / exp_raw.name  # refuse a symlinked final file only (e.g. macOS /tmp parent is fine)
    return int(port), timeout_val, ws, eff_state, exp_path

def _safe_read_bytes_nofollow(path: Path, max_bytes: int = MAX_JSON_BYTES) -> Optional[bytes]:
    if os.path.islink(path) or _load_mod("vesper_context_xray", "07_context/context_xray.py").is_secret_path(path):
        return None
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks, rem = [], max_bytes + 1
        while rem > 0:
            buf = os.read(fd, min(65536, rem))
            if not buf:
                break
            chunks.append(buf)
            rem -= len(buf)
        data = b"".join(chunks)
        return None if len(data) > max_bytes else data
    except OSError:
        return None
    finally:
        os.close(fd)

def _safe_read_json(path: Path, max_bytes: int = MAX_JSON_BYTES) -> Optional[Dict[str, Any]]:
    raw = _safe_read_bytes_nofollow(path, max_bytes=max_bytes)
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
        return doc if isinstance(doc, dict) else None
    except ValueError:
        return None

def _num(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return default

def _redact_obj(obj: Any) -> Any:
    cmod = _load_mod("vesper_model_council", "08_evolve/model_council.py")
    def _walk(v: Any) -> Any:
        if isinstance(v, str):
            return cmod.redact_text(v)[0]
        if isinstance(v, list):
            return [_walk(x) for x in v]
        if isinstance(v, dict):
            return {str(k): _walk(x) for k, x in v.items()}
        return v
    return _walk(obj)

def _safe_json_for_script(obj: Mapping[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
    return raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")

class PageIntegrityError(ValueError):
    """Folded page log failed SHA-256 verification; its unverified bytes are never served (HTTP 409)."""

def read_page_readonly(state_dir: Path, page_id: str, *, max_preview_bytes: int = MAX_RAW_PREVIEW_BYTES) -> Dict[str, Any]:
    """Read a folded page strictly read-only (zero disk writes, O_NOFOLLOW, SHA-256 check, redacted)."""
    pager = _load_mod("vesper_output_pager", "02_kernel/output_pager.py")
    cmod = _load_mod("vesper_model_council", "08_evolve/model_council.py")
    if not isinstance(page_id, str) or not pager.PAGE_ID_RE.fullmatch(page_id):
        raise ValueError(f"Invalid page_id: {page_id!r}")
    pages_dir = state_dir / "pages"
    if os.path.islink(state_dir) or os.path.islink(pages_dir) or not pages_dir.is_dir():
        raise FileNotFoundError(f"Page not found: {page_id}")
    meta_path, log_path, pages_root = pages_dir / f"{page_id}.json", pages_dir / f"{page_id}.log", pages_dir.resolve()
    for p in (meta_path, log_path):
        if os.path.islink(p) or not p.is_file() or not p.resolve().is_relative_to(pages_root):
            raise FileNotFoundError(f"Page artifact not found: {page_id}")
    meta = _safe_read_json(meta_path)
    if meta is None or meta.get("page_id") != page_id:
        raise ValueError(f"Corrupt page metadata for {page_id}")
    meta.update({k: _num(meta[k]) for k in ("exit_code", "returned_bytes", "created_us", "readback_count") if k in meta})
    raw_data = _safe_read_bytes_nofollow(log_path, max_bytes=32 * 1024 * 1024)
    if raw_data is None:
        raise FileNotFoundError(f"Page log unreadable: {page_id}")
    actual_sha, expected_sha = pager._sha256_bytes(raw_data), str(meta.get("sha256") or "")
    if not expected_sha or not hmac.compare_digest(actual_sha, expected_sha):
        raise PageIntegrityError(f"Page SHA-256 mismatch for {page_id}")
    decoded, raw_lines = raw_data.decode("utf-8", errors="replace"), pager._count_lines(raw_data)
    folded_text, _ = pager._build_folded_summary(
        raw_bytes=len(raw_data), raw_lines=raw_lines, exit_code=int(meta.get("exit_code", 0)), page_id=page_id, text=decoded
    )
    cmd_list = meta.get("cmd") if isinstance(meta.get("cmd"), list) else []
    return {
        "ok": True, "page_id": page_id, "exit_code": int(meta.get("exit_code", 0)),
        "raw_bytes": len(raw_data), "raw_lines": raw_lines,
        "returned_bytes": int(meta.get("returned_bytes", len(folded_text.encode("utf-8")))),
        "created_us": int(meta.get("created_us", 0)), "readback_count": int(meta.get("readback_count", 0)),
        "is_drill": bool(meta.get("is_drill", False)),
        "cmd": [cmod.redact_text(str(x))[0] for x in cmd_list[:16]],
        "sha256": actual_sha, "sha256_verified": bool(expected_sha) and hmac.compare_digest(actual_sha, expected_sha),
        "folded_text": cmod.redact_text(folded_text)[0],
        "raw_preview": cmod.redact_text(raw_data[:2 * max_preview_bytes].decode("utf-8", errors="replace"))[0].encode("utf-8")[:max_preview_bytes].decode("utf-8", errors="ignore"),
        "raw_truncated": len(raw_data) > max_preview_bytes, "cli_hint": f"vesper page {page_id} --lines 1:80",
    }

def _collect_pages_readonly(state_dir: Path, include_details: bool = False) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    pager, pages_dir = _load_mod("vesper_output_pager", "02_kernel/output_pager.py"), state_dir / "pages"
    rows, details = [], {}
    if os.path.islink(state_dir) or os.path.islink(pages_dir) or not pages_dir.is_dir():
        return rows, details
    try:
        entries = sorted(pages_dir.iterdir(), key=lambda x: x.name)
    except OSError:
        return rows, details
    for p in entries:
        if not p.name.endswith(".json") or os.path.islink(p) or not pager.PAGE_ID_RE.fullmatch(p.stem):
            continue
        meta = _safe_read_json(p)
        if not meta or meta.get("page_id") != p.stem:
            continue
        cmd = meta.get("cmd") if isinstance(meta.get("cmd"), list) else []
        rows.append({
            "page_id": p.stem, "cmd_label": " ".join(str(x) for x in cmd[:4]) if cmd else p.stem,
            "exit_code": _num(meta.get("exit_code")), "raw_bytes": _num(meta.get("raw_bytes")),
            "raw_lines": _num(meta.get("raw_lines")), "returned_bytes": _num(meta.get("returned_bytes")),
            "created_us": _num(meta.get("created_us")), "readback_count": _num(meta.get("readback_count")),
            "is_drill": bool(meta.get("is_drill", False)),
        })
    rows.sort(key=lambda r: (r["created_us"], r["page_id"]), reverse=True)
    rows = rows[:MAX_PAGES_LISTED]
    if include_details:
        for r in rows:
            try:
                details[r["page_id"]] = read_page_readonly(state_dir, r["page_id"])
            except Exception:
                continue
    return rows, details

def _collect_journals_readonly(state_dir: Path) -> Dict[str, Any]:
    now_ts, undo_rows, slim_rows, active_saved = time.time(), [], [], 0
    if not os.path.islink(state_dir / "undo_journal"):
        raw = _safe_read_bytes_nofollow(state_dir / "undo_journal" / "manifest.json")
        if raw is not None:
            try:
                doc = json.loads(raw.decode("utf-8"))
                items = doc.get("entries", []) if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
                for it in items:
                    if isinstance(it, dict) and isinstance(it.get("action_id"), str):
                        undo_rows.append({
                            "tx_id": it["action_id"], "kind": "undo", "file_count": 1,
                            "timestamp": datetime.fromtimestamp(float(it.get("created_at", 0.0)), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "target": Path(str(it.get("target_path", ""))).name or str(it.get("target_path", "")),
                            "status": "expired" if float(it.get("expires_at", 0.0)) < now_ts else "active",
                        })
            except (ValueError, TypeError, OSError, OverflowError):
                pass
    slim_dir = state_dir / "slim_journal"
    if not os.path.islink(slim_dir) and slim_dir.is_dir():
        try:
            for p in sorted(slim_dir.glob("*.json")):
                m = _safe_read_json(p)
                if not m or not isinstance(m.get("tx_id"), str):
                    continue
                st, saved = str(m.get("status") or "unknown"), _num(m.get("saved_bytes"))
                if st == "applied":
                    active_saved += saved
                dests = m.get("destinations") if isinstance(m.get("destinations"), list) else []
                slim_rows.append({
                    "tx_id": m["tx_id"], "kind": str(m.get("tx_kind") or "memory"), "timestamp": str(m.get("created_at") or ""),
                    "file_count": len(dests) + (1 if isinstance(m.get("source"), dict) else 0), "saved_bytes": saved, "status": st,
                })
        except OSError:
            pass
    undo_rows.sort(key=lambda x: (x["timestamp"], x["tx_id"]), reverse=True)
    slim_rows.sort(key=lambda x: (x["timestamp"], x["tx_id"]), reverse=True)
    return {
        "slim_count": len(slim_rows), "slim_active_saved_bytes": active_saved, "slim_entries": slim_rows[:10],
        "undo_count": len(undo_rows), "undo_entries": undo_rows[:10],
    }

def _file_budget_stat(path: Path, max_lines: int = 100, max_bytes: int = 6000) -> Dict[str, Any]:
    raw = _safe_read_bytes_nofollow(path, max_bytes=256 * 1024)
    if raw is None:
        return {"exists": False, "bytes": 0, "lines": 0, "max_bytes": max_bytes, "max_lines": max_lines}
    return {"exists": True, "bytes": len(raw), "lines": len(raw.decode("utf-8", errors="replace").splitlines()), "max_bytes": max_bytes, "max_lines": max_lines}

def _collect_evolve_readonly(workspace: Path, state_dir: Path, ledger: Mapping[str, Any]) -> Dict[str, Any]:
    edir = state_dir / "evolve"
    rum = abl = pri = rev = None
    if not os.path.islink(state_dir) and not os.path.islink(edir) and edir.is_dir():
        rum, abl = _safe_read_json(edir / "ruminate_latest.json"), _safe_read_json(edir / "ablate_latest.json")
        pri, rev = _safe_read_json(edir / "principles_latest.json"), _safe_read_json(edir / "review_latest.json")
    return {
        "ruminate_count": int(ledger.get("ruminate_count", 0)), "ablate_count": int(ledger.get("ablate_count", 0)),
        "principles_pass_count": int(ledger.get("principles_pass_count", 0)),
        "council_review_count": int(ledger.get("council_review_count", 0)),
        "heterogeneous_verified_count": int(ledger.get("heterogeneous_verified_count", 0)),
        "latest_ruminate": {"sessions_scanned": _num(rum.get("sessions_scanned")), "candidate_count": _num(rum.get("candidate_count")), "created_at": str(rum.get("created_at", ""))} if rum else None,
        "latest_ablate": {"verdict": str(abl.get("verdict", "INCONCLUSIVE")), "total_tasks": _num(abl.get("total_tasks")), "with_rule_wins": _num(abl.get("with_rule_wins")), "position_biased": _num(abl.get("position_biased")), "created_at": str(abl.get("created_at", ""))} if abl else None,
        "latest_principles": {"ok": bool(pri.get("ok", False)), "principle_count": _num(pri.get("principle_count")), "goal_count": _num(pri.get("goal_count")), "violation_count": _num(pri.get("violation_count"))} if pri else None,
        "latest_review": {"verdict": str(rev.get("verdict", "BLOCK")), "verification_tier": str(rev.get("verification_tier", "same_vendor_advisory")), "heterogeneous_verified": bool(rev.get("heterogeneous_verified", False)), "reviewer_vendors": [str(v) for v in (rev.get("reviewer_vendors") if isinstance(rev.get("reviewer_vendors"), list) else [])][:6], "created_at": str(rev.get("created_at", ""))} if rev else None,
        "principles_budget": _file_budget_stat(workspace / "PRINCIPLES.md"),
        "goals_budget": _file_budget_stat(workspace / "GOALS.md"),
    }

def build_xray_svg(workspace: Path) -> str:
    """Render share-safe standalone Context X-Ray SVG strictly read-only."""
    xray_mod = _load_mod("vesper_context_xray", "07_context/context_xray.py")
    raw = xray_mod.run_xray(workspace, workspace_only=True, no_sessions=True, max_seconds=3.0, max_files=300)
    return str(xray_mod.render_svg_card(xray_mod._anonymize_report(raw), aspect="16:9"))

def build_snapshot(workspace: Path, state_dir: Path, *, offline: bool = False) -> Dict[str, Any]:
    """Assemble all 5 real-data instrument cards with zero disk writes and full redaction."""
    try:
        ledger = _load_mod("vesper_ledger_spine", "02_kernel/ledger_spine.py").summarize_ledger(state_dir)
    except (OSError, ValueError):  # e.g. refused symlinked ledger.jsonl: degrade, never crash the cockpit
        ledger = {}
    act = _load_mod("vesper_activation_manager", "03_guards/activation_manager.py").inspect_activation_status(cwd=str(workspace))
    xray_mod = _load_mod("vesper_context_xray", "07_context/context_xray.py")
    cov = act.get("coverage") if isinstance(act.get("coverage"), dict) else {}
    sdoc = _safe_read_json(Path(str(act.get("state_file", "")))) if act.get("state_file") else None
    act_status = str(act.get("activation_status", "INACTIVE"))
    by_drill = ledger.get("by_kind_drill") if isinstance(ledger.get("by_kind_drill"), dict) else {}
    xraw = xray_mod.run_xray(workspace, workspace_only=True, no_sessions=True, max_seconds=3.0, max_files=300)
    ds, rp = xraw.get("disk_static", {}), xraw.get("recoverable_preview", {})
    dups = ds.get("duplicates", {})
    dup_bytes = int(dups.get("same_scope_duplicate_bytes", 0)) + int(dups.get("cross_scope_overlap_bytes", 0))
    top_files = sorted(ds.get("files", []), key=lambda f: int(f.get("bytes", 0)), reverse=True)[:8]
    pages, page_details = _collect_pages_readonly(state_dir, include_details=offline)
    rules_rec = _load_mod("vesper_rule_receipt", "05_engines/rule_receipt.py").summarize_cockpit_receipt(workspace)
    snapshot: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "version": VESPER_VERSION, "offline": bool(offline),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "workspace_name": workspace.name or ".",
        "guardrails": {
            "status": act_status, "protection_level": str(act.get("protection_level", "L0_INACTIVE")),
            "preset": str((sdoc or {}).get("preset") or "none"), "mode": str((sdoc or {}).get("mode") or "none"),
            "shims_active": int(cov.get("shims_active_in_path", 0)), "shims_configured": int(cov.get("shims_configured", 0)),
            "hooks_detected": len(cov.get("hooks_detected", [])), "guard_block_count": int(ledger.get("guard_block_count", 0)),
            "drill_guard_block_count": int(by_drill.get("guard_block", 0)), "drill_event_count": int(ledger.get("drill_event_count", 0)),
            "cli_hint": "vesper doctor" if act_status == "ACTIVE" else "vesper up --activate --preset recommended",
        },
        "pager": {
            "fold_count": int(ledger.get("fold_count", 0)), "total_raw_bytes": int(ledger.get("total_raw_bytes", 0)),
            "total_returned_bytes": int(ledger.get("total_returned_bytes", 0)), "net_bytes_saved": int(ledger.get("net_bytes_saved", 0)),
            "page_readback_ratio": float(ledger.get("page_readback_ratio", 0.0)), "retry_trip_count": int(ledger.get("retry_trip_count", 0)),
            "drill_fold_count": int(by_drill.get("output_fold", 0)), "drill_event_count": int(ledger.get("drill_event_count", 0)), "pages": pages,
        },
        "xray": {
            "grade": str(rp.get("grade", "A")), "score": int(rp.get("score", 100)),
            "exact_startup_bytes": int(ds.get("exact_startup_bytes", 0)), "est_startup_tokens": int(ds.get("est_startup_tokens", 0)),
            "skill_injected_bytes": int(ds.get("skill_injected_bytes", 0)), "skills_count": len(ds.get("skills", [])),
            "mcp_server_count": int(ds.get("mcp", {}).get("mcp_server_count", 0)), "cache_breakers_count": len(ds.get("cache_breakers", [])),
            "duplicate_bytes": dup_bytes, "unresolved_count": len(ds.get("unresolved_pointers", [])),
            "eligible_memory_files": len(rp.get("eligible_memory_files", [])), "manual_dmi_candidates": int(rp.get("manual_dmi_candidates_count", 0)),
            "top_files": [{"label": str(f.get("rel_or_scope_label", "")), "bytes": int(f.get("bytes", 0))} for f in top_files],
            "cli_hint": "vesper slim memory MEMORY.md --plan",
        },
        "journals": _collect_journals_readonly(state_dir), "evolve": _collect_evolve_readonly(workspace, state_dir, ledger), "rules_receipt": rules_rec,
    }
    if offline:
        snapshot["offline_pages"] = page_details
        snapshot["offline_xray_svg"] = xray_mod.render_svg_card(xray_mod._anonymize_report(xraw), aspect="16:9")
    return _redact_obj(snapshot)

_HTML_SHELL_TEMPLATE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VesperOS Cockpit</title><style>
:root{--bg:#111214;--card:#181A1D;--row:#202328;--bd:rgba(255,255,255,0.08);--t1:#EDEDEF;--t2:#A0A4AB;--t3:#6C7078;--amb:#E5A93C;--ok:#3BA776;--err:#D9534F;--mono:ui-monospace,SFMono-Regular,Menlo,monospace;--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box;margin:0;padding:0}body{background:var(--bg);color:var(--t1);font-family:var(--sans);font-size:13px;line-height:1.45;padding:16px 20px 32px}.wrap{max-width:1320px;margin:0 auto}
.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--bd);padding-bottom:12px;margin-bottom:16px;gap:12px;flex-wrap:wrap}.title{display:flex;align-items:baseline;gap:10px}.title h1{font-size:16px;font-weight:600}.muted{color:var(--t2);font-size:12px}.dim{color:var(--t3);font-size:12px}.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.span2{grid-column:1 / -1}@media(max-width:920px){.grid,.split{grid-template-columns:1fr}}.card{background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:16px;display:flex;flex-direction:column;gap:12px}.chdr{display:flex;justify-content:space-between;align-items:center;gap:8px}.chdr h2{font-size:14px;font-weight:600}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-family:var(--mono);border:1px solid var(--bd);background:var(--row);color:var(--t2)}.b-ok{color:var(--ok);border-color:rgba(59,167,118,0.35)}.b-amb{color:var(--amb);border-color:rgba(229,169,60,0.35)}.b-err{color:var(--err);border-color:rgba(217,83,79,0.35)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:8px}.kpi{background:var(--bg);border:1px solid var(--bd);border-radius:4px;padding:8px 10px}.kpi .kl{color:var(--t3);font-size:11px;margin-bottom:2px}.kpi .kv{font-size:15px;font-weight:600;font-family:var(--mono);font-variant-numeric:tabular-nums}
.pill,.btn{background:var(--row);color:var(--t1);border:1px solid var(--bd);border-radius:4px;padding:5px 10px;font-size:12px;cursor:pointer}.pill{background:var(--bg);color:var(--t2);font-family:var(--mono);font-size:11px;text-align:left;max-width:100%}.pill:hover,.btn:hover{border-color:var(--amb);color:var(--t1)}
.bar{height:8px;background:var(--bg);border:1px solid var(--bd);border-radius:4px;overflow:hidden;display:flex}.seg1{background:var(--amb)}.seg2{background:var(--ok)}.seg3{background:var(--err)}.list{display:flex;flex-direction:column;gap:4px;max-height:176px;overflow:auto}.row{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 8px;border:1px solid transparent;border-radius:4px;background:var(--bg);font-size:12px}.row.click{cursor:pointer}.row.click:hover,.row.active{background:var(--row);border-color:rgba(229,169,60,0.4)}
.split{display:grid;grid-template-columns:1fr 1.35fr;gap:12px}.pane{background:var(--bg);border:1px solid var(--bd);border-radius:4px;display:flex;flex-direction:column;min-height:220px;max-height:360px}.phdr{display:flex;justify-content:space-between;align-items:center;padding:6px 10px;border-bottom:1px solid var(--bd);gap:8px;font-size:12px;color:var(--t2)}.inp{background:var(--card);color:var(--t1);border:1px solid var(--bd);border-radius:4px;padding:3px 8px;font-size:12px;font-family:var(--mono);width:172px}
pre.log{flex:1;overflow:auto;padding:10px;font-family:var(--mono);font-size:11px;line-height:1.45;white-space:pre-wrap;word-break:break-word}.acts{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.toast{font-size:12px;color:var(--amb);min-height:16px}.bwrap{display:flex;flex-direction:column;gap:6px}.brow{display:flex;justify-content:space-between;font-size:12px;color:var(--t2)}
</style></head><body><div class="wrap">
<div class="hdr"><div class="title"><h1>VesperOS Cockpit</h1><span id="hdr-meta" class="muted mono"></span></div><div class="acts"><span id="toast" class="toast mono"></span><button id="btn-refresh" class="btn" type="button">Refresh</button></div></div>
<div id="err-box" class="card" style="display:none;margin-bottom:16px;border-color:var(--err)"></div>
<div class="grid"><section class="card" id="card-guard"></section><section class="card" id="card-xray"></section><section class="card span2" id="card-pager"></section><section class="card" id="card-journals"></section><section class="card" id="card-evolve"></section><section class="card span2" id="card-rules"></section></div>
</div>
__OFFLINE_SCRIPT__
<script>
(function(){"use strict";
let token="",offlineData=null,selectedPage=null,currentPageData=null;
const q=(id)=>document.getElementById(id),el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!==undefined&&x!==null)n.textContent=String(x);return n;};
const fmtB=(b)=>{const v=Number(b||0);return v>=1048576?(v/1048576).toFixed(2)+" MB":v>=1024?(v/1024).toFixed(1)+" KB":v+" B";};
const flash=(m)=>{const t=q("toast");t.textContent=m;setTimeout(()=>{if(t.textContent===m)t.textContent="";},2200);};
const copyPill=(cmd)=>{const b=el("button","pill","$ "+cmd);b.type="button";b.onclick=()=>{if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(cmd).then(()=>flash("Copied: "+cmd)).catch(()=>flash(cmd));}else{flash(cmd);}};return b;};
const kpi=(l,v)=>{const d=el("div","kpi");d.append(el("div","kl",l),el("div","kv",v));return d;},hdr=(t,bt,bc)=>{const h=el("div","chdr");h.append(el("h2","",t),el("span","badge "+(bc||""),bt));return h;};
const showErr=(m)=>{const b=q("err-box");b.replaceChildren(el("div","mono",m));b.style.display="block";},offNode=q("vesper-offline-data");
if(offNode&&offNode.textContent.trim()){try{offlineData=JSON.parse(offNode.textContent);}catch(e){showErr("Invalid offline snapshot data");}}
else{const m=/^#t=([A-Za-z0-9_-]{16,128})$/.exec(window.location.hash||"");if(m){token=m[1];try{window.history.replaceState(null,"",window.location.pathname);}catch(e){}}}
async function apiGet(path){const r=await fetch(path,{headers:{"X-Vesper-Token":token},cache:"no-store"});if(!r.ok)throw new Error("HTTP "+r.status+" on "+path);return r;}
function renderGuard(g){
  const cls=g.status==="ACTIVE"?"b-ok":g.status==="INACTIVE"?"b-amb":"b-err",ks=el("div","kpis"),acts=el("div","acts");
  ks.append(kpi("Protection level",g.protection_level),kpi("Preset / mode",g.preset+" / "+g.mode),kpi("Active shims",g.shims_active+" / "+g.shims_configured),kpi("Live blocks",g.guard_block_count),kpi("Drill blocks",g.drill_guard_block_count));
  acts.append(copyPill(g.cli_hint));q("card-guard").replaceChildren(hdr("Guardrail & host wiring",g.status,cls),ks,acts);
}
function renderXray(x,offSvg){
  const cls=x.score>=85?"b-ok":x.score>=55?"b-amb":"b-err",ks=el("div","kpis"),bar=el("div","bar"),list=el("div","list"),acts=el("div","acts");
  ks.append(kpi("Startup bytes",fmtB(x.exact_startup_bytes)),kpi("Est tokens",x.est_startup_tokens),kpi("Skills / MCP",x.skills_count+" / "+x.mcp_server_count),kpi("KV hazards",x.cache_breakers_count+" bust / "+fmtB(x.duplicate_bytes)+" dup"));
  const tot=Math.max(1,x.exact_startup_bytes+x.skill_injected_bytes+x.duplicate_bytes),s1=el("div","seg1"),s2=el("div","seg2"),s3=el("div","seg3");
  s1.style.width=((x.exact_startup_bytes/tot)*100).toFixed(1)+"%";s2.style.width=((x.skill_injected_bytes/tot)*100).toFixed(1)+"%";s3.style.width=((x.duplicate_bytes/tot)*100).toFixed(1)+"%";bar.append(s1,s2,s3);
  if(!x.top_files.length)list.append(el("div","dim","No workspace startup rule or memory files found."));else x.top_files.forEach((f)=>{const r=el("div","row");r.append(el("span","mono",f.label),el("span","muted mono",fmtB(f.bytes)));list.append(r);});
  const dl=el("button","btn","Download SVG");dl.type="button";dl.onclick=async()=>{try{const svg=offSvg!==undefined?offSvg:await(await apiGet("/api/xray.svg")).text(),u=URL.createObjectURL(new Blob([svg],{type:"image/svg+xml"})),a=document.createElement("a");a.href=u;a.download="vesper-xray.svg";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);flash("Downloaded vesper-xray.svg");}catch(e){flash("SVG export failed");}};
  acts.append(dl,copyPill(x.cli_hint));q("card-xray").replaceChildren(hdr("Context X-Ray 3-ledger receipt","Grade "+x.grade+" ("+x.score+")",cls),ks,bar,el("div","dim mono","Amber: rules/memory  Emerald: skills  Coral: duplicates"),list,acts);
}
function renderDetail(pd,preF,preR,shaB,pw,flt){
  currentPageData=pd;if(!pd){preF.textContent="Select a folded page to inspect its high-signal slice.";preR.textContent="Select a folded page to inspect its lossless raw log.";shaB.textContent="No page selected";shaB.className="badge";pw.replaceChildren();return;}
  preF.textContent=pd.folded_text||"";const f=(flt||"").trim().toLowerCase(),lines=(pd.raw_preview||"").split("\n");
  preR.textContent=(f?lines.filter((ln)=>ln.toLowerCase().includes(f)):lines).join("\n")+(pd.raw_truncated?"\n[Preview capped at 64 KB; use vesper page CLI for full stream]":"");
  shaB.textContent=pd.sha256_verified?"SHA-256 verified":"SHA-256 mismatch";shaB.className="badge "+(pd.sha256_verified?"b-ok":"b-err");pw.replaceChildren(copyPill(pd.cli_hint));
}
function renderPager(p,offPages){
  const ks=el("div","kpis"),list=el("div","list"),split=el("div","split"),pL=el("div","pane"),pR=el("div","pane"),preF=el("pre","log"),preR=el("pre","log"),shaB=el("span","badge","No page selected"),pw=el("div",""),inp=el("input","inp");
  ks.append(kpi("Live folds",p.fold_count),kpi("Raw bytes",fmtB(p.total_raw_bytes)),kpi("Returned bytes",fmtB(p.total_returned_bytes)),kpi("Net saved",fmtB(p.net_bytes_saved)),kpi("Readback ratio",(Number(p.page_readback_ratio||0)*100).toFixed(1)+"%"),kpi("Retry trips",p.retry_trip_count),kpi("Drill folds",p.drill_fold_count));
  inp.type="text";inp.placeholder="Filter raw lines...";inp.oninput=()=>renderDetail(currentPageData,preF,preR,shaB,pw,inp.value);
  const lh=el("div","phdr"),rh=el("div","phdr"),rt=el("div","acts");lh.append(el("span","","Folded high-signal slice"),pw);rt.append(shaB,inp);rh.append(el("span","","Lossless raw output"),rt);pL.append(lh,preF);pR.append(rh,preR);split.append(pL,pR);
  async function pick(pid){selectedPage=pid;Array.from(list.children).forEach((n)=>n.classList.toggle("active",n.dataset.pid===pid));try{renderDetail((offPages?offPages[pid]:await(await apiGet("/api/page?id="+encodeURIComponent(pid))).json())||null,preF,preR,shaB,pw,inp.value);}catch(e){renderDetail(null,preF,preR,shaB,pw,"");preR.textContent="Unable to load page "+pid+": "+e.message;}}
  if(!p.pages.length){list.append(el("div","dim","No folded pages recorded yet. Run vesper exec -- <cmd> to capture output."));renderDetail(null,preF,preR,shaB,pw,"");}
  else{p.pages.forEach((pg)=>{const r=el("div","row click");r.dataset.pid=pg.page_id;r.onclick=()=>pick(pg.page_id);r.append(el("span","mono",pg.page_id+"  "+pg.cmd_label),el("span","muted mono","exit="+pg.exit_code+"  "+fmtB(pg.raw_bytes)+" -> "+fmtB(pg.returned_bytes)+(pg.is_drill?" [drill]":"")));list.append(r);});pick((selectedPage&&p.pages.some((x)=>x.page_id===selectedPage))?selectedPage:p.pages[0].page_id);}
  q("card-pager").replaceChildren(hdr("Output pager & split-pane log inspector",p.pages.length+" page(s)","b-amb"),ks,list,split);
}
function renderJournals(j){
  const list=el("div","list"),all=[].concat(j.slim_entries||[],j.undo_entries||[]),acts=el("div","acts");
  if(!all.length)list.append(el("div","dim","No reversible undo or slim transactions recorded in state_dir."));else all.slice(0,12).forEach((it)=>{const r=el("div","row");r.append(el("span","mono",it.tx_id+" ("+it.kind+", "+it.file_count+" file)"),el("span","muted mono",it.status+"  "+(it.timestamp||"")));list.append(r);});
  acts.append(copyPill("vesper slim undo --latest"),copyPill("vesper undo list"));q("card-journals").replaceChildren(hdr("Reversible undo & slim journal","Slim saved "+fmtB(j.slim_active_saved_bytes),"b-ok"),list,acts);
}
function budgetBar(label,st){
  const w=el("div","bwrap"),h=el("div","brow mono"),bar=el("div","bar"),fill=el("div",(st.bytes>st.max_bytes||st.lines>st.max_lines)?"seg3":"seg2");
  h.append(el("span","",label),el("span","",st.exists?(st.bytes+"/"+st.max_bytes+" B, "+st.lines+"/"+st.max_lines+" lines"):"missing"));fill.style.width=Math.min(100,Math.round((st.bytes/Math.max(1,st.max_bytes))*100))+"%";bar.append(fill);w.append(h,bar);return w;
}
function renderEvolve(ev){
  const ab=ev.latest_ablate?ev.latest_ablate.verdict:"none",rv=ev.latest_review?(ev.latest_review.verification_tier+" / "+ev.latest_review.verdict):"none",cls=(ev.latest_review&&ev.latest_review.heterogeneous_verified)?"b-ok":"b-amb",ks=el("div","kpis"),acts=el("div","acts");
  ks.append(kpi("Ruminate runs",ev.ruminate_count),kpi("Latest ablation",ab),kpi("Council reviews",ev.council_review_count),kpi("Review tier",rv));acts.append(copyPill("vesper evolve ruminate"),copyPill("vesper council review --diff patch.diff"));
  q("card-evolve").replaceChildren(hdr("Poteto evolution & council verification",ev.latest_review?ev.latest_review.verification_tier:"No review",cls),ks,budgetBar("PRINCIPLES.md budget",ev.principles_budget),budgetBar("GOALS.md budget",ev.goals_budget),acts);
}
function renderRules(rr){if(!rr)return;const ks=el("div","kpis"),acts=el("div","acts");ks.append(kpi("Factory locks",rr.total_factory_locks+" ("+rr.outbound_locks+"+"+rr.return_cockpit_locks+")"),kpi("Verified G8","+"+rr.verified_custom_g8+" ("+rr.draft_pending_g8+" draft)"),kpi("Removable bloat",rr.removable_lines_count+" ln / "+fmtB(rr.removable_bytes)),kpi("G8 / Keep prose",rr.codifiable_clause_count+" / "+rr.keep_prose_clause_count));acts.append(copyPill(rr.cli_hint),copyPill("vesper rules --svg rules.svg"));q("card-rules").replaceChildren(hdr("Mechanical displacement receipt (Prayers -> Breakers)",rr.badge_label,rr.badge_state==="PURE_TASTE"?"b-ok":"b-amb"),ks,acts);}
function renderAll(s){q("err-box").style.display="none";q("hdr-meta").textContent="v"+s.version+" | "+s.workspace_name+" | "+(s.offline?"Offline snapshot":"Read-only 127.0.0.1")+" | "+s.generated_at;q("btn-refresh").style.display=s.offline?"none":"inline-block";renderGuard(s.guardrails);renderXray(s.xray,s.offline?s.offline_xray_svg:undefined);renderPager(s.pager,s.offline?s.offline_pages:null);renderJournals(s.journals);renderEvolve(s.evolve);renderRules(s.rules_receipt);}
async function refresh(){if(offlineData){renderAll(offlineData);return;}if(!token){showErr("Missing bootstrap token. Open the URL printed by vesper ui.");return;}try{renderAll(await(await apiGet("/api/snapshot")).json());}catch(e){showErr("Failed to fetch snapshot: "+e.message);}}
q("btn-refresh").onclick=refresh;refresh();})();</script></body></html>
"""

def render_shell_html(offline_snapshot: Optional[Mapping[str, Any]] = None) -> str:
    """Render static shell HTML (zero private data) or self-contained offline HTML."""
    if offline_snapshot is None:
        return _HTML_SHELL_TEMPLATE.replace("__OFFLINE_SCRIPT__", "")
    tag = '<script id="vesper-offline-data" type="application/json">' + _safe_json_for_script(offline_snapshot) + "</script>"
    return _HTML_SHELL_TEMPLATE.replace("__OFFLINE_SCRIPT__", tag)

def export_offline_html(workspace: Path, state_dir: Path, out_path: Path) -> Dict[str, Any]:
    """Build and atomically write a 0600 self-contained offline HTML snapshot (zero sockets)."""
    html_bytes = render_shell_html(build_snapshot(workspace, state_dir, offline=True)).encode("utf-8")
    dest = _load_mod("vesper_ledger_spine", "02_kernel/ledger_spine.py").atomic_write_bytes(out_path, html_bytes, mode=0o600)
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "mode": "export_html",
        "export_path": str(dest), "bytes": len(html_bytes), "workspace": str(workspace), "state_dir": str(state_dir),
    }

class CockpitHTTPServer(http.server.ThreadingHTTPServer):
    """127.0.0.1-locked ThreadingHTTPServer with non-blocking teardown and idle tracking."""
    daemon_threads, allow_reuse_address, block_on_close, request_queue_size = True, True, False, 64

    def __init__(self, port: int, *, workspace: Path, state_dir: Path, idle_timeout: float) -> None:
        self.workspace, self.state_dir, self.idle_timeout = workspace, state_dir, float(idle_timeout)
        self.auth_token, self.activity_lock, self.last_activity = secrets.token_urlsafe(32), threading.Lock(), time.monotonic()
        self._shell_bytes, self._conns = render_shell_html(None).encode("utf-8"), set()
        super().__init__(("127.0.0.1", int(port)), _CockpitRequestHandler)
        self.bound_port = int(self.server_address[1])

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", int(self.server_address[1])
    def get_request(self) -> Tuple[Any, Any]:
        conn, addr = super().get_request()
        conn.settimeout(min(SOCKET_TIMEOUT_SEC, max(0.2, self.idle_timeout)))
        with self.activity_lock: self._conns.add(conn)
        return conn, addr
    def shutdown_request(self, request: Any) -> None:
        with self.activity_lock: self._conns.discard(request)
        super().shutdown_request(request)
    def handle_error(self, request: Any, client_address: Any) -> None: return
    def server_close(self) -> None:
        with self.activity_lock: conns, self._conns = list(self._conns), set()
        for c in conns:
            for op in (lambda s=c: s.shutdown(socket.SHUT_RDWR), c.close):
                try: op()
                except OSError: pass
        super().server_close()
    def touch_activity(self) -> None:
        with self.activity_lock: self.last_activity = time.monotonic()
    def idle_elapsed(self) -> float:
        with self.activity_lock: return time.monotonic() - self.last_activity
    @property
    def bootstrap_url(self) -> str: return f"http://127.0.0.1:{self.bound_port}/#t={self.auth_token}"

class _CockpitRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(min(SOCKET_TIMEOUT_SEC, max(0.2, float(getattr(self.server, "idle_timeout", SOCKET_TIMEOUT_SEC)))))

    def log_message(self, format: str, *args: Any) -> None: return

    def _send_bytes(
        self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8",
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> None:
        self.send_response(status)
        for k, v in SECURITY_HEADERS:
            self.send_header(k, v)
        for k, v in (extra_headers or ()):
            self.send_header(k, v)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def _send_json(self, status: int, payload: Mapping[str, Any], extra_headers: Optional[List[Tuple[str, str]]] = None) -> None:
        self._send_bytes(status, json.dumps(payload, ensure_ascii=True).encode("utf-8"), extra_headers=extra_headers)

    def _host_allowed(self, port: int) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        raw = hosts[0]
        if not raw or not raw.isascii() or any(ch.isspace() for ch in raw) or "@" in raw or raw.endswith("."):
            return False
        return raw == f"127.0.0.1:{port}" or raw.lower() == f"localhost:{port}"

    def _origin_and_fetch_allowed(self, port: int) -> bool:
        origins, sfs = self.headers.get_all("Origin") or [], self.headers.get_all("Sec-Fetch-Site") or []
        if len(origins) > 1 or len(sfs) > 1:
            return False
        if len(origins) == 1 and origins[0] not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
            return False
        if len(sfs) == 1 and sfs[0].strip().lower() not in ("same-origin", "none"):
            return False
        return True

    def _handle_all(self) -> None:
        srv: CockpitHTTPServer = self.server  # type: ignore[assignment]
        port = srv.bound_port
        if not self._host_allowed(port): return self._send_json(403, {"ok": False, "error": "Forbidden Host header"})
        if not self._origin_and_fetch_allowed(port): return self._send_json(403, {"ok": False, "error": "Forbidden cross-origin request"})
        if self.command not in ("GET", "HEAD"): return self._send_json(405, {"ok": False, "error": "Method not allowed"}, extra_headers=[("Allow", "GET, HEAD")])
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/":
            if parsed.query: return self._send_json(403, {"ok": False, "error": "Query parameters forbidden on shell route"})
            srv.touch_activity()
            return self._send_bytes(200, srv._shell_bytes, content_type="text/html; charset=utf-8")
        if parsed.path in ("/api/snapshot", "/api/page", "/api/xray.svg"):
            if "token" in qs or "t" in qs: return self._send_json(403, {"ok": False, "error": "Token query parameter forbidden; use X-Vesper-Token header"})
            toks = self.headers.get_all("X-Vesper-Token") or []
            if len(toks) != 1 or not toks[0] or not hmac.compare_digest(toks[0], srv.auth_token):
                return self._send_json(403, {"ok": False, "error": "Missing or invalid X-Vesper-Token header"})
            srv.touch_activity()
            if parsed.path == "/api/snapshot": return self._send_json(200, build_snapshot(srv.workspace, srv.state_dir, offline=False))
            if parsed.path == "/api/page":
                ids = qs.get("id", [])
                if len(ids) != 1 or not ids[0]: return self._send_json(400, {"ok": False, "error": "Missing page id"})
                try: return self._send_json(200, read_page_readonly(srv.state_dir, ids[0]))
                except PageIntegrityError: return self._send_json(409, {"ok": False, "error": "Page SHA-256 mismatch; unverified bytes withheld"})
                except FileNotFoundError: return self._send_json(404, {"ok": False, "error": "Page not found"})
                except ValueError as exc: return self._send_json(400, {"ok": False, "error": str(exc)})
            return self._send_bytes(
                200, build_xray_svg(srv.workspace).encode("utf-8"), content_type="image/svg+xml; charset=utf-8",
                extra_headers=[("Content-Disposition", 'attachment; filename="vesper-xray.svg"')],
            )
        self._send_json(404, {"ok": False, "error": "Not found"})

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _handle_all

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        if code == 501 and hasattr(self, "headers"):
            return self._handle_all()
        self._send_json(code, {"ok": False, "error": message or "Request error"})

def create_cockpit_server(
    *, port: int = 0, idle_timeout: float = 1800.0,
    workspace: Optional[Union[str, Path]] = None, state_dir: Optional[Union[str, Path]] = None,
) -> CockpitHTTPServer:
    eff_port, eff_timeout, ws, sdir, _ = validate_ui_options(
        port=port, idle_timeout=idle_timeout, workspace=workspace, state_dir=state_dir
    )
    return CockpitHTTPServer(eff_port, workspace=ws, state_dir=sdir, idle_timeout=eff_timeout)

def run_cockpit_ui(
    *, port: int = 0, no_open: bool = False, idle_timeout: float = 1800.0,
    export_html: Optional[Union[str, Path]] = None, workspace: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None, as_json: bool = False,
) -> Dict[str, Any]:
    """Run `vesper ui`: either export offline HTML or serve 127.0.0.1 read-only cockpit."""
    eff_port, eff_timeout, ws, sdir, exp_path = validate_ui_options(
        port=port, idle_timeout=idle_timeout, workspace=workspace, state_dir=state_dir, export_html=export_html
    )
    if exp_path is not None:
        return export_offline_html(ws, sdir, exp_path)
    server, stop_event, reason = CockpitHTTPServer(eff_port, workspace=ws, state_dir=sdir, idle_timeout=eff_timeout), threading.Event(), ["idle_timeout"]
    def _watchdog() -> None:
        step = min(0.1, max(0.02, eff_timeout / 10.0))
        while not stop_event.wait(step):
            if server.idle_elapsed() >= eff_timeout:
                server.shutdown()
                return
    threading.Thread(target=_watchdog, name="vesper-ui-watchdog", daemon=True).start()
    opened_browser = False
    if not no_open and not as_json and sys.stdout.isatty():
        try:
            opened_browser = bool(webbrowser.open(server.bootstrap_url))
        except Exception:
            opened_browser = False
    if not as_json:
        print(f"VesperOS Cockpit (read-only 127.0.0.1): {server.bootstrap_url}\nIdle timeout: {eff_timeout}s | Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        reason[0] = "keyboard_interrupt"
    finally:
        stop_event.set()
        server.server_close()
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "mode": "server_stopped", "host": "127.0.0.1",
        "port": server.bound_port, "idle_timeout": eff_timeout, "opened_browser": opened_browser,
        "shutdown_reason": reason[0], "workspace": str(ws), "state_dir": str(sdir),
    }
