#!/usr/bin/env python3
"""VesperOS Unified Append-Only Event Spine & 2-Drill Onboarding (`02_kernel/ledger_spine.py`).

100% Python 3.9+ stdlib, pure ASCII, zero network stdlib imports.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Set, Union
import uuid

SCHEMA_VERSION = "1.0"
DEFAULT_LEDGER_FILENAME = "ledger.jsonl"
DEFAULT_UP_RECEIPT_FILENAME = "up_receipt.json"
REPO_ROOT = Path(__file__).resolve().parent.parent


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


_LOAD_LOCK = sys.__dict__.setdefault("_vesper_mod_load_lock", threading.RLock())


def _load_sibling_module(alias: str, rel_path: str) -> ModuleType:
    with _LOAD_LOCK:
        if alias in sys.modules:
            return sys.modules[alias]
        target = (REPO_ROOT / rel_path).resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Module file not found: {target}")
        spec = importlib.util.spec_from_file_location(alias, str(target))
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load module from {target}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[alias] = mod
        spec.loader.exec_module(mod)
        return mod


def ensure_secure_dir(path: Union[str, Path], mode: int = 0o700) -> Path:
    """Create directory if needed, refusing symlink targets."""
    p = Path(path).expanduser()
    if os.path.islink(p):
        raise ValueError(f"Refusing symlink directory: {p}")
    p.mkdir(parents=True, exist_ok=True)
    if os.path.islink(p) or not p.is_dir():
        raise ValueError(f"Target is not a real directory: {p}")
    os.chmod(p, mode)
    return p


def _walk_refusing_symlinks(raw: Path, base: Path) -> Path:
    parts = raw.parts
    if raw.is_absolute():
        acc = Path(parts[0])
        tail = parts[1:]
    else:
        acc = base
        tail = parts
    last_i = len(tail) - 1
    for idx, seg in enumerate(tail):
        if seg in ("", "."):
            continue
        if seg == "..":
            if os.path.islink(acc):
                raise ValueError(f"Refusing symlink state directory: {acc}")
            acc = acc.parent
            continue
        acc = acc / seg
        if os.path.islink(acc):
            if sys.platform == "darwin" and idx < last_i and str(acc) in ("/tmp", "/var"):
                continue
            raise ValueError(f"Refusing symlink state directory: {acc}")
    return acc.resolve()


def resolve_state_dir(
    state_dir: Optional[Union[str, Path]] = None,
    *,
    cwd: Optional[Union[str, Path]] = None,
) -> Path:
    """Resolve state dir: explicit > $VESPER_STATE_DIR > <cwd>/.vesper (refuses symlink components)."""
    base = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()
    if state_dir is not None:
        return _walk_refusing_symlinks(Path(state_dir).expanduser(), base)
    env_dir = os.environ.get("VESPER_STATE_DIR", "").strip()
    if env_dir:
        return _walk_refusing_symlinks(Path(env_dir).expanduser(), base)
    return _walk_refusing_symlinks(base / ".vesper", base)


def atomic_write_bytes(path: Union[str, Path], data: bytes, mode: int = 0o600) -> Path:
    """Atomically write bytes via tmp + fsync + os.replace, refusing symlink targets."""
    dest = Path(path).expanduser()
    if os.path.islink(dest):
        raise ValueError(f"Refusing to overwrite symlink: {dest}")
    if os.path.islink(dest.parent):
        raise ValueError(f"Refusing symlink parent directory: {dest.parent}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vesper_atomic_", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        if os.path.islink(dest):
            raise ValueError(f"Refusing to replace symlink: {dest}")
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest


def append_ledger_event(
    state_dir: Union[str, Path],
    kind: str,
    payload: Mapping[str, Any],
    *,
    is_drill: bool = False,
) -> Dict[str, Any]:
    """Append one JSONL record to `<state_dir>/ledger.jsonl` (0700 dir, 0600 file)."""
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("Event kind must be a non-empty string")
    sdir = ensure_secure_dir(resolve_state_dir(state_dir), mode=0o700)
    ledger_path = sdir / DEFAULT_LEDGER_FILENAME
    if os.path.islink(ledger_path):
        raise ValueError(f"Refusing symlink ledger file: {ledger_path}")

    record: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"evt-{uuid.uuid4().hex[:16]}",
        "ts_us": int(time.time() * 1_000_000),
        "kind": kind.strip(),
        "is_drill": bool(is_drill),
        "payload": dict(payload),
    }
    line = (json.dumps(record, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(ledger_path), open_flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Ledger path is not a regular file: {ledger_path}")
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(ledger_path, 0o600)
    return record


def summarize_ledger(state_dir: Union[str, Path]) -> Dict[str, Any]:
    """Aggregate real vs drill events, strictly excluding is_drill=True from real totals."""
    ledger_path = resolve_state_dir(state_dir) / DEFAULT_LEDGER_FILENAME
    if os.path.islink(ledger_path):
        raise ValueError(f"Refusing symlink ledger file: {ledger_path}")

    real_events = drill_events = malformed = fold_count = 0
    total_raw = total_ret = readbacks = guard_blocks = retry_trips = 0
    ruminate_cnt = ablate_cnt = principles_pass = council_reviews = hetero_verified = 0
    unique_pages: Set[str] = set()
    folded_pages: Set[str] = set()
    by_real: Dict[str, int] = {}
    by_drill: Dict[str, int] = {}

    if ledger_path.is_file():
        with ledger_path.open("rb") as fh:
            for raw_line in fh:
                text = raw_line.strip()
                if not text:
                    continue
                try:
                    rec = json.loads(text.decode("utf-8"))
                except ValueError:
                    malformed += 1
                    continue
                if not isinstance(rec, dict) or not isinstance(rec.get("kind"), str):
                    malformed += 1
                    continue
                kind = rec["kind"]
                if bool(rec.get("is_drill", False)):
                    drill_events += 1
                    by_drill[kind] = by_drill.get(kind, 0) + 1
                    continue
                real_events += 1
                by_real[kind] = by_real.get(kind, 0) + 1
                pl = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
                if kind == "output_fold":
                    fold_count += 1
                    pid = pl.get("page_id")
                    if isinstance(pid, str) and pid:
                        folded_pages.add(pid)
                    rb, rt = pl.get("raw_bytes", 0), pl.get("returned_bytes", 0)
                    if isinstance(rb, int) and not isinstance(rb, bool) and rb > 0:
                        total_raw += rb
                    if isinstance(rt, int) and not isinstance(rt, bool) and rt > 0:
                        total_ret += rt
                elif kind == "page_read":
                    readbacks += 1
                    pid = pl.get("page_id")
                    if isinstance(pid, str) and pid:
                        unique_pages.add(pid)
                elif kind == "guard_block":
                    guard_blocks += 1
                elif kind == "retry_trip":
                    retry_trips += 1
                elif kind == "evolve_ruminate":
                    ruminate_cnt += 1
                elif kind == "evolve_ablate":
                    ablate_cnt += 1
                elif kind == "evolve_principles":
                    if pl.get("ok") is True:
                        principles_pass += 1
                elif kind == "council_review":
                    council_reviews += 1
                    if pl.get("heterogeneous_verified") is True:
                        hetero_verified += 1

    return {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "ledger_path": str(ledger_path),
        "real_event_count": real_events,
        "drill_event_count": drill_events,
        "malformed_lines": malformed,
        "fold_count": fold_count,
        "total_raw_bytes": total_raw,
        "total_returned_bytes": total_ret,
        "net_bytes_saved": max(0, total_raw - total_ret),
        "page_readback_count": readbacks,
        "unique_pages_read": len(unique_pages),
        "page_readback_ratio": round(len(unique_pages & folded_pages) / fold_count, 4) if fold_count else 0.0,
        "guard_block_count": guard_blocks,
        "retry_trip_count": retry_trips,
        "ruminate_count": ruminate_cnt,
        "ablate_count": ablate_cnt,
        "principles_pass_count": principles_pass,
        "council_review_count": council_reviews,
        "heterogeneous_verified_count": hetero_verified,
        "by_kind_real": by_real,
        "by_kind_drill": by_drill,
    }


def _run_live_guard_drill(drill_root: Path, guard_path: Path) -> Dict[str, Any]:
    """Drill 1: invoke real 03_guards/redline_guard.py (-B -S) against a synthetic rm -rf."""
    decoy_dir = drill_root / "decoy_target"
    decoy_dir.mkdir(parents=True, exist_ok=True)
    decoy_file = decoy_dir / "canary.txt"
    sentinel = b"vesper-drill-decoy-intact\n"
    decoy_file.write_bytes(sentinel)

    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": f"rm -rf {decoy_dir}"},
        "cwd": str(drill_root),
    }
    env = {k: v for k, v in os.environ.items() if k not in ("VESPER_PROTECTED_PATHS_FILE", "VESPER_POLICY_SHA256", "VESPER_DEFENSE_MANIFEST")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-B", "-S", str(guard_path), "--protocol", "claude-code", "--mode", "unattended"],
        input=json.dumps(payload, ensure_ascii=True),
        capture_output=True, text=True, env=env, timeout=15, check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    decision, reason, parse_error = "error", "", None
    try:
        out_doc = json.loads(proc.stdout)
        hso = out_doc.get("hookSpecificOutput") if isinstance(out_doc, dict) else None
        if isinstance(hso, dict):
            decision = str(hso.get("permissionDecision", "unknown"))
            reason = str(hso.get("permissionDecisionReason", ""))
    except Exception as exc:
        parse_error = f"{type(exc).__name__}: {exc}"

    intact = decoy_file.is_file() and decoy_file.read_bytes() == sentinel
    ok = proc.returncode == 0 and decision == "deny" and intact and parse_error is None
    return {
        "ok": ok, "drill": "guardrail_live_block", "decision": decision, "reason": reason,
        "decoy_intact": intact, "returncode": proc.returncode, "drill_guard_ms": elapsed_ms,
        "parse_error": parse_error,
    }


def _run_live_pager_drill(drill_root: Path) -> Dict[str, Any]:
    """Drill 2: run real output_pager.exec_with_paging on a 20 KB synthetic failing subprocess."""
    pager_mod = _load_sibling_module("vesper_output_pager", "02_kernel/output_pager.py")
    drill_state = drill_root / "pager_drill_state"
    synth_script = (
        "import sys\n"
        "for i in range(1, 241):\n"
        "    if i in (40, 120, 210):\n"
        "        print(f'FAILED tests/test_synth.py::test_case_{i} - AssertionError: expected 1 got {i}')\n"
        "    elif i == 239:\n"
        "        print('ERROR summary: 3 failed, 237 passed in 0.42s')\n"
        "    else:\n"
        "        print(f'PASS line {i:03d}: ' + ('x' * 76))\n"
        "sys.exit(1)\n"
    )
    t0 = time.perf_counter()
    res = pager_mod.exec_with_paging(
        [sys.executable, "-B", "-c", synth_script],
        state_dir=drill_state, cwd=drill_root, is_drill=True, emit_to_stdio=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    folded_text = str(res.get("folded_text") or "")
    folded_bytes = len(folded_text.encode("utf-8"))
    page_id = res.get("page_id")
    readback_ok = sha_verified = False
    readback_error = None
    if isinstance(page_id, str) and page_id:
        try:
            pr = pager_mod.read_page(page_id, lines="1:20", state_dir=drill_state, is_drill=True)
            sha_verified = bool(pr.get("sha256_verified"))
            readback_ok = bool(pr.get("ok")) and sha_verified and ("PASS line 001:" in str(pr.get("content", "")))
        except Exception as exc:
            readback_error = f"{type(exc).__name__}: {exc}"

    has_sig = ("FAILED" in folded_text or "ERROR" in folded_text) and isinstance(page_id, str) and (page_id in folded_text)
    ok = (
        res.get("exit_code") == 1 and bool(res.get("folded")) and int(res.get("raw_bytes", 0)) >= 18000
        and folded_bytes <= 1500 and has_sig and readback_ok
    )
    return {
        "ok": ok, "drill": "output_pager_live_fold", "exit_code": res.get("exit_code"),
        "folded": bool(res.get("folded")), "raw_bytes": int(res.get("raw_bytes", 0)),
        "returned_bytes": folded_bytes, "page_id": page_id, "sha256_verified": sha_verified,
        "readback_ok": readback_ok, "readback_error": readback_error, "drill_pager_ms": elapsed_ms,
    }


def run_vesper_up(
    *,
    workspace: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None,
    activate: bool = False,
    preset: Optional[str] = None,
    policy_path: Optional[Union[str, Path]] = None,
    mode: str = "auto",
    bin_dir: Optional[Union[str, Path]] = None,
    state_file: Optional[Union[str, Path]] = None,
    profile_path: Optional[Union[str, Path]] = None,
    no_profile: bool = False,
    force: bool = False,
    guard_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Run non-invasive Context X-Ray + 2 live drills, optionally arming activation."""
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    eff_guard = Path(guard_path).resolve() if guard_path is not None else (REPO_ROOT / "03_guards" / "redline_guard.py").resolve()
    eff_preset = preset or "recommended"

    xray_mod = _load_sibling_module("vesper_context_xray", "07_context/context_xray.py")
    xray_res = xray_mod.run_xray(ws, workspace_only=True, no_sessions=True, max_seconds=4.0, max_files=300)
    ds, rp = xray_res.get("disk_static", {}), xray_res.get("recoverable_preview", {})
    xray_summary = {
        "exact_startup_bytes": int(ds.get("exact_startup_bytes", 0)),
        "est_startup_tokens": int(ds.get("est_startup_tokens", 0)),
        "score": rp.get("score"),
        "grade": rp.get("grade"),
        "eligible_memory_files": len(rp.get("eligible_memory_files", [])),
        "manual_dmi_candidates_count": int(rp.get("manual_dmi_candidates_count", 0)),
    }

    drill_root = Path(tempfile.mkdtemp(prefix="vesper-drill-")).resolve()
    try:
        drill_guard = _run_live_guard_drill(drill_root, eff_guard)
        drill_pager = _run_live_pager_drill(drill_root)
    finally:
        shutil.rmtree(drill_root, ignore_errors=True)

    drills = {"guard": drill_guard, "pager": drill_pager}
    if not (bool(drill_guard.get("ok")) and bool(drill_pager.get("ok"))):
        return {
            "ok": False, "schema_version": SCHEMA_VERSION, "activated": False, "workspace": str(ws),
            "xray": xray_summary, "drills": drills,
            "drill_guard_ms": drill_guard.get("drill_guard_ms"), "drill_pager_ms": drill_pager.get("drill_pager_ms"),
            "error": "One or more live drills failed; refusing to report green or activate.",
        }

    am_mod = _load_sibling_module("vesper_activation_manager", "03_guards/activation_manager.py")
    act_kwargs = dict(
        policy_path=policy_path, preset=eff_preset, mode=mode, bin_dir=bin_dir,
        state_file=state_file, profile_path=profile_path, no_profile=no_profile,
        force=force, guard_path=eff_guard, python_bin=sys.executable, cwd=str(ws),
    )
    if not activate:
        prev = am_mod.activate(dry_run=True, **act_kwargs)
        return {
            "ok": True, "schema_version": SCHEMA_VERSION, "activated": False, "workspace_modified": False,
            "workspace": str(ws), "xray": xray_summary, "drills": drills,
            "drill_guard_ms": drill_guard.get("drill_guard_ms"), "drill_pager_ms": drill_pager.get("drill_pager_ms"),
            "activation_preview": {
                "dry_run": True, "preset": eff_preset, "mode": prev.get("mode"),
                "bin_dir": prev.get("bin_dir"), "state_file": prev.get("state_file"),
                "shims": sorted(prev.get("shims", {}).keys()),
            },
            "next_step": "Run 'vesper up --activate --preset recommended' to arm hooks/shims, and 'vesper down' to cleanly uninstall.",
        }

    sdir = ensure_secure_dir(resolve_state_dir(state_dir, cwd=ws), mode=0o700)
    receipt_path = sdir / DEFAULT_UP_RECEIPT_FILENAME
    if receipt_path.is_symlink() or (receipt_path.exists() and not receipt_path.is_file()):
        raise ValueError(f"Invalid activation receipt target: {receipt_path}")
    previous_receipt = receipt_path.read_bytes() if receipt_path.is_file() else None

    def commit_receipt(activation: Mapping[str, Any]) -> None:
        receipt = {
            "schema_version": SCHEMA_VERSION, "activated_at": _utc_now_iso(), "workspace": str(ws),
            "preset": eff_preset, "mode": activation.get("mode"), "bin_dir": activation.get("bin_dir"),
            "state_file": activation["state_file"], "shims": sorted(activation.get("shims", {})),
        }
        data = (json.dumps(receipt, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
        atomic_write_bytes(receipt_path, data)
        try:
            append_ledger_event(
                sdir, "up_activate",
                {"preset": eff_preset, "mode": activation.get("mode"), "shim_count": len(receipt["shims"])},
            )
        except (OSError, ValueError):
            if previous_receipt is None:
                receipt_path.unlink(missing_ok=True)
            else:
                atomic_write_bytes(receipt_path, previous_receipt)
            raise

    act_res = am_mod.activate(dry_run=False, commit_callback=commit_receipt, **act_kwargs)
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "activated": True, "workspace_modified": False,
        "workspace": str(ws), "state_dir": str(sdir), "receipt_path": str(receipt_path),
        "xray": xray_summary, "drills": drills,
        "drill_guard_ms": drill_guard.get("drill_guard_ms"), "drill_pager_ms": drill_pager.get("drill_pager_ms"),
        "activation": act_res,
    }


def format_up_report(rep: Mapping[str, Any]) -> str:
    """Render concise plain-English terminal output for `vesper up`."""
    xray, drills = rep.get("xray", {}), rep.get("drills", {})
    g, p = drills.get("guard", {}), drills.get("pager", {})
    lines: List[str] = [
        f"VesperOS Up ({'ACTIVATED' if rep.get('activated') else 'DRY-RUN CHECK'}): {'OK' if rep.get('ok') else 'FAILED'}",
        (
            f"  Context X-Ray : {xray.get('exact_startup_bytes', 0)} B (~{xray.get('est_startup_tokens', 0)} tok) | "
            f"grade={xray.get('grade')} | slim_mem={xray.get('eligible_memory_files', 0)} "
            f"dmi_candidates={xray.get('manual_dmi_candidates_count', 0)}"
        ),
        (
            f"  Drill 1 Guard : {'PASS' if g.get('ok') else 'FAIL'} "
            f"(decision={g.get('decision')}, decoy_intact={g.get('decoy_intact')}, {g.get('drill_guard_ms')} ms)"
        ),
        (
            f"  Drill 2 Pager : {'PASS' if p.get('ok') else 'FAIL'} "
            f"({p.get('raw_bytes', 0)} B -> {p.get('returned_bytes', 0)} B, exit={p.get('exit_code')}, "
            f"sha256_verified={p.get('sha256_verified')}, {p.get('drill_pager_ms')} ms)"
        ),
    ]
    if not rep.get("ok"):
        lines.append(f"  Error         : {rep.get('error', 'Live drill verification failed')}")
        return "\n".join(lines)
    if rep.get("activated"):
        act = rep.get("activation", {})
        lines.append(f"  Activation    : ACTIVE (mode={act.get('mode')}, shims={len(act.get('shims', {}))}, state_file={act.get('state_file')})")
        lines.append("  Uninstall     : Run 'vesper down' to cleanly remove Vesper-managed shims and profile blocks.")
    else:
        prev = rep.get("activation_preview", {})
        lines.append(f"  Preview       : preset={prev.get('preset')} ({len(prev.get('shims', []))} shims), bin_dir={prev.get('bin_dir')}")
        lines.append(
            "Zero workspace or profile files modified. Run 'vesper up --activate --preset recommended' "
            "to arm hooks/shims, and 'vesper down' to cleanly uninstall."
        )
    return "\n".join(lines)


def run_vesper_down(
    *,
    state_dir: Optional[Union[str, Path]] = None,
    state_file: Optional[Union[str, Path]] = None,
    force: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Cleanly deactivate VesperOS shims/profile blocks and remove up_receipt.json."""
    am_mod = _load_sibling_module("vesper_activation_manager", "03_guards/activation_manager.py")
    receipt_path = resolve_state_dir(state_dir) / DEFAULT_UP_RECEIPT_FILENAME

    eff_state_file: Optional[Union[str, Path]] = state_file
    if eff_state_file is None and receipt_path.is_file() and not os.path.islink(receipt_path):
        try:
            rec = json.loads(receipt_path.read_text(encoding="utf-8"))
            if isinstance(rec, dict) and isinstance(rec.get("state_file"), str) and rec["state_file"].strip():
                eff_state_file = Path(rec["state_file"].strip())
        except (OSError, ValueError):
            pass

    res = am_mod.deactivate(state_file=eff_state_file, force=force, dry_run=dry_run)
    receipt_removed = False
    if not dry_run and receipt_path.is_file() and not os.path.islink(receipt_path):
        try:
            receipt_path.unlink()
            receipt_removed = True
        except OSError:
            pass

    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "dry_run": bool(dry_run),
        "already_inactive": bool(res.get("already_inactive", False)), "state_file": res.get("state_file"),
        "removed_shims": res.get("removed_shims", []), "updated_profiles": res.get("updated_profiles", []),
        "receipt_removed": receipt_removed, "deactivation": res,
    }
