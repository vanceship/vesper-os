#!/usr/bin/env python3
"""VesperOS Process-Boundary Output Pager, Retry Breaker & Managed Slimmers (`02_kernel/output_pager.py`).

100% Python 3.9+ stdlib, pure ASCII, zero network stdlib imports.
"""

from __future__ import annotations

from datetime import datetime, timezone
import difflib, errno, hashlib, hmac, importlib.util, json, os
from pathlib import Path
import re, sqlite3, stat, subprocess, sys, time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union
import uuid

SCHEMA_VERSION = "1.0"
DEFAULT_THRESHOLD_BYTES = 4096
DEFAULT_THRESHOLD_LINES = 80
DEFAULT_PAGE_MAX_BYTES = 16384
MAX_FOLDED_STDOUT_BYTES = 1400
RETRY_BLOCK_EXIT_CODE = 125
HOST_SUPPORT_NOTE = "claude-code_confirmed (other hosts: check docs)"
MANAGED_BEGIN = "<!-- vesper:begin -->"
MANAGED_END = "<!-- vesper:end -->"

AGENT_ENV_MARKERS: Tuple[str, ...] = ("CLAUDECODE", "CODEX_SANDBOX", "CODEX_CI", "ANTIGRAVITY_AGENT", "CURSOR_TRACE_ID", "VESPER_AGENT_FOLD")
MACHINE_OUTPUT_FLAGS: frozenset[str] = frozenset({"--json", "--porcelain", "-z", "--null", "--format=json", "--quiet", "-q"})
SHIM_HEAVY_ALLOWLIST: frozenset[str] = frozenset({"pytest", "cargo", "npm", "pnpm", "yarn", "jest", "vitest", "go", "mvn", "gradle", "ctest"})
SHIM_GIT_SUBCOMMANDS: frozenset[str] = frozenset({"diff", "log", "show"})
CLIENT_RULE_FILES: Dict[str, str] = {"claude": "CLAUDE.md", "codex": "AGENTS.md", "cursor": ".cursorrules", "gemini": "GEMINI.md"}

PAGE_ID_RE = re.compile(r"^(?:[0-9a-f]{64}|[A-Za-z0-9][A-Za-z0-9-]{3,63})$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DIAG_LINE_RE = re.compile(r"(?:FAILED|ERROR|error\[|ERR!|\bFAIL\b|Traceback|AssertionError|Exception:|panic:|[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}:\d+)")
_VOLATILE_SIG_RE = re.compile(r"(?:0x[0-9a-fA-F]+|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\b\d+\.\d+\s*(?:s|ms|us|sec|secs)\b|\b\d+\s*ms\b|/tmp/[^\s:]+|/var/folders/[^\s:]+)")
_WS_SKIP_DIRS = frozenset({".git", ".vesper", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"})
REPO_ROOT = Path(__file__).resolve().parent.parent

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def _load_ledger_spine() -> ModuleType:
    alias = "vesper_ledger_spine"
    if alias in sys.modules:
        return sys.modules[alias]
    target = (REPO_ROOT / "02_kernel" / "ledger_spine.py").resolve()
    spec = importlib.util.spec_from_file_location(alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load ledger_spine from {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod

def _normalize_returncode(rc: int) -> int:
    return (128 + abs(rc)) if rc < 0 else int(rc)

def _count_lines(raw: bytes) -> int:
    return 0 if not raw else raw.count(b"\n") + (0 if raw.endswith(b"\n") else 1)


def _first_git_subcommand(args: Sequence[str]) -> Optional[str]:
    i, n = 0, len(args)
    while i < n:
        tok = args[i]
        if tok in ("-C", "-c", "--git-dir", "--work-tree"):
            i += 2
        elif tok.startswith("-"):
            i += 1
        else:
            return tok.lower()
    return None


def _has_machine_output_flag(args: Sequence[str]) -> bool:
    for idx, tok in enumerate(args):
        if tok in MACHINE_OUTPUT_FLAGS or tok.startswith(("--format=json", "--porcelain=")) or (tok == "--format" and idx + 1 < len(args) and args[idx + 1].lower() == "json"):
            return True
    return False


def _shim_wrap_passthrough_reason(cmd: Sequence[str], *, env: Mapping[str, str], stdout_isatty: bool) -> Optional[str]:
    if stdout_isatty:
        return "shim_interactive_tty"
    if not any(bool(env.get(k, "").strip()) for k in AGENT_ENV_MARKERS):
        return "shim_no_agent_marker"
    if _has_machine_output_flag(cmd[1:]):
        return "shim_machine_output_flag"
    exe = Path(cmd[0]).name.lower()
    if exe in SHIM_HEAVY_ALLOWLIST:
        return None
    if exe == "git":
        sub = _first_git_subcommand(cmd[1:])
        return None if sub in SHIM_GIT_SUBCOMMANDS else f"shim_git_subcommand_not_allowlisted:{sub or 'none'}"
    return f"shim_command_not_allowlisted:{exe}"


def compute_workspace_state_digest(cwd: Union[str, Path], *, state_dir: Optional[Path] = None) -> str:
    """Digest workspace edits and git metadata, excluding pager state."""
    root, h = Path(cwd).expanduser().resolve(), hashlib.sha256()
    git_dir = root / ".git"
    if git_dir.is_dir():
        for name in ("HEAD", "index"):
            gp = git_dir / name
            try:
                st = os.lstat(gp)
                h.update(f"git:{name}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8"))
                if name == "HEAD" and stat.S_ISREG(st.st_mode) and st.st_size <= 4096:
                    head_raw = gp.read_bytes()
                    h.update(head_raw)
                    head_txt = head_raw.decode("utf-8", errors="replace").strip()
                    if head_txt.startswith("ref:") and (git_dir / head_txt[4:].strip()).is_file():
                        h.update((git_dir / head_txt[4:].strip()).read_bytes())
            except OSError:
                pass
    entries: List[Tuple[str, Path, os.stat_result]] = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(n for n in dns if n not in _WS_SKIP_DIRS and Path(dp, n) != state_dir and not os.path.islink(os.path.join(dp, n)))
        for fn in sorted(fns):
            p = Path(dp) / fn
            if fn not in _WS_SKIP_DIRS and p != state_dir:
                try:
                    entries.append((p.relative_to(root).as_posix(), p, os.lstat(p)))
                except OSError:
                    continue
    hash_contents = len(entries) <= 100
    for rel, p, st in entries:
        h.update(f"{rel}|{st.st_mode}|{st.st_size}|{st.st_mtime_ns}|{st.st_ino}\n".encode("utf-8"))
        if hash_contents and stat.S_ISREG(st.st_mode) and st.st_size <= 65536:
            try:
                h.update(_sha256_bytes(p.read_bytes()).encode("ascii"))
            except OSError:
                pass
    return h.hexdigest()

def _extract_high_signal_lines(text: str) -> List[str]:
    lines, diag, diag_idx, tail = text.splitlines(), [], set(), []
    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if s and _DIAG_LINE_RE.search(s):
            diag.append(f"L{idx}: {s if len(s) <= 160 else s[:157] + '...'}")
            diag_idx.add(idx)
            if len(diag) >= 15:
                break
    for idx in range(len(lines), 0, -1):
        if idx not in diag_idx and lines[idx - 1].strip():
            s = lines[idx - 1].strip()
            tail.append(f"L{idx}: {s if len(s) <= 160 else s[:157] + '...'}")
            if len(tail) >= 5:
                break
    return diag + list(reversed(tail))

def _build_folded_summary(*, raw_bytes: int, raw_lines: int, exit_code: int, page_id: str, text: str) -> Tuple[str, int]:
    """Build bounded <= 1,400 byte folded summary with accurate returned_bytes header."""
    footer = f"[VESPER PAGE] Full output saved losslessly: vesper page {page_id} --lines 1:80 | vesper page {page_id} --grep ERROR"
    def _render(chosen: Sequence[str], ret_len: int) -> str:
        return "\n".join([f"[VESPER FOLDED] {raw_bytes} B ({raw_lines} lines) -> {ret_len} B | exit={exit_code} | page={page_id}", *chosen, footer]) + "\n"
    chosen: List[str] = []
    for line in _extract_high_signal_lines(text):
        if len(_render(chosen + [line], 9999).encode("utf-8")) <= MAX_FOLDED_STDOUT_BYTES:
            chosen.append(line)
        else:
            break
    est = len(_render(chosen, 0).encode("utf-8"))
    out = _render(chosen, est)
    for _ in range(3):
        actual = len(out.encode("utf-8"))
        if actual == est:
            break
        est, out = actual, _render(chosen, actual)
    return out, len(out.encode("utf-8"))


def _compute_error_signature(exit_code: int, text: str) -> str:
    sig_lines = _extract_high_signal_lines(text) or [ln.strip() for ln in text.splitlines()[-20:] if ln.strip()]
    normalized = "\n".join(_VOLATILE_SIG_RE.sub("<VAR>", ln) for ln in sig_lines)
    return _sha256_bytes(f"rc={exit_code}\n{normalized}".encode("utf-8", errors="replace"))


def _load_retry_state(path: Path) -> Dict[str, Any]:
    if os.path.islink(path) or not path.is_file():
        return {"schema_version": SCHEMA_VERSION, "entries": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"schema_version": SCHEMA_VERSION, "entries": {}}
    return data if (isinstance(data, dict) and isinstance(data.get("entries"), dict)) else {"schema_version": SCHEMA_VERSION, "entries": {}}


def _write_json_atomic(ledger_mod: ModuleType, path: Path, doc: Mapping[str, Any]) -> None:
    ledger_mod.atomic_write_bytes(path, (json.dumps(doc, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)


def _save_retry_state(ledger_mod: ModuleType, path: Path, state: Mapping[str, Any]) -> None:
    try:
        ledger_mod.ensure_secure_dir(path.parent, mode=0o700)
        _write_json_atomic(ledger_mod, path, state)
    except (OSError, ValueError):
        pass


def _write_stdio_bytes(stdout_bytes: bytes, stderr_bytes: bytes) -> None:
    for buf, data in ((sys.stdout.buffer, stdout_bytes), (sys.stderr.buffer, stderr_bytes)):
        if data:
            buf.write(data)
            buf.flush()


def _exec_start_error(exc: OSError, command: str, emit_to_stdio: bool) -> Dict[str, Any]:
    if isinstance(exc, FileNotFoundError):
        code, reason, detail = 127, "command_not_found", "command not found"
    elif isinstance(exc, PermissionError) or exc.errno in (errno.ENOEXEC, errno.EISDIR, errno.ENOTDIR):
        code, reason, detail = 126, "command_not_executable", "cannot execute command"
    else:
        raise exc
    message = f"vesper exec: {detail}: {command}"
    if emit_to_stdio:
        print(message, file=sys.stderr)
    return {"ok": False, "exit_code": code, "folded": False, "retry_blocked": False,
            "passthrough_reason": reason, "page_id": None, "error": message}


def _run_direct_passthrough(cmd: Sequence[str], *, cwd: Path, env: Mapping[str, str], reason: str, emit_to_stdio: bool) -> Dict[str, Any]:
    try:
        if emit_to_stdio:
            rc = _normalize_returncode(subprocess.run(cmd, cwd=str(cwd), env=env, check=False).returncode)
            return {"ok": rc == 0, "exit_code": rc, "folded": False, "retry_blocked": False, "passthrough_reason": reason, "page_id": None}
        proc = subprocess.run(cmd, cwd=str(cwd), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        rc, out_b, err_b = _normalize_returncode(proc.returncode), proc.stdout or b"", proc.stderr or b""
        return {"ok": rc == 0, "exit_code": rc, "folded": False, "retry_blocked": False, "passthrough_reason": reason, "page_id": None, "raw_bytes": len(out_b) + len(err_b), "stdout_bytes": out_b, "stderr_bytes": err_b}
    except OSError as exc:
        return _exec_start_error(exc, cmd[0], emit_to_stdio)


def exec_with_paging(
    command: Sequence[str], *, threshold_bytes: int = DEFAULT_THRESHOLD_BYTES, threshold_lines: int = DEFAULT_THRESHOLD_LINES,
    state_dir: Optional[Union[str, Path]] = None, allow_retry: bool = False, force_fold: bool = False, is_drill: bool = False,
    cwd: Optional[Union[str, Path]] = None, env: Optional[Mapping[str, str]] = None, stdout_isatty: Optional[bool] = None, emit_to_stdio: bool = True,
) -> Dict[str, Any]:
    """Execute subprocess with 4 passthrough locks, lossless output paging, and retry breaker."""
    cmd = list(command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise ValueError("vesper exec requires a command to execute")

    eff_env = dict(os.environ if env is None else env)
    eff_cwd = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()
    eff_isatty = sys.stdout.isatty() if stdout_isatty is None else bool(stdout_isatty)
    ledger_mod = _load_ledger_spine()

    if eff_env.get("VESPER_PASSTHROUGH") == "1":
        return _run_direct_passthrough(cmd, cwd=eff_cwd, env=eff_env, reason="env_passthrough", emit_to_stdio=emit_to_stdio)
    if eff_env.get("VESPER_SHIM_WRAP") == "1":
        pt_reason = _shim_wrap_passthrough_reason(cmd, env=eff_env, stdout_isatty=eff_isatty)
        if pt_reason is not None:
            return _run_direct_passthrough(cmd, cwd=eff_cwd, env=eff_env, reason=pt_reason, emit_to_stdio=emit_to_stdio)

    eff_state_dir: Optional[Path] = None
    try:
        eff_state_dir = ledger_mod.resolve_state_dir(state_dir, cwd=eff_cwd)
    except (OSError, ValueError):
        eff_state_dir = None

    retry_path = (eff_state_dir / "retry_breaker.json") if eff_state_dir is not None else None
    cmd_key = _sha256_bytes(json.dumps(cmd, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
    ws_digest = "" if is_drill else compute_workspace_state_digest(eff_cwd, state_dir=eff_state_dir)

    if not is_drill and retry_path is not None and eff_state_dir is not None:
        entry = _load_retry_state(retry_path)["entries"].get(cmd_key)
        if isinstance(entry, dict) and int(entry.get("consecutive_failures", 0)) >= 2 and entry.get("last_ws_digest") == ws_digest and not allow_retry:
            last_rc, last_pid = int(entry.get("last_exit_code", 1)), str(entry.get("last_page_id") or "none")
            msg = f"[VESPER RETRY BREAKER] Blocked 3rd identical failing run with 0 workspace changes (last exit={last_rc}, page={last_pid}). Inspect the page or modify files before retrying.\n"
            if emit_to_stdio:
                sys.stderr.write(msg)
                sys.stderr.flush()
            try:
                ledger_mod.append_ledger_event(eff_state_dir, "retry_trip", {"cmd": cmd, "last_exit_code": last_rc, "last_page_id": last_pid}, is_drill=False)
            except (OSError, ValueError):
                pass
            return {"ok": False, "exit_code": RETRY_BLOCK_EXIT_CODE, "folded": False, "retry_blocked": True, "passthrough_reason": None, "page_id": last_pid if last_pid != "none" else None, "message": msg.strip()}

    try:
        proc = subprocess.run(cmd, cwd=str(eff_cwd), env=eff_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    except OSError as exc:
        return _exec_start_error(exc, cmd[0], emit_to_stdio)

    rc = _normalize_returncode(proc.returncode)
    out_bytes, err_bytes = proc.stdout or b"", proc.stderr or b""
    combined = (out_bytes + (b"" if out_bytes.endswith(b"\n") else b"\n") + err_bytes) if (out_bytes and err_bytes) else (out_bytes or err_bytes)
    raw_bytes, raw_lines, is_binary = len(combined), _count_lines(combined), (b"\x00" in combined)
    should_fold = (not is_binary) and (force_fold or raw_bytes >= int(threshold_bytes) or raw_lines >= int(threshold_lines))

    page_id: Optional[str] = None
    sha256_hex: Optional[str] = None
    passthrough_reason: Optional[str] = None
    folded, folded_text, returned_bytes = False, "", raw_bytes

    if not should_fold:
        passthrough_reason = "binary_output" if is_binary else "below_threshold"
        if emit_to_stdio:
            _write_stdio_bytes(out_bytes, err_bytes)
    else:
        page_id = f"pg-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
        folded_text, returned_bytes = _build_folded_summary(raw_bytes=raw_bytes, raw_lines=raw_lines, exit_code=rc, page_id=page_id, text=combined.decode("utf-8", errors="replace"))
        sha256_hex = _sha256_bytes(combined)
        meta = {
            "schema_version": SCHEMA_VERSION, "page_id": page_id, "sha256": sha256_hex, "raw_bytes": raw_bytes,
            "raw_lines": raw_lines, "returned_bytes": returned_bytes, "exit_code": rc, "cmd": cmd,
            "created_us": int(time.time() * 1_000_000), "readback_count": 0, "is_drill": bool(is_drill),
        }
        try:
            if eff_state_dir is None:
                raise ValueError("State directory unavailable or refused")
            sdir = ledger_mod.ensure_secure_dir(eff_state_dir, mode=0o700)
            pages_dir = ledger_mod.ensure_secure_dir(sdir / "pages", mode=0o700)
            ledger_mod.atomic_write_bytes(pages_dir / f"{page_id}.log", combined, mode=0o600)
            _write_json_atomic(ledger_mod, pages_dir / f"{page_id}.json", meta)
            if not is_drill:
                cas_dir = ledger_mod.ensure_secure_dir(ledger_mod.ensure_secure_dir(ledger_mod.ensure_secure_dir(sdir / "blobs", mode=0o700) / "sha256", mode=0o700) / sha256_hex[:2], mode=0o700)
                cas_blob = cas_dir / sha256_hex
                if not cas_blob.is_file():
                    ledger_mod.atomic_write_bytes(cas_blob, combined, mode=0o600)
            ledger_mod.append_ledger_event(
                sdir, "output_fold",
                {"page_id": page_id, "sha256": sha256_hex, "raw_bytes": raw_bytes, "raw_lines": raw_lines, "returned_bytes": returned_bytes, "exit_code": rc, "cmd0": Path(cmd[0]).name},
                is_drill=is_drill,
            )
            folded = True
            if emit_to_stdio:
                sys.stdout.write(folded_text)
                sys.stdout.flush()
        except (OSError, ValueError):
            page_id = sha256_hex = None
            folded, folded_text, returned_bytes, passthrough_reason = False, "", raw_bytes, "storage_fallback"
            if emit_to_stdio:
                _write_stdio_bytes(out_bytes, err_bytes)

    if not is_drill and retry_path is not None:
        retry_state = _load_retry_state(retry_path)
        if rc == 0:
            if cmd_key in retry_state["entries"]:
                retry_state["entries"].pop(cmd_key, None)
                _save_retry_state(ledger_mod, retry_path, retry_state)
        else:
            err_sig = _compute_error_signature(rc, combined.decode("utf-8", errors="replace"))
            prev = retry_state["entries"].get(cmd_key)
            streak = (int(prev.get("consecutive_failures", 1)) + 1) if (isinstance(prev, dict) and prev.get("last_ws_digest") == ws_digest and prev.get("last_error_sig") == err_sig) else 1
            retry_state["entries"][cmd_key] = {
                "cmd": cmd, "consecutive_failures": streak, "last_exit_code": rc, "last_error_sig": err_sig,
                "last_ws_digest": ws_digest, "last_page_id": page_id or "none", "updated_us": int(time.time() * 1_000_000),
            }
            _save_retry_state(ledger_mod, retry_path, retry_state)

    return {
        "ok": rc == 0, "exit_code": rc, "folded": folded, "retry_blocked": False, "passthrough_reason": passthrough_reason,
        "page_id": page_id, "sha256": sha256_hex, "raw_bytes": raw_bytes, "raw_lines": raw_lines, "returned_bytes": returned_bytes,
        "folded_text": folded_text if folded else None, "stdout_bytes": None if emit_to_stdio else out_bytes, "stderr_bytes": None if emit_to_stdio else err_bytes,
    }


def _parse_line_range(spec: str, total_lines: int) -> Tuple[int, int]:
    cleaned = spec.strip()
    sep = ":" if ":" in cleaned else ("-" if "-" in cleaned else None)
    if sep is None:
        start = end = int(cleaned)
    else:
        left, right = cleaned.split(sep, 1)
        start = int(left) if left.strip() else 1
        end = int(right) if right.strip() else max(total_lines, start)
    if start < 1 or end < start:
        raise ValueError(f"Invalid line range {spec!r}; expected START:END or START-END with 1 <= START <= END")
    return start, min(end, total_lines)


def _check_sqlite_digest_and_record_recall(sdir: Path, page_id: str, verify: bool, returned_bytes: Optional[int] = None) -> Optional[int]:
    db_p = sdir / "state.sqlite"
    if os.path.islink(db_p):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink SQLite database: {db_p}")
    if not db_p.exists():
        return None
    if not db_p.is_file() or db_p.stat().st_size == 0:
        raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt or empty SQLite state database: {db_p}")
    try:
        conn = sqlite3.connect(str(db_p))
        try:
            if verify:
                qc = conn.execute("PRAGMA quick_check(1)").fetchone()
                if not qc or str(qc[0]).lower() != "ok":
                    raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt SQLite state database: {db_p}")
            has_tbl = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pages'").fetchone()
            if not has_tbl:
                if verify:
                    raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt or uninitialized SQLite state database missing pages table: {db_p}")
                return None
            row = conn.execute("SELECT blob_sha256, readback_count FROM pages WHERE page_id = ?", (page_id,)).fetchone()
            if row is not None:
                rec_sha = str(row[0] or "")
                if not SHA256_HEX_RE.fullmatch(rec_sha) or not hmac.compare_digest(rec_sha, page_id):
                    raise ValueError(f"[VESPER INTEGRITY ERROR] SQLite page SHA-256 digest invalid or mismatched for {page_id}")
                rb_cnt = int(row[1] or 0)
                if returned_bytes is not None:
                    rb_cnt += 1
                    ts_ms = int(time.time() * 1000)
                    rec_tok = max(0, (int(returned_bytes) + 2) // 4) if returned_bytes > 0 else 0
                    conn.execute("UPDATE pages SET readback_count = ? WHERE page_id = ?", (rb_cnt, page_id))
                    has_sav = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ledger_savings'").fetchone()
                    if has_sav:
                        conn.execute(
                            "INSERT INTO ledger_savings(ts_ms, source, uncached_tokens_saved, cached_tokens_saved, recall_tokens_spent, retry_penalty_tokens, net_honest_tokens) VALUES (?, 'page_recall', 0, 0, ?, 0, ?)",
                            (ts_ms, rec_tok, -rec_tok),
                        )
                    conn.commit()
                return rb_cnt
            return None
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt SQLite state database ({db_p}): {exc}") from exc


def read_page(
    page_id: str, *, lines: Optional[str] = None, grep: Optional[str] = None, raw: bool = False,
    verify: bool = False, max_bytes: int = DEFAULT_PAGE_MAX_BYTES,
    state_dir: Optional[Union[str, Path]] = None, is_drill: Optional[bool] = None,
) -> Dict[str, Any]:
    """Read back a SHA-256 verified folded page (both pg-* and 64-hex CAS) and record recall."""
    if not isinstance(page_id, str) or not PAGE_ID_RE.fullmatch(page_id):
        raise ValueError(f"Invalid page_id {page_id!r}: must match {PAGE_ID_RE.pattern}")
    if len(page_id) == 64 and not page_id.startswith("pg-") and not SHA256_HEX_RE.fullmatch(page_id):
        raise ValueError(f"Invalid 64-char SHA-256 page_id {page_id!r}: expected lowercase hexadecimal")
    if raw and (lines is not None or grep is not None):
        raise ValueError("--raw cannot be combined with --lines or --grep")
    ledger_mod = _load_ledger_spine()
    sdir = ledger_mod.resolve_state_dir(state_dir)
    if os.path.islink(sdir):
        raise ValueError(f"Refusing symlink state directory: {sdir}")
    pages_dir = sdir / "pages"
    if os.path.islink(pages_dir):
        raise ValueError(f"Refusing symlink pages directory: {pages_dir}")

    is_hex_id = bool(SHA256_HEX_RE.fullmatch(page_id))
    log_path, meta_path = pages_dir / f"{page_id}.log", pages_dir / f"{page_id}.json"
    storage_kind = "python_pages"
    raw_data: Optional[bytes] = None
    actual_sha = ""
    meta: Dict[str, Any] = {}

    if not is_hex_id or log_path.exists() or meta_path.exists() or os.path.islink(log_path) or os.path.islink(meta_path):
        for p in (log_path, meta_path):
            if os.path.islink(p):
                raise ValueError(f"Refusing symlink page artifact: {p}")
            if not p.is_file():
                raise FileNotFoundError(f"[VESPER INTEGRITY ERROR] Page artifact not found in {sdir}: {page_id}")
            if not p.resolve().is_relative_to(pages_dir.resolve()):
                raise ValueError(f"Page path escapes pages directory: {p}")
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt page metadata for {page_id}: {exc}") from exc
        if not isinstance(meta, dict) or meta.get("page_id") != page_id:
            raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt page metadata for {page_id}")
        expected_sha = str(meta.get("sha256") or "")
        if not SHA256_HEX_RE.fullmatch(expected_sha):
            raise ValueError(f"[VESPER INTEGRITY ERROR] Legacy or corrupt page metadata missing valid SHA-256 digest for {page_id}")
        if verify and (sdir / "ledger.jsonl").exists():
            lp = sdir / "ledger.jsonl"
            if os.path.islink(lp):
                raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink ledger: {lp}")
            for raw_ln in lp.read_bytes().splitlines():
                if not raw_ln.strip():
                    continue
                rec = json.loads(raw_ln.decode("utf-8"))
                pl = rec.get("payload") if isinstance(rec, dict) else None
                if isinstance(pl, dict) and pl.get("page_id") == page_id and "sha256" in pl:
                    if not hmac.compare_digest(str(pl.get("sha256") or ""), expected_sha):
                        raise ValueError(f"[VESPER INTEGRITY ERROR] Ledger SHA-256 mismatch for {page_id}")
        raw_data = log_path.read_bytes()
        actual_sha = _sha256_bytes(raw_data)
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise ValueError(f"[VESPER INTEGRITY ERROR] Page SHA-256 mismatch for {page_id}")
    else:
        storage_kind = "rust_cas"
        _check_sqlite_digest_and_record_recall(sdir, page_id, verify=verify, returned_bytes=None)
        blobs_root = sdir / "blobs" / "sha256"
        blob_path = blobs_root / page_id[:2] / page_id
        for anc in (sdir / "blobs", blobs_root, blobs_root / page_id[:2], blob_path):
            if os.path.islink(anc):
                raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink CAS path: {anc}")
        if blob_path.is_file():
            raw_data = blob_path.read_bytes()
            actual_sha = _sha256_bytes(raw_data)
            if not hmac.compare_digest(actual_sha, page_id):
                raise ValueError(f"[VESPER INTEGRITY ERROR] CAS SHA-256 integrity mismatch: expected {page_id}, got {actual_sha}")
        elif pages_dir.is_dir():
            for cand_meta in sorted(pages_dir.glob("*.json")):
                if os.path.islink(cand_meta):
                    continue
                try:
                    cdoc = json.loads(cand_meta.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(cdoc, dict) and str(cdoc.get("sha256") or "") == page_id:
                    cand_log = pages_dir / f"{cand_meta.stem}.log"
                    if cand_log.is_file() and not os.path.islink(cand_log):
                        raw_data = cand_log.read_bytes()
                        actual_sha = _sha256_bytes(raw_data)
                        if not hmac.compare_digest(actual_sha, page_id):
                            raise ValueError(f"[VESPER INTEGRITY ERROR] Page SHA-256 mismatch for {page_id}")
                        storage_kind, log_path, meta_path, meta = "python_pages", cand_log, cand_meta, cdoc
                        break
        if raw_data is None:
            raise FileNotFoundError(f"[VESPER INTEGRITY ERROR] Page artifact not found in {sdir}: {page_id}")

    decoded = raw_data.decode("utf-8", errors="replace")
    all_lines, truncated = decoded.splitlines(), False

    if lines is not None:
        mode = "lines"
        start, end = _parse_line_range(lines, len(all_lines))
        selected = all_lines[start - 1 : end]
        content = "\n".join(selected) + ("\n" if selected else "")
    elif grep is not None:
        mode = "grep"
        try:
            rx = re.compile(grep, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(grep), re.IGNORECASE)
        hits = [f"{idx}: {ln}" for idx, ln in enumerate(all_lines, start=1) if rx.search(ln)]
        content = "\n".join(hits) + ("\n" if hits else "")
    else:
        mode = "raw"
        content = decoded

    eff_max = int(max_bytes)
    if eff_max > 0:
        encoded = content.encode("utf-8")
        if len(encoded) > eff_max:
            truncated = True
            sliced = encoded[:eff_max].decode("utf-8", errors="ignore")
            content = (
                sliced + f"\n[VESPER PAGE TRUNCATED] Showing first {eff_max} of {len(encoded)} bytes; "
                f"use --lines START:END, --grep PATTERN, or --max-bytes 0.\n"
            )

    returned_b = len(raw_data if (raw and eff_max <= 0) else (raw_data[:eff_max] if raw else content.encode("utf-8")))
    if storage_kind == "python_pages":
        import fcntl
        fd = os.open(log_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["readback_count"] = int(meta.get("readback_count", 0)) + 1
            _write_json_atomic(ledger_mod, meta_path, meta)
            eff_drill = bool(meta.get("is_drill", False)) if is_drill is None else bool(is_drill)
            ledger_mod.append_ledger_event(
                sdir, "page_read",
                {"page_id": str(meta.get("page_id") or page_id), "mode": mode, "returned_bytes": returned_b, "readback_count": meta["readback_count"], "truncated": truncated},
                is_drill=eff_drill,
            )
            rb_count = int(meta["readback_count"])
        finally:
            os.close(fd)
    else:
        sql_rb = _check_sqlite_digest_and_record_recall(sdir, page_id, verify=False, returned_bytes=returned_b)
        rb_count = int(sql_rb) if sql_rb is not None else 1

    result = {
        "ok": True, "schema_version": SCHEMA_VERSION, "page_id": page_id, "mode": mode,
        "sha256": actual_sha, "sha256_verified": True, "raw_bytes": len(raw_data),
        "raw_lines": len(all_lines), "readback_count": rb_count, "truncated": truncated, "content": content,
    }
    if raw and mode == "raw":
        result["content_bytes"] = raw_data if eff_max <= 0 else raw_data[:eff_max]
        result["raw_bytes_truncated"] = 0 < eff_max < len(raw_data)
    return result


def _apply_slim_journal_tx(
    *, tx_prefix: str, tx_kind: str, file_updates: Sequence[Dict[str, Any]], before_bytes: int,
    after_bytes: int, saved_bytes: int, state_dir: Optional[Union[str, Path]], default_root: Path,
    extra_meta: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Atomically apply edits with slim_journal manifest compatible with `vesper slim undo`."""
    ledger_mod = _load_ledger_spine()
    sdir = ledger_mod.resolve_state_dir(state_dir, cwd=default_root)
    journal_dir = ledger_mod.ensure_secure_dir(sdir / "slim_journal", mode=0o700)
    tx_id = f"{tx_prefix}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    backup_dir = ledger_mod.ensure_secure_dir(ledger_mod.ensure_secure_dir(journal_dir / "backups", mode=0o700) / tx_id, mode=0o700)

    records, payloads = [], {}
    for idx, item in enumerate(file_updates):
        target = Path(item["path"])
        if os.path.islink(target) or (target.exists() and not target.is_file()):
            raise ValueError(f"Refusing non-regular target file: {target}")
        existed, expected_pre = bool(item["existed"]), item["pre_sha256"]
        if existed:
            if not target.is_file() or _sha256_file(target) != expected_pre:
                raise RuntimeError(f"Target file changed before apply: {target}")
            bak_path = backup_dir / f"file_{idx}.bak"
            ledger_mod.atomic_write_bytes(bak_path, target.read_bytes(), mode=0o600)
            bak_str: Optional[str] = str(bak_path)
            mode = stat.S_IMODE(target.stat().st_mode)
        else:
            if target.exists():
                raise RuntimeError(f"Target file appeared before apply: {target}")
            bak_str = None
            mode = 0o644
        new_bytes: bytes = item["new_bytes"]
        payloads[str(target)] = new_bytes
        records.append({"path": str(target), "existed": existed, "pre_sha256": expected_pre, "post_sha256": _sha256_bytes(new_bytes), "backup_path": bak_str, "pre_mode": mode})

    manifest_path = journal_dir / f"{tx_id}.json"
    manifest: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "tx_id": tx_id, "tx_kind": tx_kind, "status": "applying",
        "created_at": _utc_now_iso(), "source": records[0], "destinations": records[1:],
        "before_bytes": int(before_bytes), "after_bytes": int(after_bytes), "saved_bytes": int(saved_bytes),
        "offload_count": len(records), "pinned_kept_count": 0, **(dict(extra_meta) if extra_meta else {}),
    }
    _write_json_atomic(ledger_mod, manifest_path, manifest)
    written: List[Dict[str, Any]] = []
    try:
        for rec in records:
            dest = Path(rec["path"])
            ledger_mod.atomic_write_bytes(dest, payloads[rec["path"]], mode=rec["pre_mode"])
            written.append(rec)
            if _sha256_file(dest) != rec["post_sha256"]:
                raise RuntimeError(f"Post-write SHA-256 verification failed for {dest}")
    except Exception:
        for rec in reversed(written):
            dp = Path(rec["path"])
            if rec["existed"] and rec["backup_path"]:
                ledger_mod.atomic_write_bytes(dp, Path(rec["backup_path"]).read_bytes(), mode=rec["pre_mode"])
            elif not rec["existed"] and dp.exists() and not os.path.islink(dp):
                try:
                    dp.unlink()
                except OSError:
                    pass
        manifest["status"] = "aborted"
        _write_json_atomic(ledger_mod, manifest_path, manifest)
        raise

    manifest["status"] = "applied"
    manifest["conservation_verified"] = True
    _write_json_atomic(ledger_mod, manifest_path, manifest)
    try:
        ledger_mod.append_ledger_event(sdir, f"slim_{tx_kind}", {"tx_id": tx_id, "file_count": len(records), "saved_bytes": int(saved_bytes)}, is_drill=False)
    except (OSError, ValueError):
        pass
    return {"tx_id": tx_id, "journal_dir": str(journal_dir), "records": records}


def _split_frontmatter(text: str) -> Tuple[Optional[List[str]], str, str]:
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return None, ("\r\n" if "\r\n" in text else "\n"), text
    nl = "\r\n" if lines[0].endswith("\r\n") else "\n"
    end_idx = next((i for i in range(1, min(len(lines), 160)) if lines[i].rstrip("\r\n") in ("---", "...")), -1)
    return (None, nl, text) if end_idx < 0 else (lines[1:end_idx], nl, "".join(lines[end_idx + 1 :]))


def _parse_skill_meta(fm_lines: Optional[Sequence[str]], fallback_name: str) -> Tuple[str, bool, int]:
    name, dmi, desc_bytes = fallback_name, False, 0
    for raw in fm_lines or ():
        if raw[0].isspace() or ":" not in raw:
            continue
        k, v = raw.split(":", 1)
        kl, val = k.strip().lower(), v.strip().strip("'\"")
        if kl == "name" and val:
            name = val
        elif kl == "disable-model-invocation":
            dmi = val.lower() in ("true", "yes", "1")
        elif kl == "description":
            desc_bytes += len(raw.encode("utf-8"))
    return name, dmi, desc_bytes


def _insert_dmi_into_skill(text: str, fallback_name: str) -> Tuple[str, bool]:
    """Insert `disable-model-invocation: true` in frontmatter without altering body prose."""
    fm_lines, nl, body = _split_frontmatter(text)
    if fm_lines is None:
        return f"---{nl}name: {fallback_name}{nl}disable-model-invocation: true{nl}---{nl}{body}", True

    out_fm: List[str] = []
    replaced = already_true = False
    for line in fm_lines:
        if not line[0].isspace() and line.split(":", 1)[0].strip().lower() == "disable-model-invocation":
            if line.split(":", 1)[1].strip().strip("'\"").lower() in ("true", "yes", "1"):
                already_true = True
                out_fm.append(line)
            else:
                out_fm.append(f"disable-model-invocation: true{nl}")
                replaced = True
        else:
            out_fm.append(line)
    if already_true and not replaced:
        return text, False
    if not replaced:
        if out_fm and not out_fm[-1].endswith(("\n", "\r\n")):
            out_fm[-1] += nl
        out_fm.append(f"disable-model-invocation: true{nl}")
    lines = text.splitlines(keepends=True)
    return lines[0] + "".join(out_fm) + lines[len(fm_lines) + 1] + body, True


def _discover_skills(skills_dir: Path) -> Tuple[List[Dict[str, Any]], int]:
    root = Path(skills_dir).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Skills directory not found: {skills_dir}")
    seen, dedup, cands = set(), 0, []
    for dp, dns, fns in os.walk(root, followlinks=True):
        depth = len(Path(dp).relative_to(root).parts) if Path(dp) != root else 0
        dns[:] = sorted(d for d in dns if not d.startswith(".") and d != "__pycache__")
        if "SKILL.md" in fns:
            cands.append(Path(dp) / "SKILL.md")
        dns[:] = [] if depth >= 3 else [n for n in dns if (Path(dp) / n).resolve().is_relative_to(root)]
    cands.sort(key=lambda p: (1 if (p.is_symlink() or p.parent.is_symlink()) else 0, str(p)))
    discovered: List[Dict[str, Any]] = []
    for cand in cands:
        try:
            real_p, st = cand.resolve(strict=True), cand.resolve(strict=True).stat()
        except OSError:
            continue
        if not real_p.is_relative_to(root) or not stat.S_ISREG(st.st_mode):
            continue
        key = (st.st_dev, st.st_ino)
        if key in seen:
            dedup += 1
            continue
        seen.add(key)
        raw_b = real_p.read_bytes()
        text = raw_b.decode("utf-8")
        fm_lines, _, body = _split_frontmatter(text)
        sname, is_dmi, desc_b = _parse_skill_meta(fm_lines, real_p.parent.name)
        discovered.append({"skill_name": sname, "dir_name": real_p.parent.name, "path": real_p, "is_dmi": is_dmi, "raw_bytes": raw_b, "text": text, "body": body, "desc_bytes": desc_b})
    return discovered, dedup

def _build_skills_plan(skills_dir: Union[str, Path], *, skill_names: Optional[Sequence[str]] = None, all_non_dmi: bool = False) -> Dict[str, Any]:
    root = Path(skills_dir).expanduser().resolve()
    discovered, dedup = _discover_skills(root)
    requested = [s.strip() for s in (skill_names or ()) if s and s.strip()]
    if requested:
        req_set, matched, selected = {s.lower() for s in requested}, set(), []
        for item in discovered:
            if item["skill_name"].lower() in req_set or item["dir_name"].lower() in req_set:
                selected.append(item)
                matched.update((item["skill_name"].lower(), item["dir_name"].lower()))
        missing = [s for s in requested if s.lower() not in matched]
        if missing:
            raise ValueError(f"Requested skill(s) not found under {root}: {', '.join(missing)}")
    else:
        _ = all_non_dmi
        selected = [item for item in discovered if not item["is_dmi"]]
    updates, diffs, est_saved, before_tot, after_tot = [], [], 0, 0, 0
    for item in selected:
        new_text, changed = _insert_dmi_into_skill(item["text"], item["dir_name"])
        if not changed:
            continue
        if _split_frontmatter(new_text)[2] != item["body"]:
            raise RuntimeError(f"Body prose conservation check failed for {item['path']}")
        new_b = new_text.encode("utf-8")
        before_tot, after_tot = before_tot + len(item["raw_bytes"]), after_tot + len(new_b)
        est_saved += max(item["desc_bytes"], len(item["skill_name"].encode("utf-8")) + 24)
        diffs.append("".join(difflib.unified_diff(item["text"].splitlines(keepends=True), new_text.splitlines(keepends=True), fromfile=f"{item['dir_name']}/SKILL.md", tofile=f"{item['dir_name']}/SKILL.md (dmi)", n=2)))
        updates.append({"skill_name": item["skill_name"], "path": str(item["path"]), "existed": True, "pre_sha256": _sha256_bytes(item["raw_bytes"]), "post_sha256": _sha256_bytes(new_b), "new_bytes": new_b, "before_bytes": len(item["raw_bytes"]), "after_bytes": len(new_b)})
    return {"skills_dir": str(root), "discovered_count": len(discovered), "symlink_dedup_count": dedup, "updates": updates, "before_bytes": before_tot, "after_bytes": after_tot, "estimated_startup_bytes_saved": est_saved, "diff_preview": "".join(diffs), "host_support": HOST_SUPPORT_NOTE}

def _compact_skill_targets(updates: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    return [{"skill_name": u["skill_name"], "path": u["path"], "pre_sha256": u["pre_sha256"], "post_sha256": u["post_sha256"]} for u in updates]

def plan_skills_slim(skills_dir: Union[str, Path], *, skill_names: Optional[Sequence[str]] = None, all_non_dmi: bool = False) -> Dict[str, Any]:
    """Read-only plan preview for inserting `disable-model-invocation: true` in SKILL.md."""
    p = _build_skills_plan(skills_dir, skill_names=skill_names, all_non_dmi=all_non_dmi)
    return {"ok": True, "mode": "plan", "schema_version": SCHEMA_VERSION, "skills_dir": p["skills_dir"], "discovered_count": p["discovered_count"], "symlink_dedup_count": p["symlink_dedup_count"], "target_count": len(p["updates"]), "targets": _compact_skill_targets(p["updates"]), "estimated_startup_bytes_saved": p["estimated_startup_bytes_saved"], "host_support": p["host_support"], "diff_preview": p["diff_preview"]}

def apply_skills_slim(skills_dir: Union[str, Path], *, skill_names: Optional[Sequence[str]] = None, all_non_dmi: bool = False, state_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Apply `disable-model-invocation: true` atomically with conflict-safe slim_journal undo."""
    p = _build_skills_plan(skills_dir, skill_names=skill_names, all_non_dmi=all_non_dmi)
    if not p["updates"]:
        return {"ok": False, "mode": "apply", "schema_version": SCHEMA_VERSION, "reason": "NO_ELIGIBLE_SKILLS", "skills_dir": p["skills_dir"], "discovered_count": p["discovered_count"], "symlink_dedup_count": p["symlink_dedup_count"], "target_count": 0, "host_support": p["host_support"]}
    tx = _apply_slim_journal_tx(tx_prefix="slim-skills", tx_kind="skills", file_updates=p["updates"], before_bytes=p["before_bytes"], after_bytes=p["after_bytes"], saved_bytes=p["estimated_startup_bytes_saved"], state_dir=state_dir, default_root=Path(p["skills_dir"]), extra_meta={"host_support": p["host_support"]})
    return {"ok": True, "mode": "apply", "schema_version": SCHEMA_VERSION, "tx_id": tx["tx_id"], "journal_dir": tx["journal_dir"], "skills_dir": p["skills_dir"], "discovered_count": p["discovered_count"], "symlink_dedup_count": p["symlink_dedup_count"], "target_count": len(p["updates"]), "targets": _compact_skill_targets(p["updates"]), "estimated_startup_bytes_saved": p["estimated_startup_bytes_saved"], "host_support": p["host_support"], "conservation_verified": True}


def _parse_rules_spec(spec_path: Path) -> Tuple[str, List[Tuple[str, str]]]:
    p = Path(spec_path).expanduser()
    if os.path.islink(p) or not p.is_file():
        raise FileNotFoundError(f"Rules spec file must be a regular non-symlink file: {spec_path}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Rules spec JSON root must be an object")
    if "rules" in data:
        project = str(data.get("project") or data.get("constitution_id") or "workspace").strip() or "workspace"
        raw_rules = data.get("rules")
        if not isinstance(raw_rules, list) or not raw_rules:
            raise ValueError("Rules spec field 'rules' must be a non-empty list")
        rules: List[Tuple[str, str]] = []
        for idx, item in enumerate(raw_rules, start=1):
            if isinstance(item, str) and item.strip():
                rules.append((f"R{idx}", item.strip()))
            elif isinstance(item, dict) and str(item.get("text") or item.get("rule") or "").strip():
                rules.append((str(item.get("id") or f"R{idx}").strip(), str(item.get("text") or item.get("rule")).strip()))
            else:
                raise ValueError(f"Invalid rule entry #{idx}")
        return project, rules
    if "invariants" in data:
        project = str(data.get("constitution_id") or data.get("project") or "constitution").strip() or "constitution"
        invs = data.get("invariants")
        if not isinstance(invs, list) or not invs or any(not isinstance(x, str) or not x.strip() for x in invs):
            raise ValueError("Constitution spec field 'invariants' must be a non-empty list of strings")
        return project, [(f"INV-{i}", x.strip()) for i, x in enumerate(invs, start=1)]
    raise ValueError("Rules spec must define either 'rules' or 'invariants'")

def _render_managed_block(project: str, rules: Sequence[Tuple[str, str]], client: str) -> str:
    return "\n".join([MANAGED_BEGIN, f"## VesperOS Managed Rules ({project} / {client})", *(f"- [{rid}] {txt}" for rid, txt in rules), MANAGED_END])

def _splice_managed_block(existing: Optional[str], block: str) -> str:
    if existing is None or not existing:
        return block + "\n"
    b_idx, e_idx = existing.find(MANAGED_BEGIN), existing.find(MANAGED_END)
    if existing.count(MANAGED_BEGIN) != existing.count(MANAGED_END) or existing.count(MANAGED_BEGIN) > 1 or (b_idx >= 0 and e_idx < b_idx):
        raise ValueError("Malformed managed block markers (vesper:begin / vesper:end)")
    if b_idx >= 0:
        return existing[:b_idx] + block + existing[e_idx + len(MANAGED_END) :]
    sep = "" if existing.endswith("\n\n") else ("\n" if existing.endswith("\n") else "\n\n")
    return existing + sep + block + "\n"

def _parse_targets(targets: Union[str, Sequence[str]]) -> List[str]:
    raw_list = [t.strip().lower() for t in targets.split(",") if t.strip()] if isinstance(targets, str) else [x.strip().lower() for t in targets for x in str(t).split(",") if x.strip()]
    out: List[str] = []
    for t in (raw_list or ["claude", "codex", "cursor", "gemini"]):
        if t not in CLIENT_RULE_FILES:
            raise ValueError(f"Unsupported rules target {t!r}; expected one of {sorted(CLIENT_RULE_FILES)}")
        if t not in out:
            out.append(t)
    return out


def _build_rules_plan(spec_path: Union[str, Path], *, targets: Union[str, Sequence[str]] = ("claude", "codex", "cursor", "gemini"), workspace: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    ws_raw = Path(workspace).expanduser() if workspace is not None else Path.cwd()
    ws = ws_raw.resolve()
    if not ws.is_dir():
        raise NotADirectoryError(f"Workspace directory not found: {ws_raw}")
    project, rules = _parse_rules_spec(Path(spec_path))
    target_clients = _parse_targets(targets)
    updates, diffs, created, updated = [], [], [], []
    before_tot = after_tot = 0
    for client in target_clients:
        rel_name = CLIENT_RULE_FILES[client]
        dest = ws / rel_name
        if os.path.islink(dest) or not dest.resolve().is_relative_to(ws) or (dest.exists() and not dest.is_file()):
            raise ValueError(f"Invalid or symlink rules target: {dest}")
        existed = dest.is_file()
        old_b = dest.read_bytes() if existed else b""
        old_txt: Optional[str] = old_b.decode("utf-8") if existed else None
        block = _render_managed_block(project, rules, client)
        if block.count(MANAGED_BEGIN) != 1 or block.count(MANAGED_END) != 1:
            raise ValueError("Rules spec contains reserved managed block markers")
        new_txt = _splice_managed_block(old_txt, block)
        new_b = new_txt.encode("utf-8")
        before_tot += len(old_b)
        after_tot += len(new_b)
        if existed and old_b == new_b:
            continue
        (updated if existed else created).append(str(dest))
        diffs.append("".join(difflib.unified_diff((old_txt or "").splitlines(keepends=True), new_txt.splitlines(keepends=True), fromfile=rel_name if existed else "/dev/null", tofile=rel_name, n=2)))
        updates.append({"client": client, "rel_path": rel_name, "path": str(dest), "existed": existed, "pre_sha256": _sha256_bytes(old_b) if existed else None, "post_sha256": _sha256_bytes(new_b), "new_bytes": new_b, "before_bytes": len(old_b), "after_bytes": len(new_b)})
    return {"workspace": str(ws), "project": project, "rule_count": len(rules), "targets_requested": target_clients, "updates": updates, "created_files": created, "updated_files": updated, "before_bytes": before_tot, "after_bytes": after_tot, "diff_preview": "".join(diffs)}


def plan_rules_slim(spec_path: Union[str, Path], *, targets: Union[str, Sequence[str]] = ("claude", "codex", "cursor", "gemini"), workspace: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Read-only plan preview for 4-client managed-block rule rendering."""
    p = _build_rules_plan(spec_path, targets=targets, workspace=workspace)
    return {"ok": True, "mode": "plan", "schema_version": SCHEMA_VERSION, "workspace": p["workspace"], "project": p["project"], "rule_count": p["rule_count"], "targets_requested": p["targets_requested"], "change_count": len(p["updates"]), "created_files": p["created_files"], "updated_files": p["updated_files"], "before_bytes": p["before_bytes"], "after_bytes": p["after_bytes"], "diff_preview": p["diff_preview"]}


def apply_rules_slim(spec_path: Union[str, Path], *, targets: Union[str, Sequence[str]] = ("claude", "codex", "cursor", "gemini"), workspace: Optional[Union[str, Path]] = None, state_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Apply 4-client managed-block rules atomically with conflict-safe slim_journal undo."""
    p = _build_rules_plan(spec_path, targets=targets, workspace=workspace)
    if not p["updates"]:
        return {"ok": True, "mode": "apply", "schema_version": SCHEMA_VERSION, "already_in_sync": True, "workspace": p["workspace"], "project": p["project"], "rule_count": p["rule_count"], "change_count": 0, "created_files": [], "updated_files": []}
    tx = _apply_slim_journal_tx(tx_prefix="slim-rules", tx_kind="rules", file_updates=p["updates"], before_bytes=p["before_bytes"], after_bytes=p["after_bytes"], saved_bytes=max(0, p["before_bytes"] - p["after_bytes"]), state_dir=state_dir, default_root=Path(p["workspace"]), extra_meta={"project": p["project"], "targets": p["targets_requested"]})
    return {"ok": True, "mode": "apply", "schema_version": SCHEMA_VERSION, "tx_id": tx["tx_id"], "journal_dir": tx["journal_dir"], "workspace": p["workspace"], "project": p["project"], "rule_count": p["rule_count"], "change_count": len(p["updates"]), "created_files": p["created_files"], "updated_files": p["updated_files"], "before_bytes": p["before_bytes"], "after_bytes": p["after_bytes"], "conservation_verified": True}
