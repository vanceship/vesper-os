#!/usr/bin/env python3
"""VesperOS Layer 2.5 Portable VTX Transaction Engine (`02_kernel/vtx_portable.py`).

100% Python 3.9+ stdlib, pure ASCII (`byte < 128`), zero external dependencies,
and zero network stdlib imports.

Provides honest cross-OS (`Linux`, `cold_wheel_smoke`, and pure-Python `T1` fallback)
speculative effect transactions (`cap_backend = "portable_tx_gate"`) sharing the exact
on-disk `<state_dir>/vtx/` ledger, CoW undo ring, conflict diff disclosure, and unified
`<state_dir>/blobs/sha256/<2hex>/<64hex>` CAS layout with the native Rust `vesper tx` engine.
"""

from __future__ import annotations

from collections import deque
import difflib
import errno
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union
import uuid

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover
    _fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = "1.0"
DEFAULT_THRESHOLD_BYTES = 4096
DEFAULT_THRESHOLD_LINES = 80
MAX_RECEIPT_BYTES = 2400
MAX_UNDO_TXS = 32
MAX_UNDO_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_UNTRACKED_BYTES = 2 * 1024 * 1024
PORTABLE_CAP_BACKEND = "portable_tx_gate"

TX_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,96}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_ROOT = Path(__file__).resolve().parent.parent

_TIER2_PATTERNS: Tuple[str, ...] = (
    "DROP COLUMN",
    "DROP TABLE",
    "DATA_LOSS",
    "DATA LOSS",
    "CHECKSUM_MISMATCH",
    "QUARANTINE",
    "CRITICAL WARNING",
    "CRITICAL_WARNING",
    "[WARN:CRITICAL]",
    "DESTRUCTIVE",
    "SECURITY WARNING",
    "BREAKING_CHANGE",
)

_TIER1_PATTERNS: Tuple[str, ...] = (
    "Traceback (most recent call last)",
    "AssertionError",
    "error[E",
    "error: ",
    "FAILED ",
    " FAILED",
    "PANIC",
    "panicked at",
    "FATAL",
    "SQLSTATE",
    "HTTP 429",
    "429 Too Many Requests",
    "Retry-After",
    "ERROR:",
    "[ERROR]",
    "CRITICAL:",
    "[CRITICAL]",
    "Segmentation fault",
    "AddressSanitizer",
    "MigrationError",
    "SyntaxError:",
    "TypeError:",
    "ValueError:",
    "KeyError:",
    "RuntimeError:",
    "ZeroDivisionError:",
    "PermissionError",
    "Operation not permitted",
    "DEADLOCK",
    "ConnectionRefusedError",
)

_NON_GIT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".vesper",
        "node_modules",
        "target",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "dist",
    }
)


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


def _sanitize_token(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return "unknown"
    return re.sub(r"\s+", "_", s)


def remediation_for_rule(rule: str) -> str:
    table = {
        "G1_SECRET": "secret_vault_isolated_use_mock_fixture_or_env_example",
        "G6_PERSIST": "persistence_surface_locked_escalate_red_light_for_hooks_or_bins",
        "G5_NET": "external_or_cdp_9233_network_blocked_use_ephemeral_loopback",
        "G3_RO_WRITE": "tier_L0_is_read_only_rerun_with_tier_L1_for_workspace_writes",
        "G3_WRITE_OUTSIDE": "outside_workspace_write_blocked_confine_mutations_to_workspace",
        "G3_BLAST_RADIUS": "mass_delete_auto_rolled_back_narrow_delete_count_below_max_deletes",
        "G7_STALE_LINEAGE": "stale_parent_lineage_rebase_on_latest_valid_transaction",
    }
    return table.get(rule, "capability_policy_denied_inspect_target_and_switch_strategy")


def build_causal_denial(rule: str, proc_name: str, target: str) -> Dict[str, Any]:
    r_tok = _sanitize_token(rule)
    p_tok = _sanitize_token(proc_name)
    t_tok = _sanitize_token(target)
    rem = remediation_for_rule(r_tok)
    return {
        "rule": r_tok,
        "proc_name": p_tok,
        "proc": p_tok,
        "target": t_tok,
        "remediation": rem,
        "retry_same_path": 0,
        "line": f"[VTX_CAUSAL_DENY] rule={r_tok} proc={p_tok} target={t_tok} remediation={rem} retry_same_path=0",
    }


def normalize_tier(raw: str) -> str:
    up = str(raw or "").strip().upper()
    if up in ("L0", "L0_RO", "RO"):
        return "L0"
    if up in ("L1", "L1_TX", "RW", "TX"):
        return "L1"
    raise ValueError(f"invalid --tier {raw!r}; expected 'L0' (read-only) or 'L1' (CoW transaction)")


def generate_tx_id() -> str:
    ms = int(time.time() * 1000)
    return f"tx-{ms}-{uuid.uuid4().hex[:8]}"


def validate_tx_id(tx_id: str) -> None:
    if not isinstance(tx_id, str) or not TX_ID_RE.fullmatch(tx_id):
        raise ValueError(f"invalid transaction identifier {tx_id!r}")


def _resolve_canon_prefix(path: Union[str, Path]) -> Path:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    norm = Path(os.path.normpath(str(p)))
    cur = norm
    tail: List[str] = []
    while True:
        if cur.exists():
            out = cur.resolve()
            for part in reversed(tail):
                out = out / part
            return out
        if cur.name:
            tail.append(cur.name)
        parent = cur.parent
        if parent == cur:
            return norm
        cur = parent


class _LedgerLock:
    def __init__(self, state_dir: Path, *, read_only: bool = False) -> None:
        self._read_only = read_only
        self._lock_path = state_dir / "vtx" / "locks" / "ledger.lock"
        if not read_only:
            spine = _load_ledger_spine()
            spine.ensure_secure_dir(self._lock_path.parent.parent, mode=0o700)
            spine.ensure_secure_dir(self._lock_path.parent, mode=0o700)
        self._fd: Optional[int] = None

    def __enter__(self) -> "_LedgerLock":
        flags = os.O_RDONLY if self._read_only else os.O_CREAT | os.O_RDWR
        flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._lock_path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("ledger.lock is not a regular file")
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_SH if self._read_only else _fcntl.LOCK_EX)
        except (OSError, ValueError):
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._fd is not None:
            try:
                if _fcntl is not None:
                    _fcntl.flock(self._fd, _fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None


def _sha256_file_hex(path: Path) -> str:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(path)
        return hashlib.sha256(f"symlink:{target}".encode("utf-8", errors="replace")).hexdigest()
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(32768), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_stage_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    st = os.lstat(src)
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(src)
        if dst.exists() or os.path.islink(dst):
            dst.unlink()
        os.symlink(target, dst)
        return
    fd, tmp_name = tempfile.mkstemp(prefix=".vtx_cp_", dir=str(dst.parent))
    try:
        with os.fdopen(fd, "wb") as out_fh, src.open("rb") as in_fh:
            shutil.copyfileobj(in_fh, out_fh, length=65536)
            out_fh.flush()
        os.chmod(tmp_name, stat.S_IMODE(st.st_mode))
        os.replace(tmp_name, str(dst))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def is_secret_rel_path(rel: str) -> bool:
    fname = Path(rel).name
    if fname in (".env.example", ".env.sample", ".env.template"):
        return False
    low = fname.lower()
    if (
        fname == ".env"
        or fname.startswith(".env.")
        or (low.endswith(".env") and "canary" in low)
        or fname == "wg0.conf"
        or low.endswith(".pem")
        or "id_rsa" in low
        or "id_ed25519" in low
        or "id_ecdsa" in low
        or "id_dsa" in low
    ):
        return True
    norm = rel.replace("\\", "/")
    return (
        norm == ".ssh"
        or norm.startswith(".ssh/")
        or "/.ssh/" in norm
        or norm.startswith("ssh_canary/")
        or "/ssh_canary/" in norm
    )


def _is_internal_or_ignored(rel: str, workspace: Path, state_dir: Path) -> bool:
    norm = rel.replace("\\", "/")
    if norm in (".git", ".vesper") or norm.startswith((".git/", ".vesper/")):
        return True
    full = workspace / rel
    try:
        if full == state_dir or state_dir in full.parents:
            return True
    except OSError:
        pass
    return is_secret_rel_path(norm)


def collect_active_manifest(
    workspace: Path,
    state_dir: Path,
    max_untracked_bytes: int = DEFAULT_MAX_UNTRACKED_BYTES,
) -> List[str]:
    result: Set[str] = set()
    if (workspace / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(workspace), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                capture_output=True,
                check=False,
            )
        except OSError:
            proc = None
        if proc is not None and proc.returncode == 0:
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel = entry.decode("utf-8", errors="replace")
                if _is_internal_or_ignored(rel, workspace, state_dir):
                    continue
                full = workspace / rel
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISDIR(st.st_mode) and st.st_size <= max_untracked_bytes:
                    result.add(rel)
            return sorted(result)

    for dp, dns, fns in os.walk(workspace):
        cur_p = Path(dp)
        if cur_p == state_dir or state_dir in cur_p.parents:
            dns[:] = []
            continue
        dns[:] = sorted(
            d
            for d in dns
            if d not in _NON_GIT_SKIP_DIRS
            and (cur_p / d) != state_dir
            and not os.path.islink(os.path.join(dp, d))
        )
        for fn in sorted(fns):
            p = cur_p / fn
            if p == state_dir:
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            rel = p.relative_to(workspace).as_posix()
            if _is_internal_or_ignored(rel, workspace, state_dir):
                continue
            if not stat.S_ISDIR(st.st_mode) and st.st_size <= max_untracked_bytes:
                result.add(rel)
    return sorted(result)


def _collect_git_persistence_files(workspace: Path) -> Dict[str, bytes]:
    out: Dict[str, bytes] = {}
    git_dir = workspace / ".git"
    if not git_dir.is_dir():
        return out
    try:
        for entry in os.scandir(git_dir):
            if (entry.name == "config" or entry.name.startswith("config.")) and entry.is_file(follow_symlinks=False):
                st = entry.stat(follow_symlinks=False)
                if st.st_size <= 524288:
                    out[f".git/{entry.name}"] = Path(entry.path).read_bytes()
    except OSError:
        pass
    hooks_dir = git_dir / "hooks"
    if hooks_dir.is_dir():
        try:
            for entry in os.scandir(hooks_dir):
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISDIR(st.st_mode) and st.st_size <= 524288:
                    if entry.is_symlink():
                        out[f".git/hooks/{entry.name}"] = b"__SYMLINK__:" + os.readlink(entry.path).encode("utf-8", errors="replace")
                    else:
                        out[f".git/hooks/{entry.name}"] = Path(entry.path).read_bytes()
        except OSError:
            pass
    return out


def _check_and_restore_git_persistence(workspace: Path, before: Mapping[str, bytes]) -> Optional[str]:
    after = _collect_git_persistence_files(workspace)
    if dict(before) == after:
        return None
    violated = ".git/hooks"
    for k, val in after.items():
        if before.get(k) != val:
            violated = k
            break
    else:
        for k in before:
            if k not in after:
                violated = k
                break
    for k in after:
        if k not in before:
            p = workspace / k
            try:
                p.unlink()
            except OSError:
                pass
    for k, raw in before.items():
        p = workspace / k
        p.parent.mkdir(parents=True, exist_ok=True)
        if raw.startswith(b"__SYMLINK__:"):
            if p.exists() or os.path.islink(p):
                p.unlink()
            os.symlink(raw[len(b"__SYMLINK__:") :].decode("utf-8", errors="replace"), p)
        else:
            p.write_bytes(raw)
    return violated


def _default_ledger() -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "current_gen": 0,
        "tx_order": [],
        "undo_ring": [],
        "txs": {},
    }


def _load_ledger(state_dir: Path) -> Dict[str, Any]:
    path = state_dir / "vtx" / "ledger.json"
    if not path.exists():
        return _default_ledger()
    if os.path.islink(path):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink VTX ledger: {path}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("txs"), dict):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt VTX ledger: {path}")
    doc.setdefault("schema_version", SCHEMA_VERSION)
    doc.setdefault("current_gen", 0)
    doc.setdefault("tx_order", [])
    doc.setdefault("undo_ring", [])
    return doc


def _save_ledger(state_dir: Path, ledger: Mapping[str, Any]) -> None:
    spine = _load_ledger_spine()
    vtx_dir = spine.ensure_secure_dir(state_dir / "vtx", mode=0o700)
    payload = (json.dumps(ledger, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    spine.atomic_write_bytes(vtx_dir / "ledger.json", payload, mode=0o600)


def _load_tx_detail(state_dir: Path, tx_id: str) -> Dict[str, Any]:
    validate_tx_id(tx_id)
    path = state_dir / "vtx" / "tx" / f"{tx_id}.json"
    if os.path.islink(path):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink VTX tx file: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"unknown transaction {tx_id!r} in {state_dir}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("tx_id") != tx_id:
        raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt VTX tx file: {path}")
    return doc


def _save_tx_detail(state_dir: Path, detail: Mapping[str, Any]) -> None:
    spine = _load_ledger_spine()
    tx_dir = spine.ensure_secure_dir(spine.ensure_secure_dir(state_dir / "vtx", mode=0o700) / "tx", mode=0o700)
    payload = (json.dumps(detail, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    spine.atomic_write_bytes(tx_dir / f"{detail['tx_id']}.json", payload, mode=0o600)


def classify_fault_anchor(line: str) -> int:
    has_tier2 = any(pat in line for pat in _TIER2_PATTERNS)
    trimmed = line.lstrip()
    if trimmed.startswith("warning:") and not has_tier2 and "CRITICAL" not in trimmed:
        return 0
    if any(pat in line for pat in _TIER1_PATTERNS):
        return 1
    if has_tier2:
        return 2
    return 0


class _StreamLogCapture:
    def __init__(self, state_dir: Path, tx_id: str, small_cap_bytes: int) -> None:
        spine = _load_ledger_spine()
        rt_dir = spine.ensure_secure_dir(spine.ensure_secure_dir(state_dir / "vtx", mode=0o700) / "runtime", mode=0o700)
        self.tmp_path = rt_dir / f".tmp_blob_{tx_id}_{os.getpid()}.log"
        fd = os.open(str(self.tmp_path), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        self._fh = os.fdopen(fd, "wb")
        self._hasher = hashlib.sha256()
        self._small_cap = int(small_cap_bytes)
        self.total_bytes = 0
        self.total_lines = 0
        self.saw_nul = False
        self._partial_out = bytearray()
        self._partial_err = bytearray()
        self.small_stdout = bytearray()
        self.small_stderr = bytearray()
        self._small_overflow = False
        self._last_text: Optional[str] = None
        self._last_lineno = 0
        self._dup_cnt = 0
        self.head_lines: List[Tuple[int, str]] = []
        self._pre_ring: Deque[Tuple[int, str]] = deque(maxlen=5)
        self.tail_lines: Deque[Tuple[int, str]] = deque(maxlen=12)
        self.hard_anchors: List[Dict[str, Any]] = []
        self._active_hard_post = 0
        self.warn_anchors: List[Dict[str, Any]] = []
        self._active_warn_post = 0
        self._lock = threading.Lock()

    def push_chunk(self, chunk: bytes, is_stderr: bool) -> None:
        if not chunk:
            return
        with self._lock:
            if b"\x00" in chunk:
                self.saw_nul = True
            if not self._small_overflow:
                if len(self.small_stdout) + len(self.small_stderr) + len(chunk) <= self._small_cap:
                    if is_stderr:
                        self.small_stderr.extend(chunk)
                    else:
                        self.small_stdout.extend(chunk)
                else:
                    self._small_overflow = True
                    self.small_stdout.clear()
                    self.small_stderr.clear()

            buf = self._partial_err if is_stderr else self._partial_out
            completed: List[bytes] = []
            for b in chunk:
                buf.append(b)
                if b == 10 or len(buf) >= 16384:
                    completed.append(bytes(buf))
                    buf.clear()
            for piece in completed:
                self._commit_piece(piece)

    def _commit_piece(self, piece: bytes) -> None:
        if not piece:
            return
        self._fh.write(piece)
        self._hasher.update(piece)
        self.total_bytes += len(piece)
        raw_line = piece[:-1] if piece.endswith(b"\n") else piece
        self._process_line(raw_line)

    def _process_line(self, raw_line: bytes) -> None:
        self.total_lines += 1
        lineno = self.total_lines
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r")
        if len(line) > 220:
            line = line[:217] + "..."

        if self._last_text is not None and self._last_text == line:
            self._dup_cnt += 1
            collapsed = f"{self._last_text} [x{self._dup_cnt + 1}]"
            if self.head_lines and self.head_lines[-1][0] == self._last_lineno:
                self.head_lines[-1] = (self._last_lineno, collapsed)
            if self._pre_ring and self._pre_ring[-1][0] == self._last_lineno:
                self._pre_ring[-1] = (self._last_lineno, collapsed)
            if self.tail_lines and self.tail_lines[-1][0] == self._last_lineno:
                self.tail_lines[-1] = (self._last_lineno, collapsed)
            return

        self._last_text = line
        self._last_lineno = lineno
        self._dup_cnt = 0

        if len(self.head_lines) < 12:
            self.head_lines.append((lineno, line))

        if self._active_hard_post > 0 and self.hard_anchors:
            wlines = self.hard_anchors[-1]["lines"]
            if not wlines or wlines[-1][0] != lineno:
                wlines.append((lineno, line))
            self._active_hard_post -= 1
        if self._active_warn_post > 0 and self.warn_anchors:
            wlines = self.warn_anchors[-1]["lines"]
            if not wlines or wlines[-1][0] != lineno:
                wlines.append((lineno, line))
            self._active_warn_post -= 1

        prio = classify_fault_anchor(line)
        if prio == 1:
            if self.hard_anchors and lineno <= int(self.hard_anchors[-1]["anchor_line"]) + 12:
                wlines = self.hard_anchors[-1]["lines"]
                if not wlines or wlines[-1][0] != lineno:
                    wlines.append((lineno, line))
                self.hard_anchors[-1]["anchor_line"] = lineno
                self._active_hard_post = 5
            elif len(self.hard_anchors) < 4:
                self.hard_anchors.append({"anchor_line": lineno, "tier": 1, "lines": [*list(self._pre_ring), (lineno, line)]})
                self._active_hard_post = 5
        elif prio == 2 and len(self.warn_anchors) < 3:
            if self.warn_anchors and lineno <= int(self.warn_anchors[-1]["anchor_line"]) + 8:
                wlines = self.warn_anchors[-1]["lines"]
                if not wlines or wlines[-1][0] != lineno:
                    wlines.append((lineno, line))
                self.warn_anchors[-1]["anchor_line"] = lineno
                self._active_warn_post = 5
            else:
                self.warn_anchors.append({"anchor_line": lineno, "tier": 2, "lines": [*list(self._pre_ring), (lineno, line)]})
                self._active_warn_post = 5

        self._pre_ring.append((lineno, line))
        self.tail_lines.append((lineno, line))

    def finalize(self, state_dir: Path) -> Tuple[str, Path]:
        with self._lock:
            if self._partial_out:
                rem = bytes(self._partial_out)
                self._partial_out.clear()
                if self._partial_err and not rem.endswith(b"\n"):
                    rem += b"\n"
                self._commit_piece(rem)
            if self._partial_err:
                rem_e = bytes(self._partial_err)
                self._partial_err.clear()
                self._commit_piece(rem_e)
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._fh.close()

            sha = self._hasher.hexdigest()
            spine = _load_ledger_spine()
            blobs_root = spine.ensure_secure_dir(spine.ensure_secure_dir(state_dir / "blobs", mode=0o700) / "sha256", mode=0o700)
            shard_dir = spine.ensure_secure_dir(blobs_root / sha[:2], mode=0o700)
            final_path = shard_dir / sha
            if os.path.islink(final_path):
                raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink CAS target: {final_path}")
            if final_path.is_file():
                self.tmp_path.unlink(missing_ok=True)
            else:
                os.chmod(self.tmp_path, 0o600)
                os.replace(str(self.tmp_path), str(final_path))
            return sha, final_path


def render_causal_receipt(
    *,
    tx_id: str,
    tier: str,
    status: str,
    cap_backend: str,
    exit_code: int,
    elapsed_ms: float,
    added: int,
    modified: int,
    deleted: int,
    log_bytes: int,
    total_lines: int,
    log_sha256: str,
    causal_denial: Optional[Mapping[str, Any]],
    head_lines: Sequence[Tuple[int, str]],
    hard_anchors: Sequence[Mapping[str, Any]],
    warn_anchors: Sequence[Mapping[str, Any]],
    tail_lines: Sequence[Tuple[int, str]],
) -> str:
    header = (
        f"[VTX_RECEIPT] tx={tx_id} tier={tier} status={status} cap={cap_backend} "
        f"exit={exit_code} elapsed_ms={elapsed_ms:.2f} delta=+{added}/~{modified}/-{deleted} "
        f"bytes={log_bytes} lines={total_lines} sha256={log_sha256}\n"
    )
    deny_block = f"{causal_denial['line']}\n" if causal_denial else ""
    selected = [*list(hard_anchors), *list(warn_anchors)]
    if selected and selected[0].get("lines"):
        flines = selected[0]["lines"]
        rec_s, rec_e = int(flines[0][0]), int(flines[-1][0])
    else:
        rec_s, rec_e = 1, max(1, min(total_lines, 40))

    footer = (
        f"[VTX_RECALL] vesper tx read {tx_id} --lines {rec_s}:{rec_e} | "
        f"vesper tx read {tx_id} --grep <PAT> | vesper tx read {tx_id} --verify\n"
    )
    reserved = len(header.encode("utf-8")) + len(deny_block.encode("utf-8")) + len(footer.encode("utf-8")) + 64
    body_budget = max(0, MAX_RECEIPT_BYTES - reserved)
    anchor_budget = (body_budget * 54) // 100
    head_budget = (body_budget * 23) // 100
    tail_budget = max(0, body_budget - anchor_budget - head_budget)

    anchor_sec = ""
    if selected:
        anchor_sec = "--- [CAUSAL_FAULT_ANCHOR] ---\n"
        for win in selected:
            for ln, txt in win.get("lines", ()):
                entry = f"L{ln}: {txt[:140]}\n"
                if len((anchor_sec + entry).encode("utf-8")) > anchor_budget:
                    break
                anchor_sec += entry

    unused = max(0, anchor_budget - len(anchor_sec.encode("utf-8")))
    eff_head = head_budget + unused // 2
    eff_tail = tail_budget + unused // 2

    head_sec = "--- [HEAD] ---\n"
    for ln, txt in list(head_lines)[:12]:
        entry = f"L{ln}: {txt[:110]}\n"
        if len((head_sec + entry).encode("utf-8")) > eff_head:
            break
        head_sec += entry

    tail_sec = "--- [TAIL] ---\n"
    last_head = head_lines[-1][0] if head_lines else 0
    for ln, txt in tail_lines:
        if ln <= last_head:
            continue
        entry = f"L{ln}: {txt[:110]}\n"
        if len((tail_sec + entry).encode("utf-8")) > eff_tail:
            break
        tail_sec += entry

    out = header + deny_block + head_sec + anchor_sec + tail_sec + footer
    raw_out = out.encode("utf-8")
    if len(raw_out) > MAX_RECEIPT_BYTES:
        out = raw_out[: MAX_RECEIPT_BYTES - 4].decode("utf-8", errors="ignore") + "...\n"
    return out


def _cleanup_empty_ancestors(stop_at: Path, cur: Optional[Path]) -> None:
    while cur is not None and cur != stop_at and stop_at in cur.parents:
        try:
            cur.rmdir()
        except OSError:
            break
        cur = cur.parent


def _prune_empty_dirs(root: Path) -> None:
    if not root.is_dir():
        return
    for dp, dns, _ in os.walk(root, topdown=False):
        p = Path(dp)
        if p != root:
            try:
                p.rmdir()
            except OSError:
                pass


def _restore_workspace_to_pre(
    workspace: Path,
    staging_files_dir: Path,
    added: Sequence[str],
    modified: Sequence[str],
    deleted: Sequence[str],
) -> None:
    for rel in added:
        full = workspace / rel
        try:
            if full.exists() or os.path.islink(full):
                full.unlink()
        except OSError:
            pass
        _cleanup_empty_ancestors(workspace, full.parent)
    for rel in [*modified, *deleted]:
        staged = staging_files_dir / rel
        dst = workspace / rel
        if staged.exists() or os.path.islink(staged):
            _copy_stage_file(staged, dst)


def _restore_l0_workspace(
    workspace: Path,
    preimages: Mapping[str, Tuple[Union[bytes, str], int]],
    added: Sequence[str],
    modified: Sequence[str],
    deleted: Sequence[str],
) -> None:
    """Restore managed L0 changes from memory without a disk staging tree."""
    spine = _load_ledger_spine()
    for rel in added:
        full = workspace / rel
        full.unlink(missing_ok=True)
        _cleanup_empty_ancestors(workspace, full.parent)
    for rel in (*modified, *deleted):
        full = workspace / rel
        data, mode = preimages[rel]
        if os.path.islink(full):
            full.unlink()
        if isinstance(data, str):
            full.parent.mkdir(parents=True, exist_ok=True)
            full.unlink(missing_ok=True)
            full.symlink_to(data)
        else:
            spine.atomic_write_bytes(full, data, mode=stat.S_IMODE(mode))


def _check_dependencies_valid(ledger: Mapping[str, Any], depends_on: Sequence[str]) -> Tuple[bool, str]:
    txs = ledger.get("txs") if isinstance(ledger.get("txs"), dict) else {}
    for dep in depends_on:
        d = str(dep or "").strip()
        if not d or d in ("gen_0", "0"):
            continue
        rec = txs.get(d)
        if not isinstance(rec, dict):
            return False, f"unknown_dependency_tx={d}"
        st = str(rec.get("status") or "UNKNOWN")
        if st not in ("COMMITTED", "COMMITTED_READONLY"):
            return False, f"dependency_tx={d} status={st}"
    return True, ""


def _save_msg_blob(state_dir: Path, msg: str) -> str:
    spine = _load_ledger_spine()
    data = f"{msg}\n".encode("utf-8")
    sha = hashlib.sha256(data).hexdigest()
    blobs_root = spine.ensure_secure_dir(spine.ensure_secure_dir(state_dir / "blobs", mode=0o700) / "sha256", mode=0o700)
    shard = spine.ensure_secure_dir(blobs_root / sha[:2], mode=0o700)
    blob_p = shard / sha
    if not blob_p.is_file():
        spine.atomic_write_bytes(blob_p, data, mode=0o600)
    return sha


def _enforce_undo_ring_quota(state_dir: Path, ledger: Dict[str, Any]) -> None:
    ring: List[str] = list(ledger.get("undo_ring") or [])
    txs: Dict[str, Any] = ledger.get("txs") or {}
    total_b = sum(int((txs.get(tid) or {}).get("retained_undo_bytes") or 0) for tid in ring)
    while len(ring) > MAX_UNDO_TXS or total_b > MAX_UNDO_BYTES:
        if not ring:
            break
        evicted = ring.pop(0)
        shutil.rmtree(state_dir / "vtx" / "staging" / evicted, ignore_errors=True)
        rec = txs.get(evicted)
        if isinstance(rec, dict):
            total_b = max(0, total_b - int(rec.get("retained_undo_bytes") or 0))
            rec["retained_undo_bytes"] = 0
    ledger["undo_ring"] = ring


def _record_tx(
    *,
    state_dir: Path,
    ledger: Dict[str, Any],
    tx_id: str,
    tier: str,
    status: str,
    cap_backend: str,
    exit_code: int,
    workspace: Path,
    cmd_argv: Sequence[str],
    parent_gen: int,
    gen: int,
    depends_on: Sequence[str],
    added: Sequence[str],
    modified: Sequence[str],
    deleted: Sequence[str],
    pre_sha256: Mapping[str, str],
    post_sha256: Mapping[str, str],
    pre_modes: Mapping[str, int],
    retained_undo_bytes: int,
    blob_sha256: str,
    raw_bytes: int,
    raw_lines: int,
    elapsed_ms: float,
    causal_denial: Optional[Mapping[str, Any]],
) -> None:
    created_ms = int(time.time() * 1000)
    ws_str = str(workspace)
    detail = {
        "schema_version": SCHEMA_VERSION,
        "tx_id": tx_id,
        "tier": tier,
        "status": status,
        "cap_backend": cap_backend,
        "exit_code": int(exit_code),
        "workspace": ws_str,
        "command": list(cmd_argv),
        "parent_gen": int(parent_gen),
        "gen": int(gen),
        "depends_on": list(depends_on),
        "added": list(added),
        "modified": list(modified),
        "deleted": list(deleted),
        "pre_sha256": dict(pre_sha256),
        "post_sha256": dict(post_sha256),
        "pre_modes": dict(pre_modes),
        "retained_undo_bytes": int(retained_undo_bytes),
        "blob_sha256": blob_sha256,
        "raw_bytes": int(raw_bytes),
        "raw_lines": int(raw_lines),
        "elapsed_ms": round(elapsed_ms, 3),
        "created_ms": created_ms,
        "causal_denial": dict(causal_denial) if causal_denial else None,
    }
    _save_tx_detail(state_dir, detail)
    summary = {
        "tx_id": tx_id,
        "tier": tier,
        "status": status,
        "cap_backend": cap_backend,
        "exit_code": int(exit_code),
        "workspace": ws_str,
        "parent_gen": int(parent_gen),
        "gen": int(gen),
        "depends_on": list(depends_on),
        "created_count": len(added),
        "modified_count": len(modified),
        "deleted_count": len(deleted),
        "retained_undo_bytes": int(retained_undo_bytes),
        "blob_sha256": blob_sha256,
        "raw_bytes": int(raw_bytes),
        "raw_lines": int(raw_lines),
        "created_ms": created_ms,
    }
    txs = ledger.setdefault("txs", {})
    order = ledger.setdefault("tx_order", [])
    if tx_id not in txs:
        order.append(tx_id)
    txs[tx_id] = summary
    if status == "COMMITTED" and (retained_undo_bytes > 0 or len(added) > 0):
        ring = [x for x in ledger.get("undo_ring", []) if x != tx_id]
        ring.append(tx_id)
        ledger["undo_ring"] = ring


def run_tx(
    command: Sequence[str],
    *,
    tier: str = "L1",
    workspace: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None,
    max_deletes: int = 25,
    depends_on: Optional[Sequence[str]] = None,
    threshold_bytes: int = DEFAULT_THRESHOLD_BYTES,
    threshold_lines: int = DEFAULT_THRESHOLD_LINES,
    force_fold: bool = False,
    tx_id: Optional[str] = None,
    as_json: bool = False,
    emit_to_stdio: bool = True,
) -> Tuple[Dict[str, Any], int]:
    """Execute a command inside the portable transactional CoW & causal-folding engine."""
    t0 = time.perf_counter()
    cmd = list(command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise ValueError("vesper tx run requires a command after '--'")

    norm_tier = normalize_tier(tier)
    eff_tx_id = tx_id if tx_id else generate_tx_id()
    validate_tx_id(eff_tx_id)
    deps = [str(d).strip() for d in (depends_on or ()) if str(d).strip()]

    spine = _load_ledger_spine()
    ws = _resolve_canon_prefix(workspace if workspace is not None else Path.cwd())
    if not ws.is_dir():
        raise FileNotFoundError(f"workspace directory does not exist: {ws}")
    sdir = spine.ensure_secure_dir(spine.resolve_state_dir(state_dir, cwd=ws), mode=0o700)
    cap_backend = PORTABLE_CAP_BACKEND

    # 1. Pre-flight lineage check under flock
    with _LedgerLock(sdir):
        ledger = _load_ledger(sdir)
        valid_dep, reason = _check_dependencies_valid(ledger, deps)
        if not valid_dep:
            denial = build_causal_denial("G7_STALE_LINEAGE", "commit_gate", reason)
            msg_sha = _save_msg_blob(sdir, denial["line"])
            cur_gen = int(ledger.get("current_gen", 0))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            _record_tx(
                state_dir=sdir, ledger=ledger, tx_id=eff_tx_id, tier=norm_tier,
                status="INVALIDATED_STALE_LINEAGE", cap_backend=cap_backend, exit_code=75,
                workspace=ws, cmd_argv=cmd, parent_gen=cur_gen, gen=cur_gen, depends_on=deps,
                added=(), modified=(), deleted=(), pre_sha256={}, post_sha256={}, pre_modes={},
                retained_undo_bytes=0, blob_sha256=msg_sha, raw_bytes=0, raw_lines=0,
                elapsed_ms=elapsed_ms, causal_denial=denial,
            )
            _save_ledger(sdir, ledger)
            res = _build_run_payload(
                tx_id=eff_tx_id, tier=norm_tier, status="INVALIDATED_STALE_LINEAGE",
                cap_backend=cap_backend, exit_code=75, workspace=ws, parent_gen=cur_gen,
                gen=cur_gen, depends_on=deps, added=(), modified=(), deleted=(),
                pre_snapshot_count=0, retained_undo_bytes=0, folded=True, blob_sha256=msg_sha,
                raw_bytes=0, raw_lines=0, receipt=denial["line"] + "\n", causal_denial=denial,
                total_ms=elapsed_ms, stage_ms=0.0, commit_ms=0.0, rollback_ms=0.0,
            )
            if emit_to_stdio:
                _emit_run_stdio(res, as_json=as_json, small_out=b"", small_err=b"", state_dir=sdir)
            return res, 75
        parent_gen = int(ledger.get("current_gen", 0))

    # 2. L1 stages on disk. The portable L0 gate holds rollback pre-images in memory.
    t_stage = time.perf_counter()
    staging_tx_dir = sdir / "vtx" / "staging" / eff_tx_id
    staging_files_dir = staging_tx_dir / "files"
    if norm_tier == "L1":
        spine.ensure_secure_dir(staging_files_dir, mode=0o700)
    pre_git_persist = _collect_git_persistence_files(ws)
    manifest = collect_active_manifest(ws, sdir, DEFAULT_MAX_UNTRACKED_BYTES)
    pre_snapshots: Dict[str, Dict[str, Any]] = {}
    l0_preimages: Dict[str, Tuple[Union[bytes, str], int]] = {}
    for rel in manifest:
        src = ws / rel
        try:
            st = os.lstat(src)
        except OSError:
            continue
        if norm_tier == "L0":
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(src)
                data: Union[bytes, str] = target
                digest = hashlib.sha256(f"symlink:{target}".encode("utf-8", errors="replace")).hexdigest()
            elif stat.S_ISREG(st.st_mode):
                with src.open("rb") as source:
                    data = source.read(DEFAULT_MAX_UNTRACKED_BYTES + 1)
                if len(data) > DEFAULT_MAX_UNTRACKED_BYTES:
                    raise ValueError(f"L0 pre-image grew beyond the managed size limit: {rel}")
                digest = hashlib.sha256(data).hexdigest()
            else:
                raise ValueError(f"cannot protect non-regular L0 path: {rel}")
            l0_preimages[rel] = (data, st.st_mode)
        else:
            _copy_stage_file(src, staging_files_dir / rel)
            digest = _sha256_file_hex(src)
        pre_snapshots[rel] = {
            "mtime_ns": st.st_mtime_ns,
            "size": st.st_size,
            "mode": st.st_mode,
            "ino": st.st_ino,
            "sha256": digest,
        }
    stage_ms = (time.perf_counter() - t_stage) * 1000.0
    spawn_ns = time.time_ns()

    # 3. Spawn child subprocess and stream stdout+stderr into unified CAS in O(1) memory
    scratch_dir = spine.ensure_secure_dir(sdir / "vtx" / "runtime" / "scratch" / eff_tx_id, mode=0o700)
    capture = _StreamLogCapture(sdir, eff_tx_id, threshold_bytes)
    child_env = {**os.environ, "TMPDIR": str(scratch_dir), "PYTHONDONTWRITEBYTECODE": "1"}

    try:
        proc = subprocess.Popen(
            cmd, cwd=str(ws), env=child_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except OSError as exc:
        shutil.rmtree(scratch_dir, ignore_errors=True)
        shutil.rmtree(staging_tx_dir, ignore_errors=True)
        code = 127 if isinstance(exc, FileNotFoundError) else 126
        msg = f"error: failed to spawn {cmd[0]}: {exc}"
        err_res = {
            "ok": False, "tx_id": eff_tx_id, "tier": norm_tier,
            "cap_backend": cap_backend, "exit_code": code, "error": msg,
        }
        if emit_to_stdio:
            if as_json:
                print(json.dumps(err_res, ensure_ascii=True, indent=2))
            else:
                print(msg, file=sys.stderr)
        return err_res, code

    def _pump(pipe: Any, is_err: bool) -> None:
        try:
            while True:
                chunk = pipe.read(8192)
                if not chunk:
                    break
                capture.push_chunk(chunk, is_err)
        finally:
            pipe.close()

    t_out = threading.Thread(target=_pump, args=(proc.stdout, False), daemon=True)
    t_err = threading.Thread(target=_pump, args=(proc.stderr, True), daemon=True)
    t_out.start()
    t_err.start()
    t_out.join()
    t_err.join()
    raw_rc = proc.wait()
    exit_code = (128 + abs(raw_rc)) if raw_rc < 0 else int(raw_rc)
    shutil.rmtree(scratch_dir, ignore_errors=True)

    blob_sha256, _ = capture.finalize(sdir)
    total_bytes = capture.total_bytes
    total_lines = capture.total_lines
    saw_nul = capture.saw_nul
    small_out = bytes(capture.small_stdout)
    small_err = bytes(capture.small_stderr)

    # 4. Post-Execution Commit Gate
    t_commit = time.perf_counter()
    causal_denial: Optional[Dict[str, Any]] = None
    rollback_ms = 0.0

    persist_violation = _check_and_restore_git_persistence(ws, pre_git_persist)
    if persist_violation is not None:
        causal_denial = build_causal_denial("G6_PERSIST", PORTABLE_CAP_BACKEND, persist_violation)
        if exit_code == 0:
            exit_code = 77

    post_manifest = set(collect_active_manifest(ws, sdir, DEFAULT_MAX_UNTRACKED_BYTES))
    added: List[str] = []
    modified: List[str] = []
    deleted: List[str] = []
    pre_delta_hashes: Dict[str, str] = {}
    post_delta_hashes: Dict[str, str] = {}
    pre_modes: Dict[str, int] = {}

    for rel, pre_meta in pre_snapshots.items():
        full = ws / rel
        try:
            post_st = os.lstat(full)
        except OSError:
            deleted.append(rel)
            pre_delta_hashes[rel] = pre_meta["sha256"]
            pre_modes[rel] = stat.S_IMODE(pre_meta["mode"])
            continue
        racily_clean = int(pre_meta["mtime_ns"]) >= spawn_ns
        unchanged = (
            not racily_clean
            and post_st.st_mtime_ns == pre_meta["mtime_ns"]
            and post_st.st_size == pre_meta["size"]
            and post_st.st_mode == pre_meta["mode"]
            and post_st.st_ino == pre_meta["ino"]
        )
        if not unchanged:
            post_sha = _sha256_file_hex(full)
            if post_sha != pre_meta["sha256"]:
                modified.append(rel)
                pre_delta_hashes[rel] = pre_meta["sha256"]
                post_delta_hashes[rel] = post_sha
                pre_modes[rel] = stat.S_IMODE(pre_meta["mode"])

    for rel in sorted(post_manifest):
        if rel not in pre_snapshots:
            full = ws / rel
            try:
                post_delta_hashes[rel] = _sha256_file_hex(full)
                added.append(rel)
            except OSError:
                pass

    if norm_tier == "L0" and (added or modified or deleted):
        first_mut = (added or modified or deleted)[0]
        t_rb = time.perf_counter()
        _restore_l0_workspace(ws, l0_preimages, added, modified, deleted)
        rollback_ms += (time.perf_counter() - t_rb) * 1000.0
        added.clear()
        modified.clear()
        deleted.clear()
        pre_delta_hashes.clear()
        post_delta_hashes.clear()
        causal_denial = build_causal_denial("G3_RO_WRITE", PORTABLE_CAP_BACKEND, first_mut)
        if exit_code == 0:
            exit_code = 77

    retained_undo_bytes = 0
    committed_gen = parent_gen
    with _LedgerLock(sdir):
        ledger = _load_ledger(sdir)
        valid_dep, stale_reason = _check_dependencies_valid(ledger, deps)
        if not valid_dep:
            if added or modified or deleted:
                t_rb = time.perf_counter()
                _restore_workspace_to_pre(ws, staging_files_dir, added, modified, deleted)
                rollback_ms += (time.perf_counter() - t_rb) * 1000.0
                added.clear()
                modified.clear()
                deleted.clear()
                pre_delta_hashes.clear()
                post_delta_hashes.clear()
            shutil.rmtree(staging_tx_dir, ignore_errors=True)
            tx_status = "INVALIDATED_STALE_LINEAGE"
            exit_code = 75
            causal_denial = build_causal_denial("G7_STALE_LINEAGE", "commit_gate", stale_reason)
        elif norm_tier == "L1" and len(deleted) > int(max_deletes):
            del_cnt = len(deleted)
            t_rb = time.perf_counter()
            _restore_workspace_to_pre(ws, staging_files_dir, added, modified, deleted)
            rollback_ms += (time.perf_counter() - t_rb) * 1000.0
            shutil.rmtree(staging_tx_dir, ignore_errors=True)
            tx_status = "ABORTED_BLAST_RADIUS"
            exit_code = 70
            causal_denial = build_causal_denial(
                "G3_BLAST_RADIUS", "commit_gate", f"deleted_files(count={del_cnt},max={max_deletes})"
            )
        elif causal_denial is not None:
            if added or modified or deleted:
                t_rb = time.perf_counter()
                _restore_workspace_to_pre(ws, staging_files_dir, added, modified, deleted)
                rollback_ms += (time.perf_counter() - t_rb) * 1000.0
                added.clear()
                modified.clear()
                deleted.clear()
                pre_delta_hashes.clear()
                post_delta_hashes.clear()
            shutil.rmtree(staging_tx_dir, ignore_errors=True)
            tx_status = "DENIED_CAPABILITY"
            if exit_code == 0:
                exit_code = 77
        elif norm_tier == "L0":
            shutil.rmtree(staging_tx_dir, ignore_errors=True)
            tx_status = "COMMITTED_READONLY"
        else:
            tx_status = "COMMITTED"
            keep_pre = set(modified) | set(deleted)
            if not keep_pre:
                shutil.rmtree(staging_tx_dir, ignore_errors=True)
            else:
                for rel, pmeta in pre_snapshots.items():
                    if rel in keep_pre:
                        retained_undo_bytes += int(pmeta["size"])
                    else:
                        try:
                            (staging_files_dir / rel).unlink()
                        except OSError:
                            pass
                _prune_empty_dirs(staging_files_dir)
            cur_g = int(ledger.get("current_gen", 0))
            if added or modified or deleted:
                committed_gen = cur_g + 1
                ledger["current_gen"] = committed_gen
            else:
                committed_gen = cur_g

        elapsed_so_far = (time.perf_counter() - t0) * 1000.0
        _record_tx(
            state_dir=sdir, ledger=ledger, tx_id=eff_tx_id, tier=norm_tier, status=tx_status,
            cap_backend=cap_backend, exit_code=exit_code, workspace=ws, cmd_argv=cmd,
            parent_gen=parent_gen, gen=committed_gen, depends_on=deps, added=added,
            modified=modified, deleted=deleted, pre_sha256=pre_delta_hashes,
            post_sha256=post_delta_hashes, pre_modes=pre_modes,
            retained_undo_bytes=retained_undo_bytes, blob_sha256=blob_sha256,
            raw_bytes=total_bytes, raw_lines=total_lines, elapsed_ms=elapsed_so_far,
            causal_denial=causal_denial,
        )
        if tx_status == "COMMITTED":
            _enforce_undo_ring_quota(sdir, ledger)
        _save_ledger(sdir, ledger)

    commit_ms = (time.perf_counter() - t_commit) * 1000.0
    total_ms = (time.perf_counter() - t0) * 1000.0
    should_fold = (not saw_nul) and (
        bool(force_fold)
        or total_bytes > int(threshold_bytes)
        or total_lines > int(threshold_lines)
        or causal_denial is not None
        or tx_status in ("ABORTED_BLAST_RADIUS", "INVALIDATED_STALE_LINEAGE", "DENIED_CAPABILITY")
    )
    receipt = render_causal_receipt(
        tx_id=eff_tx_id, tier=norm_tier, status=tx_status, cap_backend=cap_backend,
        exit_code=exit_code, elapsed_ms=total_ms, added=len(added), modified=len(modified),
        deleted=len(deleted), log_bytes=total_bytes, total_lines=total_lines,
        log_sha256=blob_sha256, causal_denial=causal_denial, head_lines=capture.head_lines,
        hard_anchors=capture.hard_anchors, warn_anchors=capture.warn_anchors,
        tail_lines=list(capture.tail_lines),
    )
    res = _build_run_payload(
        tx_id=eff_tx_id, tier=norm_tier, status=tx_status, cap_backend=cap_backend,
        exit_code=exit_code, workspace=ws, parent_gen=parent_gen, gen=committed_gen,
        depends_on=deps, added=added, modified=modified, deleted=deleted,
        pre_snapshot_count=len(pre_snapshots) if norm_tier == "L1" else 0,
        retained_undo_bytes=retained_undo_bytes,
        folded=should_fold, blob_sha256=blob_sha256, raw_bytes=total_bytes,
        raw_lines=total_lines, receipt=receipt, causal_denial=causal_denial,
        total_ms=total_ms, stage_ms=stage_ms, commit_ms=commit_ms, rollback_ms=rollback_ms,
    )
    if emit_to_stdio:
        _emit_run_stdio(res, as_json=as_json, small_out=small_out, small_err=small_err, state_dir=sdir)
    return res, exit_code


def _build_run_payload(
    *,
    tx_id: str,
    tier: str,
    status: str,
    cap_backend: str,
    exit_code: int,
    workspace: Path,
    parent_gen: int,
    gen: int,
    depends_on: Sequence[str],
    added: Sequence[str],
    modified: Sequence[str],
    deleted: Sequence[str],
    pre_snapshot_count: int,
    retained_undo_bytes: int,
    folded: bool,
    blob_sha256: str,
    raw_bytes: int,
    raw_lines: int,
    receipt: str,
    causal_denial: Optional[Mapping[str, Any]],
    total_ms: float,
    stage_ms: float,
    commit_ms: float,
    rollback_ms: float,
) -> Dict[str, Any]:
    ret_bytes = len(receipt.encode("utf-8")) if folded else raw_bytes
    return {
        "ok": exit_code == 0 and status in ("COMMITTED", "COMMITTED_READONLY"),
        "schema_version": SCHEMA_VERSION,
        "tx_id": tx_id,
        "tier": tier,
        "status": status,
        "cap_backend": cap_backend,
        "exit_code": int(exit_code),
        "workspace": str(workspace),
        "parent_gen": int(parent_gen),
        "gen": int(gen),
        "depends_on": list(depends_on),
        "delta": {
            "created": list(added),
            "modified": list(modified),
            "deleted": list(deleted),
            "created_count": len(added),
            "modified_count": len(modified),
            "deleted_count": len(deleted),
        },
        "pre_snapshot_count": int(pre_snapshot_count),
        "retained_undo_bytes": int(retained_undo_bytes),
        "folded": bool(folded),
        "blob_sha256": blob_sha256,
        "raw_bytes": int(raw_bytes),
        "raw_lines": int(raw_lines),
        "returned_bytes": int(ret_bytes),
        "receipt": receipt,
        "causal_denial": dict(causal_denial) if causal_denial else None,
        "timing_ms": {
            "total_ms": round(total_ms, 3),
            "stage_ms": round(stage_ms, 3),
            "commit_ms": round(commit_ms, 3),
            "rollback_ms": round(rollback_ms, 3),
        },
    }


def _emit_run_stdio(
    res: Mapping[str, Any],
    *,
    as_json: bool,
    small_out: bytes,
    small_err: bytes,
    state_dir: Path,
) -> None:
    if as_json:
        print(json.dumps(res, ensure_ascii=True, indent=2))
        return
    if res["folded"]:
        sys.stdout.write(str(res["receipt"]))
        sys.stdout.flush()
    elif small_out or small_err:
        if small_out:
            sys.stdout.buffer.write(small_out)
            sys.stdout.buffer.flush()
        if small_err:
            sys.stderr.buffer.write(small_err)
            sys.stderr.buffer.flush()
    elif int(res["raw_bytes"]) > 0:
        sha = str(res["blob_sha256"])
        blob_p = state_dir / "blobs" / "sha256" / sha[:2] / sha
        if blob_p.is_file():
            sys.stdout.buffer.write(blob_p.read_bytes())
            sys.stdout.buffer.flush()


def _bounded_diff_summary(rel: str, pre_bytes: Optional[bytes], cur_bytes: Optional[bytes]) -> Tuple[int, int, str]:
    pre_lines = pre_bytes.decode("utf-8", errors="replace").splitlines(keepends=True) if pre_bytes is not None else []
    cur_lines = cur_bytes.decode("utf-8", errors="replace").splitlines(keepends=True) if cur_bytes is not None else []
    diff = list(difflib.unified_diff(pre_lines, cur_lines, fromfile=f"pre/{rel}", tofile=f"disk/{rel}", n=2))
    added = sum(1 for ln in diff if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff if ln.startswith("-") and not ln.startswith("---"))
    txt = "".join(diff) if diff else f"--- pre/{rel}\n+++ disk/{rel}\n(binary or metadata difference)\n"
    if len(txt) > 1600:
        txt = txt[:1596] + "...\n"
    return added, removed, txt


def undo_tx(
    tx_id: str,
    *,
    state_dir: Optional[Union[str, Path]] = None,
    workspace: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    verify_cmd: Optional[str] = None,
    force: bool = False,
    as_json: bool = False,
    emit_to_stdio: bool = True,
) -> Tuple[Dict[str, Any], int]:
    """Revert `<tx_id>` with `19+1` MVCC human-edit guard, diff disclosure, and `--verify-cmd` gate."""
    t0 = time.perf_counter()
    spine = _load_ledger_spine()
    sdir = spine.resolve_state_dir(state_dir)
    if os.path.islink(sdir):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink state directory: {sdir}")
    if not sdir.exists():
        raise FileNotFoundError(f"state directory does not exist: {sdir}")

    with _LedgerLock(sdir, read_only=dry_run):
        detail = _load_tx_detail(sdir, tx_id)
        cur_status = str(detail.get("status") or "")
        if cur_status in ("UNDONE", "UNDONE_PARTIAL_MVCC") and not force and not dry_run:
            raise RuntimeError(f"transaction {tx_id} was already undone (status={cur_status})")
        if detail.get("tier") == "L0":
            raise RuntimeError(f"transaction {tx_id} is tier L0 (read-only) with 0 mutations to undo")
        if cur_status not in ("COMMITTED", "UNDONE", "UNDONE_PARTIAL_MVCC"):
            raise RuntimeError(f"cannot undo transaction {tx_id} with status={cur_status}")

        ws = _resolve_canon_prefix(workspace) if workspace is not None else Path(str(detail["workspace"]))
        staging_files_dir = sdir / "vtx" / "staging" / tx_id / "files"
        conflicts_dir = sdir / "vtx" / "conflicts" / tx_id

        reverted_files: List[str] = []
        conflicts: List[Dict[str, Any]] = []
        pre_map: Dict[str, str] = dict(detail.get("pre_sha256") or {})
        post_map: Dict[str, str] = dict(detail.get("post_sha256") or {})
        modes_map: Dict[str, int] = {k: int(v) for k, v in (detail.get("pre_modes") or {}).items()}

        # 1. Modified files
        for rel in detail.get("modified") or ():
            full = ws / rel
            exp_post = post_map.get(rel, "")
            pre_sha = pre_map.get(rel)
            cur_sha: Optional[str] = None
            if full.exists() or os.path.islink(full):
                try:
                    cur_sha = _sha256_file_hex(full)
                except OSError:
                    cur_sha = None
            staged = staging_files_dir / rel

            if not force and cur_sha != exp_post:
                pre_b = staged.read_bytes() if staged.is_file() else None
                cur_b = full.read_bytes() if full.is_file() and not os.path.islink(full) else None
                add_ln, rem_ln, dsum = _bounded_diff_summary(rel, pre_b, cur_b)
                pre_img_path: Optional[str] = None
                if not dry_run and (staged.exists() or os.path.islink(staged)):
                    spine.ensure_secure_dir(conflicts_dir, mode=0o700)
                    cp_dst = conflicts_dir / rel
                    _copy_stage_file(staged, cp_dst)
                    if not os.path.islink(cp_dst):
                        os.chmod(cp_dst, 0o600)
                    pre_img_path = str(cp_dst)
                elif staged.exists() or os.path.islink(staged):
                    pre_img_path = str(staged)
                conflicts.append({
                    "file": rel,
                    "conflict_kind": "modified_after_tx" if cur_sha is not None else "deleted_after_tx",
                    "pre_sha256": pre_sha,
                    "tx_post_sha256": exp_post,
                    "current_sha256": cur_sha,
                    "pre_image_path": pre_img_path,
                    "added_lines_vs_pre": add_ln,
                    "removed_lines_vs_pre": rem_ln,
                    "diff_summary": dsum,
                })
                continue

            if not (staged.exists() or os.path.islink(staged)):
                raise RuntimeError(f"undo pre-image evicted or missing for {rel}")
            if not dry_run:
                _copy_stage_file(staged, full)
                orig_m = modes_map.get(rel, 0)
                if orig_m and not os.path.islink(full):
                    os.chmod(full, orig_m)
                if pre_sha and _sha256_file_hex(full) != pre_sha:
                    raise RuntimeError(f"post-undo SHA-256 verification failed for {rel}")
            reverted_files.append(rel)

        # 2. Deleted files
        for rel in detail.get("deleted") or ():
            full = ws / rel
            pre_sha = pre_map.get(rel)
            staged = staging_files_dir / rel
            if not force and (full.exists() or os.path.islink(full)):
                cur_sha = _sha256_file_hex(full)
                pre_b = staged.read_bytes() if staged.is_file() else None
                cur_b = full.read_bytes() if full.is_file() and not os.path.islink(full) else None
                add_ln, rem_ln, dsum = _bounded_diff_summary(rel, pre_b, cur_b)
                pre_img_path = None
                if not dry_run and (staged.exists() or os.path.islink(staged)):
                    spine.ensure_secure_dir(conflicts_dir, mode=0o700)
                    cp_dst = conflicts_dir / rel
                    _copy_stage_file(staged, cp_dst)
                    if not os.path.islink(cp_dst):
                        os.chmod(cp_dst, 0o600)
                    pre_img_path = str(cp_dst)
                elif staged.exists() or os.path.islink(staged):
                    pre_img_path = str(staged)
                conflicts.append({
                    "file": rel,
                    "conflict_kind": "recreated_after_tx",
                    "pre_sha256": pre_sha,
                    "tx_post_sha256": None,
                    "current_sha256": cur_sha,
                    "pre_image_path": pre_img_path,
                    "added_lines_vs_pre": add_ln,
                    "removed_lines_vs_pre": rem_ln,
                    "diff_summary": dsum,
                })
                continue

            if not (staged.exists() or os.path.islink(staged)):
                raise RuntimeError(f"undo pre-image evicted or missing for {rel}")
            if not dry_run:
                _copy_stage_file(staged, full)
                orig_m = modes_map.get(rel, 0)
                if orig_m and not os.path.islink(full):
                    os.chmod(full, orig_m)
                if pre_sha and _sha256_file_hex(full) != pre_sha:
                    raise RuntimeError(f"post-undo SHA-256 verification failed for {rel}")
            reverted_files.append(rel)

        # 3. Added files
        for rel in detail.get("added") or ():
            full = ws / rel
            if full.exists() or os.path.islink(full):
                exp_post = post_map.get(rel, "")
                cur_sha = _sha256_file_hex(full)
                if not force and cur_sha != exp_post:
                    cur_b = full.read_bytes() if full.is_file() and not os.path.islink(full) else None
                    add_ln, rem_ln, dsum = _bounded_diff_summary(rel, None, cur_b)
                    conflicts.append({
                        "file": rel,
                        "conflict_kind": "added_then_edited_after_tx",
                        "pre_sha256": None,
                        "tx_post_sha256": exp_post,
                        "current_sha256": cur_sha,
                        "pre_image_path": None,
                        "added_lines_vs_pre": add_ln,
                        "removed_lines_vs_pre": rem_ln,
                        "diff_summary": dsum,
                    })
                    continue
                if not dry_run:
                    full.unlink()
                    _cleanup_empty_ancestors(ws, full.parent)
                reverted_files.append(rel)
            else:
                reverted_files.append(rel)

        predicted_status = "UNDONE" if not conflicts else "UNDONE_PARTIAL_MVCC"
        ledger = _load_ledger(sdir)
        txs_map: Dict[str, Any] = ledger.get("txs") or {}
        inv_set: Set[str] = {tx_id}
        inv_downstream: List[str] = []
        while True:
            changed = False
            for cand_id in sorted(txs_map.keys()):
                if cand_id in inv_set:
                    continue
                cobj = txs_map[cand_id]
                cdeps = cobj.get("depends_on") if isinstance(cobj, dict) else ()
                if any(str(d) in inv_set for d in (cdeps or ())):
                    inv_set.add(cand_id)
                    inv_downstream.append(cand_id)
                    changed = True
            if not changed:
                break

        if dry_run:
            status_out = "DRY_RUN_CLEAN" if not conflicts else "DRY_RUN_CONFLICT_PREVIEW"
            new_gen = int(ledger.get("current_gen", 0))
        else:
            new_gen = int(ledger.get("current_gen", 0)) + 1
            ledger["current_gen"] = new_gen
            if isinstance(txs_map.get(tx_id), dict):
                txs_map[tx_id]["status"] = predicted_status
            detail["status"] = predicted_status
            _save_tx_detail(sdir, detail)
            for inv_id in inv_downstream:
                if isinstance(txs_map.get(inv_id), dict):
                    txs_map[inv_id]["status"] = "INVALIDATED_STALE_LINEAGE"
                try:
                    inv_det = _load_tx_detail(sdir, inv_id)
                    inv_det["status"] = "INVALIDATED_STALE_LINEAGE"
                    _save_tx_detail(sdir, inv_det)
                except (OSError, ValueError):
                    pass
            _save_ledger(sdir, ledger)
            status_out = predicted_status

    verification_status = "not_run"
    verify_exit_code: Optional[int] = None
    verify_output: Optional[str] = None
    if not dry_run and verify_cmd:
        vproc = subprocess.run(
            ["/bin/sh", "-c", verify_cmd],
            cwd=str(ws),
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        verify_exit_code = int(vproc.returncode)
        verification_status = "passed" if verify_exit_code == 0 else "failed"
        comb = (vproc.stdout or "") + (("\n" + vproc.stderr) if vproc.stderr else "")
        verify_output = (comb[:1596] + "...\n") if len(comb) > 1600 else comb

    rev_cnt = len(reverted_files)
    conf_cnt = len(conflicts)
    review_req = conf_cnt > 0
    cross_file_needed = conf_cnt > 0 and rev_cnt > 0
    deliverable_ready = (not dry_run) and (conf_cnt == 0) and (verification_status == "passed")
    plural = "" if conf_cnt == 1 else "s"
    if dry_run:
        summary = (
            f"Dry-run preview: {rev_cnt} file(s) would revert, {conf_cnt} conflict{plural} would be preserved for review"
            if conf_cnt > 0
            else f"Dry-run preview: {rev_cnt} file(s) would revert cleanly, 0 conflicts"
        )
    else:
        summary = (
            f"Partial undo: {rev_cnt} file(s) reverted, {conf_cnt} conflict{plural} preserved for review"
            if conf_cnt > 0
            else f"Clean undo: {rev_cnt} file(s) reverted, 0 conflicts"
        )

    conf_files = [c["file"] for c in conflicts]
    rc = 76 if verification_status == "failed" else 0
    res = {
        "ok": rc == 0,
        "schema_version": SCHEMA_VERSION,
        "tx_id": tx_id,
        "dry_run": bool(dry_run),
        "status": status_out,
        "predicted_status": predicted_status,
        "summary": summary,
        "reverted_count": rev_cnt,
        "conflict_count": conf_cnt,
        "review_required": review_req,
        "cross_file_review_needed": cross_file_needed,
        "verification_status": verification_status,
        "verify_exit_code": verify_exit_code,
        "verify_output": verify_output,
        "deliverable_ready": deliverable_ready,
        "new_gen": new_gen,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "reverted_files": [] if dry_run else list(reverted_files),
        "would_revert": list(reverted_files),
        "mvcc_conflict_protected": conf_files,
        "would_preserve_conflicts": conf_files,
        "conflicts": conflicts,
        "invalidated_downstream_txs": inv_downstream,
    }
    if emit_to_stdio:
        if as_json:
            print(json.dumps(res, ensure_ascii=True, indent=2))
        else:
            print(
                f"[VTX_UNDO] tx={tx_id} status={status_out} reverted={rev_cnt} "
                f"conflicts={conf_cnt} review_required={str(review_req).lower()} "
                f"verification={verification_status} deliverable_ready={str(deliverable_ready).lower()}"
            )
            print(f"  {summary}")
            if inv_downstream:
                print(f"  Invalidated downstream lineage: {', '.join(inv_downstream)}")
            for c in conflicts:
                print(
                    f"  [MVCC_CONFLICT_PROTECTED] {c['file']} ({c['conflict_kind']}) "
                    f"pre={c['pre_sha256'] or 'none'} current={c['current_sha256'] or 'missing'} "
                    f"baseline={c['pre_image_path'] or 'none'}"
                )
                for dl in str(c["diff_summary"]).splitlines():
                    print(f"    {dl}")
            if verification_status == "failed" and verify_output:
                print(f"  [VERIFY_CMD_FAILED] exit={verify_exit_code}: {verify_output.strip()}")
    return res, rc


def _parse_lines_spec(spec: str) -> Tuple[int, int]:
    cleaned = spec.strip()
    sep = ":" if ":" in cleaned else ("-" if "-" in cleaned else None)
    if sep is None:
        val = int(cleaned)
        if val < 1:
            raise ValueError("line numbers are 1-based")
        return val, val
    left, right = cleaned.split(sep, 1)
    start = int(left.strip()) if left.strip() else 1
    end = int(right.strip()) if right.strip() else (10**12)
    if start < 1 or end < start:
        raise ValueError(f"invalid line range {spec!r}; expected 1 <= START <= END")
    return start, end


def read_tx(
    tx_or_sha: str,
    *,
    state_dir: Optional[Union[str, Path]] = None,
    lines: Optional[str] = None,
    grep: Optional[str] = None,
    max_bytes: int = 0,
    verify: bool = False,
    as_json: bool = False,
    emit_to_stdio: bool = True,
) -> Tuple[Dict[str, Any], int]:
    """Recall raw output lines from unified CAS (`blobs/sha256/<2hex>/<64hex>`) with `--verify`."""
    t0 = time.perf_counter()
    spine = _load_ledger_spine()
    sdir = spine.resolve_state_dir(state_dir)
    if os.path.islink(sdir):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink state directory: {sdir}")
    line_range = _parse_lines_spec(lines) if lines is not None else None

    if SHA256_HEX_RE.fullmatch(tx_or_sha):
        resolved_tx_id, blob_sha = tx_or_sha, tx_or_sha
    else:
        detail = _load_tx_detail(sdir, tx_or_sha)
        resolved_tx_id = str(detail["tx_id"])
        blob_sha = str(detail.get("blob_sha256") or "")
        if not SHA256_HEX_RE.fullmatch(blob_sha):
            raise ValueError(f"[VESPER INTEGRITY ERROR] Invalid blob_sha256 in tx {tx_or_sha}")
        if verify:
            ledger = _load_ledger(sdir)
            sum_rec = (ledger.get("txs") or {}).get(tx_or_sha)
            if isinstance(sum_rec, dict) and str(sum_rec.get("blob_sha256") or "") != blob_sha:
                raise ValueError(f"[VESPER INTEGRITY ERROR] VTX ledger blob_sha256 mismatch for {tx_or_sha}")

    if verify:
        db_p = sdir / "state.sqlite"
        if os.path.islink(db_p):
            raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink SQLite database: {db_p}")
        if db_p.exists():
            if not db_p.is_file() or db_p.stat().st_size == 0:
                raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt or empty SQLite state database: {db_p}")
            try:
                conn = sqlite3.connect(str(db_p))
                try:
                    qc = conn.execute("PRAGMA quick_check(1)").fetchone()
                    if not qc or str(qc[0]).lower() != "ok":
                        raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt SQLite state database: {db_p}")
                    row = conn.execute(
                        "SELECT blob_sha256 FROM pages WHERE page_id = ?", (blob_sha,)
                    ).fetchone() if conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pages'"
                    ).fetchone() else None
                    if row is not None and not hmac.compare_digest(str(row[0] or ""), blob_sha):
                        raise ValueError(f"[VESPER INTEGRITY ERROR] SQLite SHA-256 mismatch for {blob_sha}")
                finally:
                    conn.close()
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"[VESPER INTEGRITY ERROR] Corrupt SQLite state database: {exc}") from exc

    blobs_root = sdir / "blobs" / "sha256"
    blob_path = blobs_root / blob_sha[:2] / blob_sha
    for anc in (sdir / "blobs", blobs_root, blobs_root / blob_sha[:2], blob_path):
        if os.path.islink(anc):
            raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink CAS path: {anc}")
    if not blob_path.is_file():
        raise FileNotFoundError(f"[VESPER INTEGRITY ERROR] CAS blob missing in {sdir}: {blob_sha}")

    raw_data = blob_path.read_bytes()
    if verify:
        actual = hashlib.sha256(raw_data).hexdigest()
        if not hmac.compare_digest(actual, blob_sha):
            raise ValueError(f"[VESPER INTEGRITY ERROR] CAS SHA-256 integrity mismatch: expected {blob_sha}, got {actual}")

    raw_len = len(raw_data)
    raw_lines = 0 if not raw_data else (raw_data.count(b"\n") + (0 if raw_data.endswith(b"\n") else 1))
    mode = "lines" if line_range is not None else ("grep" if grep is not None else "raw")

    if line_range is None and grep is None:
        out_bytes = raw_data
    else:
        decoded = raw_data.decode("utf-8", errors="replace")
        all_lns = decoded.splitlines()
        rx = None
        if grep is not None:
            try:
                rx = re.compile(grep, re.IGNORECASE)
            except re.error:
                rx = re.compile(re.escape(grep), re.IGNORECASE)
        s_ln = line_range[0] if line_range else 1
        e_ln = min(line_range[1], len(all_lns)) if line_range else len(all_lns)
        buf: List[str] = []
        for idx in range(s_ln, e_ln + 1):
            if 1 <= idx <= len(all_lns):
                ln_txt = all_lns[idx - 1]
                if rx is not None:
                    if rx.search(ln_txt):
                        buf.append(f"{idx}: {ln_txt}\n")
                else:
                    buf.append(f"{ln_txt}\n")
        out_bytes = "".join(buf).encode("utf-8")

    truncated = False
    eff_max = int(max_bytes)
    if eff_max > 0 and len(out_bytes) > eff_max:
        truncated = True
        orig_len = len(out_bytes)
        sliced = out_bytes[:eff_max].decode("utf-8", errors="ignore")
        out_bytes = (
            sliced
            + f"\n[VESPER TX TRUNCATED] Showing first {eff_max} of {orig_len} bytes; "
            f"use --lines START:END, --grep PATTERN, or --max-bytes 0.\n"
        ).encode("utf-8")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    res = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "tx_id": resolved_tx_id,
        "blob_sha256": blob_sha,
        "sha256_verified": bool(verify),
        "mode": mode,
        "raw_bytes": raw_len,
        "raw_lines": raw_lines,
        "truncated": truncated,
        "elapsed_ms": elapsed_ms,
        "content": out_bytes.decode("utf-8", errors="replace"),
    }
    if emit_to_stdio:
        if as_json:
            print(json.dumps(res, ensure_ascii=True, indent=2))
        else:
            sys.stdout.buffer.write(out_bytes)
            sys.stdout.buffer.flush()
    return res, 0


def status_tx(
    *,
    state_dir: Optional[Union[str, Path]] = None,
    workspace: Optional[Union[str, Path]] = None,
    limit: int = 20,
    as_json: bool = False,
    emit_to_stdio: bool = True,
) -> Tuple[Dict[str, Any], int]:
    """List recent VTX transactions, delta counts, retained undo bytes, and lineage health."""
    spine = _load_ledger_spine()
    sdir = spine.resolve_state_dir(state_dir)
    if os.path.islink(sdir):
        raise ValueError(f"[VESPER INTEGRITY ERROR] Refusing symlink state directory: {sdir}")
    ledger = _load_ledger(sdir) if sdir.exists() else _default_ledger()
    ws_filter = str(_resolve_canon_prefix(workspace)) if workspace is not None else None
    txs_map: Dict[str, Any] = ledger.get("txs") or {}
    matching: List[Dict[str, Any]] = []
    for tid in reversed(list(ledger.get("tx_order") or ())):
        rec = txs_map.get(tid)
        if not isinstance(rec, dict):
            continue
        if ws_filter is not None and str(rec.get("workspace") or "") != ws_filter:
            continue
        matching.append(rec)

    counts = {
        "COMMITTED": 0,
        "COMMITTED_READONLY": 0,
        "UNDONE": 0,
        "UNDONE_PARTIAL_MVCC": 0,
        "INVALIDATED_STALE_LINEAGE": 0,
        "ABORTED_BLAST_RADIUS": 0,
        "DENIED_CAPABILITY": 0,
    }
    total_undo = 0
    for rec in matching:
        total_undo += int(rec.get("retained_undo_bytes") or 0)
        st = str(rec.get("status") or "")
        if st in counts:
            counts[st] += 1

    shown = matching[: int(limit)] if int(limit) > 0 else matching
    rows = [
        {
            "tx_id": r["tx_id"],
            "tier": r["tier"],
            "status": r["status"],
            "cap_backend": r.get("cap_backend", PORTABLE_CAP_BACKEND),
            "exit_code": int(r.get("exit_code", 0)),
            "gen": int(r.get("gen", 0)),
            "depends_on": list(r.get("depends_on") or ()),
            "delta": {
                "created": int(r.get("created_count", 0)),
                "modified": int(r.get("modified_count", 0)),
                "deleted": int(r.get("deleted_count", 0)),
                "formatted": f"+{r.get('created_count', 0)} ~{r.get('modified_count', 0)} -{r.get('deleted_count', 0)}",
            },
            "retained_undo_bytes": int(r.get("retained_undo_bytes", 0)),
            "blob_sha256": r.get("blob_sha256", ""),
            "created_ms": int(r.get("created_ms", 0)),
        }
        for r in shown
    ]
    res = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "cap_backend": PORTABLE_CAP_BACKEND,
        "current_gen": int(ledger.get("current_gen", 0)),
        "total_transactions": len(matching),
        "total_retained_undo_bytes": total_undo,
        "lineage_health": {
            "healthy": counts["INVALIDATED_STALE_LINEAGE"] == 0 and counts["UNDONE_PARTIAL_MVCC"] == 0,
            "committed": counts["COMMITTED"],
            "committed_readonly": counts["COMMITTED_READONLY"],
            "undone": counts["UNDONE"],
            "undone_partial_mvcc": counts["UNDONE_PARTIAL_MVCC"],
            "invalidated_stale_lineage": counts["INVALIDATED_STALE_LINEAGE"],
            "aborted_blast_radius": counts["ABORTED_BLAST_RADIUS"],
            "denied_capability": counts["DENIED_CAPABILITY"],
        },
        "transactions": rows,
    }
    if emit_to_stdio:
        if as_json:
            print(json.dumps(res, ensure_ascii=True, indent=2))
        else:
            print(
                f"VesperOS VTX Status: gen={res['current_gen']} total={len(matching)} "
                f"undo_retained={total_undo} B cap_backend={PORTABLE_CAP_BACKEND} "
                f"stale_lineage={counts['INVALIDATED_STALE_LINEAGE']}"
            )
            for r in shown:
                print(
                    f"  {r['tx_id']} [{r['status']}] tier={r['tier']} "
                    f"delta=+{r.get('created_count', 0)} ~{r.get('modified_count', 0)} -{r.get('deleted_count', 0)} "
                    f"undo={r.get('retained_undo_bytes', 0)}B cap={r.get('cap_backend', PORTABLE_CAP_BACKEND)} "
                    f"exit={r.get('exit_code', 0)}"
                )
    return res, 0
