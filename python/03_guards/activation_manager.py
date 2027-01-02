#!/usr/bin/env python3
"""VesperOS Activation Lifecycle, Persistence Hints & Truthful Coverage Probe (`03_guards/activation_manager.py`).

100% Python 3.9+ stdlib module providing:
  - Transactional `activate()` with LIFO rollback on any failure (policy pre-validation,
    atomic shim installation, idempotent shell profile sentinel management, read-only
    native hook detection + non-destructive live subprocess probe, atomic 0600 state write).
  - Clean idempotent `deactivate()` that removes only VesperOS-managed shims and verifies
    profile sentinel block SHA-256 before removing (refusing user-edited blocks unless `--force`),
    preserving unmanaged profile bytes byte-for-byte.
  - `inspect_activation_status()` powering truthful dual-mode `vesper doctor` reporting
    (`ACTIVE | PARTIAL | INACTIVE | DRIFT`, protection levels `L0`..`L2`, PATH shadowing,
    policy/shim drift detection, and explicit L1 boundary notes).
  - Non-mutating `--persist-hint` (container entrypoint restore snippet + Dockerfile `ENV PATH`)
    and `--print-env` (`export PATH=...`).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import ModuleType
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

ACTIVATION_SCHEMA_VERSION = "1.0"
POINTER_SCHEMA_VERSION = "1.0"
DEFENSE_MANIFEST_SCHEMA_VERSION = "1.0"
VESPER_VERSION = "0.0.16"
DEFAULT_ACTIVATION_COMMANDS: Tuple[str, ...] = ("rm", "mv", "cp", "dd")
PROFILE_MARKER_START = "# >>> vesper-activate v1 >>>"
PROFILE_MARKER_END = "# <<< vesper-activate v1 <<<"
BOUNDARY_NOTE = (
    "PATH shims are advisory L1 wrappers that intercept PATH-resolved command invocations only; "
    "they do not intercept absolute binary paths (e.g. /bin/rm) or in-process calls (e.g. os.remove())."
)
INACTIVE_WARNING = "WARN: guard installed but not active \u2014 run 'vesper activate'"


def build_itemized_boundary_note(
    *,
    has_hooks: bool = False,
    has_active_shims: bool = False,
    shims_commands: Sequence[str] = (),
    is_hardened: bool = False,
) -> List[Dict[str, Any]]:
    """Return structured itemized boundary report (>= 8 entries) with honest limits and concrete fix commands."""
    wrapped_set = set(shims_commands)
    full_write_preset = len(wrapped_set.intersection({"rm", "mv", "cp", "dd", "truncate", "sed", "tee", "ln", "install", "rsync", "patch", "tar", "unzip"})) >= 13
    return [
        {
            "channel": "absolute_path_binaries (/bin/rm)",
            "covered": bool(has_hooks),
            "risk": "high",
            "honest_limit": (
                "Advisory L1 PATH shims intercept PATH-resolved command names only and never intercept "
                "direct absolute paths like /bin/rm; native L2 PreToolUse hooks are required."
            ),
            "fix_cmd": "vesper install-hooks --client claude-code --output ~/.claude/settings.json",
        },
        {
            "channel": "shell_redirects (> / >>)",
            "covered": bool(has_hooks),
            "risk": "high",
            "honest_limit": (
                "Shell redirection operators (> / >>) are handled by the shell before any command binary runs, "
                "so advisory L1 PATH shims cannot see them without native L2 PreToolUse hooks."
            ),
            "fix_cmd": "vesper install-hooks --client generic --dry-run",
        },
        {
            "channel": "direct_interpreter_writes (python3 -c / node -e)",
            "covered": bool(has_hooks),
            "risk": "high",
            "honest_limit": (
                "In-process interpreter calls (python3 -c, node -e, os.remove()) bypass PATH shims; "
                "only native L2 hooks run static Python AST and inline-interpreter checks."
            ),
            "fix_cmd": "vesper install-hooks --client claude-code --dry-run",
        },
        {
            "channel": "unwrapped_write_tools (vim / git checkout / reset / clean)",
            "covered": bool(has_hooks and full_write_preset),
            "risk": "medium",
            "honest_limit": (
                "Editors (vim/nano) and unwrapped git subcommands (git checkout/reset/clean) are not covered "
                "by default 4-command shims; use the 13-command write preset plus native L2 hooks."
            ),
            "fix_cmd": "vesper activate --preset recommended --policy .vesper/protected_paths.json",
        },
        {
            "channel": "host_hook_config_edits",
            "covered": bool(has_hooks and is_hardened),
            "risk": "high",
            "honest_limit": (
                "Agent edits to host hook configs (~/.claude/settings.json, hooks.json) are guarded by auto-G6 "
                "self-protection only when hooks are active; add reversible OS file hardening for static defense files."
            ),
            "fix_cmd": "vesper harden --level immutable",
        },
        {
            "channel": "path_reordering_and_env_i",
            "covered": bool(has_hooks),
            "risk": "medium",
            "honest_limit": (
                "A caller running `env -i` or prepending /bin ahead of the shim directory bypasses advisory L1 shims; "
                "native L2 hooks remain enforced by the host client."
            ),
            "fix_cmd": "vesper audit --json",
        },
        {
            "channel": "same_uid_uchg_chmod_reversal",
            "covered": False,
            "risk": "medium",
            "honest_limit": (
                "User-reversible chmod a-w and macOS chflags uchg can be reversed by the same UID without root "
                "(schg is intentionally never used to prevent host lockouts); use Linux chattr +i or separate OS accounts for stronger isolation."
            ),
            "fix_cmd": "vesper harden --level immutable && vesper audit --json",
        },
        {
            "channel": "non_daemon_audit_window_gaps",
            "covered": False,
            "risk": "low",
            "honest_limit": (
                "VesperOS intentionally runs zero background daemons; offline tampering between invocations is caught "
                "on the next mutating/shim invocation via inline SHA drift checks or on-demand `vesper audit`."
            ),
            "fix_cmd": "vesper audit --json",
        },
    ]


def _stat_manifest_entry(path: Path) -> Optional[Dict[str, Any]]:
    """Build `{sha256, dev, ino, size, mtime_ns, ctime_ns}` for a regular non-symlink file."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return {
        "sha256": _file_sha256(path),
        "dev": st.st_dev,
        "ino": st.st_ino,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
    }


def build_defense_manifest(paths: Sequence[Path]) -> Dict[str, Any]:
    """Build canonical defense_manifest.json dict covering static defense files (never bounce/)."""
    entries: Dict[str, Dict[str, Any]] = {}
    for p in paths:
        if p is None:
            continue
        p_abs = p.expanduser().absolute()
        meta = _stat_manifest_entry(p_abs)
        if meta is not None:
            entries[str(p_abs)] = meta
    return {
        "schema_version": DEFENSE_MANIFEST_SCHEMA_VERSION,
        "generated_at": _utc_now_iso(),
        "entries": entries,
    }


class PolicyValidationError(ValueError):
    """Raised when a policy file fails shared `_redline_policy` validation before any write."""

    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details = details or {}


class ProfileConflictError(RuntimeError):
    """Raised when a managed shell profile block was modified by the user and `--force` is not set."""


_LOAD_LOCK = sys.__dict__.setdefault("_vesper_mod_load_lock", threading.RLock())


def _load_sibling(alias: str, filename: str) -> ModuleType:
    with _LOAD_LOCK:
        mod = sys.modules.get(alias)
        if mod is not None:
            return mod
        target = Path(__file__).resolve().parent / filename
        spec = importlib.util.spec_from_file_location(alias, str(target))
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load sibling module: {target}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[alias] = mod
        spec.loader.exec_module(mod)
        return mod


def _utc_now_iso(ts: Optional[float] = None) -> str:
    ref = time.time() if ts is None else ts
    return datetime.fromtimestamp(ref, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _home_dir(env: Mapping[str, str]) -> Path:
    ov_home = env.get("VESPER_HOME_OVERRIDE", "").strip()
    if ov_home:
        return Path(ov_home).expanduser()
    raw_home = env.get("HOME", "").strip()
    if raw_home:
        return Path(raw_home).expanduser()
    return Path.home()


def default_bin_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    eff_env = os.environ if env is None else env
    xdg_data = eff_env.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data).expanduser() / "vesper" / "shims"
    return _home_dir(eff_env) / ".local" / "share" / "vesper" / "shims"


def default_state_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    eff_env = os.environ if env is None else env
    xdg_state = eff_env.get("XDG_STATE_HOME", "").strip()
    if xdg_state:
        return Path(xdg_state).expanduser() / "vesper"
    return _home_dir(eff_env) / ".local" / "state" / "vesper"


def default_xdg_state_file(env: Optional[Mapping[str, str]] = None) -> Path:
    return default_state_dir(env) / "activation.json"


def default_pointer_file(env: Optional[Mapping[str, str]] = None) -> Path:
    return default_state_dir(env) / "activation.pointer.json"


def default_state_file(env: Optional[Mapping[str, str]] = None) -> Path:
    eff_env = os.environ if env is None else env
    override = eff_env.get("VESPER_ACTIVATION_STATE_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    return default_xdg_state_file(eff_env)


def _same_path(a: Path, b: Path) -> bool:
    na = os.path.normpath(str(a.expanduser().absolute()))
    nb = os.path.normpath(str(b.expanduser().absolute()))
    if na == nb:
        return True
    try:
        return os.path.realpath(na) == os.path.realpath(nb)
    except OSError:
        return False


def _read_pointer_file(ptr_path: Path) -> Tuple[Optional[Path], Optional[str]]:
    """Read optional activation.pointer.json from the default XDG state directory."""
    if not ptr_path.exists() and not ptr_path.is_symlink():
        return None, None
    try:
        if ptr_path.is_symlink() or not ptr_path.is_file():
            return None, f"Pointer file must be a regular non-symlink file: {ptr_path}"
        data = json.loads(ptr_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None, f"Pointer file root must be a JSON object: {ptr_path}"
        if data.get("schema_version") != POINTER_SCHEMA_VERSION:
            return None, f"Pointer file schema_version must be {POINTER_SCHEMA_VERSION!r}: {ptr_path}"
        redirect = data.get("redirect")
        if not isinstance(redirect, str) or not redirect.strip() or "\x00" in redirect:
            return None, f"Pointer file redirect must be a non-empty path string: {ptr_path}"
        return Path(redirect.strip()).expanduser().absolute(), None
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Invalid pointer file {ptr_path}: {exc}"


def resolve_state_file(
    *,
    state_file: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Path, str, Optional[str]]:
    """Resolve effective activation state file in strict order: cli > env > pointer > default.

    Returns `(resolved_path, state_source, pointer_conflict_or_err)` where `state_source` is
    one of `"cli"`, `"env"`, `"pointer"`, or `"default"`.
    """
    eff_env = os.environ if env is None else env
    ptr_file = default_pointer_file(eff_env).absolute()
    ptr_target, ptr_err = _read_pointer_file(ptr_file)
    env_override = eff_env.get("VESPER_ACTIVATION_STATE_FILE", "").strip()

    if state_file is not None:
        return Path(state_file).expanduser().absolute(), "cli", None

    if env_override:
        env_path = Path(env_override).expanduser().absolute()
        conflict: Optional[str] = None
        if ptr_err is not None:
            conflict = f"activation.pointer.json is invalid while VESPER_ACTIVATION_STATE_FILE is set ({ptr_err})"
        elif ptr_target is not None and not _same_path(env_path, ptr_target):
            conflict = (
                f"VESPER_ACTIVATION_STATE_FILE ({env_path}) disagrees with "
                f"activation.pointer.json ({ptr_target})"
            )
        return env_path, "env", conflict

    if ptr_err is not None:
        return ptr_file, "pointer", ptr_err

    if ptr_target is not None:
        return ptr_target, "pointer", None

    return default_xdg_state_file(eff_env).absolute(), "default", None


def detect_shell_profile(env: Optional[Mapping[str, str]] = None) -> Path:
    """Detect default POSIX shell startup file (`~/.zshrc`, `~/.bashrc`, or `~/.profile`)."""
    eff_env = os.environ if env is None else env
    home = _home_dir(eff_env)
    shell_name = Path(eff_env.get("SHELL", "")).name.lower()
    if shell_name == "zsh":
        return home / ".zshrc"
    if shell_name == "bash":
        bashrc = home / ".bashrc"
        if bashrc.exists() or not (home / ".bash_profile").exists():
            return bashrc
        return home / ".bash_profile"
    return home / ".profile"


def render_env_export(
    bin_dir: Union[str, Path],
    policy_path: Optional[Union[str, Path]] = None,
    state_file: Optional[Union[str, Path]] = None,
) -> str:
    """Render POSIX shell export statements suitable for `eval \"$(vesper activate --print-env)\"`."""
    lines = [f"export PATH={shlex.quote(str(bin_dir))}:\"$PATH\""]
    if policy_path is not None and str(policy_path).strip():
        lines.append(f"export VESPER_PROTECTED_PATHS_FILE={shlex.quote(str(policy_path))}")
    if state_file is not None and str(state_file).strip():
        lines.append(f"export VESPER_ACTIVATION_STATE_FILE={shlex.quote(str(state_file))}")
    return "\n".join(lines)


def render_profile_block(
    bin_dir: Union[str, Path],
    policy_path: Optional[Union[str, Path]] = None,
    state_file: Optional[Union[str, Path]] = None,
) -> str:
    """Render paired idempotent shell profile sentinel block."""
    body = render_env_export(bin_dir, policy_path=policy_path, state_file=state_file)
    return f"{PROFILE_MARKER_START}\n{body}\n{PROFILE_MARKER_END}"


def _escape_dockerfile_double_quoted(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")


def render_persist_hint(
    *,
    bin_dir: Union[str, Path],
    commands: Sequence[str],
    mode: str,
    policy_path: Optional[Union[str, Path]] = None,
    state_file: Optional[Union[str, Path]] = None,
) -> Dict[str, str]:
    """Emit non-mutating POSIX container entrypoint restore snippet and Dockerfile ENV PATH snippet."""
    bin_str = str(bin_dir)
    cmd_args = " ".join(shlex.quote(c) for c in commands)
    pol_flag = f" --policy {shlex.quote(str(policy_path))}" if policy_path else ""
    has_state = state_file is not None and bool(str(state_file).strip())
    state_str = str(state_file) if has_state else ""
    state_flag = f" --state-file {shlex.quote(state_str)}" if has_state else ""
    entrypoint_snippet = "\n".join(
        [
            "#!/bin/sh",
            "# Idempotent VesperOS container entrypoint restore snippet (non-destructive)",
            "set -e",
            f"VESPER_BIN_DIR={shlex.quote(bin_str)}",
            'if [ ! -d "$VESPER_BIN_DIR" ] || [ ! -x "$VESPER_BIN_DIR/rm" ]; then',
            f'  vesper activate --no-profile --mode {shlex.quote(mode)} --bin-dir "$VESPER_BIN_DIR"{pol_flag}{state_flag} --commands {cmd_args} >/dev/null',
            "fi",
            'export PATH="$VESPER_BIN_DIR:$PATH"',
            *(
                [f"export VESPER_PROTECTED_PATHS_FILE={shlex.quote(str(policy_path))}"]
                if policy_path
                else []
            ),
            *(
                [f"export VESPER_ACTIVATION_STATE_FILE={shlex.quote(state_str)}"]
                if has_state
                else []
            ),
            'exec "$@"',
        ]
    )
    escaped_bin = _escape_dockerfile_double_quoted(bin_str)
    dockerfile_lines = [
        f'ENV PATH="{escaped_bin}:$PATH"',
        *(
            [f'ENV VESPER_PROTECTED_PATHS_FILE="{_escape_dockerfile_double_quoted(str(policy_path))}"']
            if policy_path
            else []
        ),
        *(
            [f'ENV VESPER_ACTIVATION_STATE_FILE="{_escape_dockerfile_double_quoted(state_str)}"']
            if has_state
            else []
        ),
    ]
    return {
        "entrypoint_restore_script": entrypoint_snippet,
        "dockerfile_env_snippet": "\n".join(dockerfile_lines),
        "note": "Read-only snippet: VesperOS never modifies your Dockerfile or entrypoint scripts automatically.",
    }


def detect_native_hooks(
    *,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Read-only probe for native Claude Code or Antigravity redline_guard hooks."""
    eff_env = os.environ if env is None else env
    home = _home_dir(eff_env)
    candidates: List[Tuple[str, Path]] = [
        ("claude-code", home / ".claude" / "settings.json"),
        ("claude-code", home / ".claude" / "settings.local.json"),
        ("antigravity", home / ".gemini" / "antigravity" / "hooks.json"),
        ("antigravity", home / ".gemini" / "hooks.json"),
    ]
    if cwd is not None:
        cwd_p = Path(cwd).expanduser()
        candidates.extend(
            [
                ("claude-code", cwd_p / ".claude" / "settings.json"),
                ("claude-code", cwd_p / ".claude" / "settings.local.json"),
                ("antigravity", cwd_p / ".antigravity" / "hooks.json"),
            ]
        )

    detected: List[Dict[str, Any]] = []
    seen_paths: set[str] = set()
    for client, path in candidates:
        try:
            if not path.is_file():
                continue
            resolved = str(path.resolve())
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            parsed = json.loads(raw_text)
        except (OSError, json.JSONDecodeError):
            continue
        serialized = json.dumps(parsed, ensure_ascii=False)
        if "redline_guard.py" in serialized:
            detected.append(
                {
                    "client": client,
                    "path": resolved,
                    "active": True,
                }
            )
    return detected


def _scrub_personal_path(raw: str) -> str:
    out = str(raw)
    for prefix, rep in (("/Users/", "/Users/<user>"), ("/Volumes/", "/Volumes/<vol>"), ("/home/", "/home/<user>")):
        out = re.sub(re.escape(prefix) + r"[^/\'\":;,)]+", rep, out)
    return out


def render_hybrid_cli_router(rust_bin: Union[str, Path], py_bin: Union[str, Path]) -> str:
    """Render canonical POSIX /bin/sh dual-install CLI launcher without --state-dir backend flipping."""
    r_q = shlex.quote(str(rust_bin))
    p_q = shlex.quote(str(py_bin))
    return "\n".join(
        [
            "#!/bin/sh",
            f"# VesperOS v{VESPER_VERSION} canonical hybrid CLI dispatcher",
            "# Preserves identical routing across root/subcommand --state-dir and falls back cleanly on broken Rust binary.",
            "set -eu",
            f"DEFAULT_RUST_BIN={r_q}",
            'RUST_BIN="${VESPER_RUST_BIN:-$DEFAULT_RUST_BIN}"',
            f"PY_BIN={p_q}",
            'export VESPER_PREBUILT_RUST_BIN="$RUST_BIN"',
            'export VESPER_RUST_BIN="$RUST_BIN"',
            'export VESPER_PYTHON_BIN="${VESPER_PYTHON_BIN:-$PY_BIN}"',
            "export PYTHONDONTWRITEBYTECODE=1",
            'if [ -z "${VESPER_STATE_DIR:-}" ] && [ -n "${VESPER_HOME:-}" ]; then',
            '  export VESPER_STATE_DIR="$VESPER_HOME"',
            "fi",
            'if [ "$#" -eq 0 ]; then',
            '  exec "$PY_BIN"',
            "fi",
            "# Locate first subcommand verb while skipping leading root flags (--state-dir, --json)",
            'subcmd=""',
            "skip_next=0",
            'for tok in "$@"; do',
            '  if [ "$skip_next" -eq 1 ]; then',
            "    skip_next=0",
            "    continue",
            "  fi",
            '  case "$tok" in',
            "    --)",
            "      break",
            "      ;;",
            "    --state-dir)",
            "      skip_next=1",
            "      ;;",
            "    --state-dir=*|--json)",
            "      ;;",
            "    -V|--version|-h|--help|--help-all)",
            '      subcmd="$tok"',
            "      break",
            "      ;;",
            "    -*)",
            "      ;;",
            "    *)",
            '      subcmd="$tok"',
            "      break",
            "      ;;",
            "  esac",
            "done",
            "rust_ok=0",
            'if [ -x "$RUST_BIN" ] && "$RUST_BIN" --version >/dev/null 2>&1; then',
            "  rust_ok=1",
            'elif [ "${VESPER_STRICT_RUST:-0}" = "1" ]; then',
            '  echo "error: [VESPER ENGINE ERROR] Strict Rust engine requested (VESPER_STRICT_RUST=1) but $RUST_BIN is missing or unusable." >&2',
            "  exit 1",
            "fi",
            'case "$subcmd" in',
            "  -V|--version|hook|top|rewind|card|gain|search|exec|run|page|tx|uninstall)",
            '    if [ "$rust_ok" -eq 1 ]; then',
            '      exec "$RUST_BIN" "$@"',
            "    fi",
            '    exec "$PY_BIN" "$@"',
            "    ;;",
            "  rules)",
            '    if [ "$rust_ok" -eq 1 ]; then',
            '      exec "$RUST_BIN" "$@"',
            "    fi",
            '    exec "$PY_BIN" "$@"',
            "    ;;",
            "  activate)",
            '    for arg in "$@"; do',
            '      case "$arg" in',
            "        --policy|--policy=*|--commands|--preset|--preset=*|--rule-ledger|--rule-ledger=*|--mode|--mode=*|--bin-dir|--bin-dir=*|--state-file|--state-file=*|--profile|--profile=*|--no-profile|--persist-hint|--print-env|--force)",
            '          exec "$PY_BIN" "$@"',
            "          ;;",
            "      esac",
            "    done",
            '    if [ "$rust_ok" -eq 1 ]; then',
            '      exec "$RUST_BIN" "$@"',
            "    fi",
            '    exec "$PY_BIN" "$@"',
            "    ;;",
            "  deactivate|disable)",
            '    for arg in "$@"; do',
            '      case "$arg" in',
            "        --state-file|--state-file=*|--force)",
            '          exec "$PY_BIN" "$@"',
            "          ;;",
            "      esac",
            "    done",
            '    if [ "$rust_ok" -eq 1 ]; then',
            '      exec "$RUST_BIN" "$@"',
            "    fi",
            '    exec "$PY_BIN" "$@"',
            "    ;;",
            "  up)",
            '    for arg in "$@"; do',
            '      case "$arg" in',
            "        --activate|--workspace|--workspace=*|--preset|--preset=*|--policy|--policy=*|--mode|--mode=*|--bin-dir|--bin-dir=*|--state-file|--state-file=*|--profile|--profile=*|--no-profile|--force)",
            '          exec "$PY_BIN" "$@"',
            "          ;;",
            "      esac",
            "    done",
            '    if [ "$rust_ok" -eq 1 ]; then',
            '      exec "$RUST_BIN" "$@"',
            "    fi",
            '    exec "$PY_BIN" "$@"',
            "    ;;",
            "  *)",
            '    exec "$PY_BIN" "$@"',
            "    ;;",
            "esac",
            "",
        ]
    )


def _probe_json_hook_mentions_vesper(path: Path) -> Tuple[bool, bool, bool]:
    """Read-only structural check for outbound Vesper PreToolUse hook registration.

    Never falls back to full document (preventing false positives on `permissions` or `env`).
    Returns `(has_outbound_hook, has_python_guard_hook, unreadable_or_corrupt)`.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return False, False, False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > 262144:
        return False, False, True
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, False, True
    if not isinstance(doc, dict):
        return False, False, True
    if doc.get("enabled") is False:
        return False, False, False
    hooks_obj = doc.get("hooks")
    if not isinstance(hooks_obj, dict):
        return False, False, False
    outbound_slices = [
        hooks_obj[k]
        for k in ("PreToolUse", "preToolUse", "pre_tool_use", "beforeShellExecution")
        if k in hooks_obj
    ]
    if not outbound_slices:
        return False, False, False
    serialized = json.dumps(outbound_slices, ensure_ascii=True)
    has_py = "redline_guard.py" in serialized
    has_rs = (
        "vesper hook" in serialized
        or "vesper-rust hook" in serialized
        or "vesper' hook" in serialized
        or "vesper-rust' hook" in serialized
    )
    return (has_py or has_rs), has_py, False


def _plugin_dir_has_active_manifest(plugin_dir: Path) -> bool:
    try:
        if plugin_dir.is_symlink() or not plugin_dir.is_dir():
            return False
        has_entry = False
        for entry in os.scandir(plugin_dir):
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            if entry.name.endswith((".json", ".py", ".toml")):
                has_entry = True
                if entry.name in ("plugin.json", "manifest.json", "hooks.json") and entry.stat(follow_symlinks=False).st_size <= 131072:
                    doc = json.loads(Path(entry.path).read_text(encoding="utf-8"))
                    if isinstance(doc, dict) and doc.get("enabled") is False:
                        return False
        return has_entry
    except (OSError, ValueError):
        return False


def probe_host_takeover_scope(
    *,
    cwd: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Empirically probe per-host outbound_guard & inbound_folding coverage without overclaiming."""
    eff_env = os.environ if env is None else env
    probe_home_raw = (
        eff_env.get("VESPER_DOCTOR_PROBE_HOME", "").strip()
        or eff_env.get("VESPER_UP_HOOK_PROBE_HOME", "").strip()
    )
    home = Path(probe_home_raw).expanduser() if probe_home_raw else _home_dir(eff_env)
    ws = Path(cwd).expanduser() if cwd is not None else Path.cwd()

    fold_heavy = False
    pol_p = ws / ".vesper" / "protected_paths.json"
    try:
        if pol_p.is_file() and not pol_p.is_symlink() and pol_p.stat().st_size <= 131072:
            pdoc = json.loads(pol_p.read_text(encoding="utf-8"))
            if isinstance(pdoc, dict) and pdoc.get("fold_heavy_commands") is True:
                fold_heavy = True
    except (OSError, ValueError):
        pass

    def _scan_candidates(paths: Sequence[Path]) -> Tuple[bool, bool, bool, List[str]]:
        active = False
        py_hook = False
        unreadable = False
        found: List[str] = []
        seen: set[str] = set()
        for p in paths:
            key = str(p)
            if key in seen:
                continue
            seen.add(key)
            hit, has_py, bad = _probe_json_hook_mentions_vesper(p)
            if bad:
                unreadable = True
            elif hit:
                active = True
                if has_py:
                    py_hook = True
                found.append(_scrub_personal_path(str(p)))
        return active, py_hook, unreadable, found

    cc_act, cc_py, cc_bad, cc_cfg = _scan_candidates([
        ws / ".claude" / "settings.json",
        ws / ".claude" / "settings.local.json",
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
    ])
    cc_out = "active" if cc_act else ("unknown" if cc_bad else "not_installed")
    if cc_bad and not cc_act:
        cc_in = "unknown"
        cc_note = "Claude Code settings file unreadable or malformed; takeover scope unknown."
    elif cc_py and fold_heavy:
        cc_in = "active"
        cc_note = "Python PreToolUse heavy-command rewrite to vesper exec enabled; non-allowlisted tools fold via explicit vesper exec."
    else:
        cc_in = "explicit_exec_only"
        cc_note = "Inbound output folding runs only when commands are explicitly invoked through 'vesper exec -- <cmd>'."

    cu_act, _cu_py, cu_bad, cu_cfg = _scan_candidates([
        ws / ".cursor" / "hooks.json",
        home / ".cursor" / "hooks.json",
    ])
    cu_out = "active" if cu_act else ("unknown" if cu_bad else "not_installed")

    cx_act, _cx_py, cx_bad, cx_cfg = _scan_candidates([
        ws / ".codex" / "hooks.json",
        home / ".codex" / "hooks.json",
    ])
    codex_dir_exists = (home / ".codex").is_dir() or (ws / ".codex").is_dir()
    if cx_act:
        cx_out = "active"
        cx_note = "Outbound hook config detected; Codex internal tool-return replacement cannot be proven locally."
    elif cx_bad or codex_dir_exists:
        cx_out = "unknown"
        cx_note = "Codex directory present or unreadable, and Codex exposes no standard verifiable PreToolUse/inbound replacement manifest."
    else:
        cx_out = "not_installed"
        cx_note = "No Codex installation or hook config detected; inbound replacement unproven."

    ag_act, _ag_py, ag_bad, ag_cfg = _scan_candidates([
        ws / ".antigravity" / "hooks.json",
        home / ".gemini" / "antigravity" / "hooks.json",
        home / ".gemini" / "hooks.json",
    ])
    ag_plugin_dir = home / ".gemini" / "config" / "plugins" / "vesper-redline-guard"
    if _plugin_dir_has_active_manifest(ag_plugin_dir):
        ag_act = True
        ag_cfg.append(_scrub_personal_path(str(ag_plugin_dir)))
    ag_out = "active" if ag_act else ("unknown" if ag_bad else "not_installed")

    return {
        "claude_code": {
            "outbound_guard": cc_out,
            "inbound_folding": cc_in,
            "detected_configs": cc_cfg,
            "note": cc_note,
        },
        "cursor": {
            "outbound_guard": cu_out,
            "inbound_folding": "unknown",
            "detected_configs": cu_cfg,
            "note": "Cursor internal tool-return replacement cannot be proven from local config; use explicit 'vesper exec -- <cmd>'.",
        },
        "codex": {
            "outbound_guard": cx_out,
            "inbound_folding": "unknown",
            "detected_configs": cx_cfg,
            "note": cx_note,
        },
        "antigravity": {
            "outbound_guard": ag_out,
            "inbound_folding": "unknown",
            "detected_configs": ag_cfg,
            "note": "Antigravity internal tool-return replacement cannot be proven from local config; use explicit 'vesper exec -- <cmd>'.",
        },
    }


def _atomic_write_bytes(dest_path: Path, data: bytes, *, mode: int = 0o600) -> None:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_path.name}.vesper_tmp_", dir=str(dest_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _find_managed_block_span(text: str) -> Tuple[Optional[Tuple[int, int]], Optional[str]]:
    """Locate exact character span `(start_idx, end_idx)` of the paired sentinel block.

    Returns `(None, None)` when neither marker is present, or `(None, error)` when markers
    are unpaired, inverted, or duplicated.
    """
    starts: List[int] = []
    pos = 0
    while True:
        idx = text.find(PROFILE_MARKER_START, pos)
        if idx < 0:
            break
        starts.append(idx)
        pos = idx + len(PROFILE_MARKER_START)

    ends: List[int] = []
    pos = 0
    while True:
        idx = text.find(PROFILE_MARKER_END, pos)
        if idx < 0:
            break
        ends.append(idx)
        pos = idx + len(PROFILE_MARKER_END)

    if not starts and not ends:
        return None, None
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        return None, "Shell profile contains unpaired, inverted, or duplicated vesper-activate markers."
    return (starts[0], ends[0] + len(PROFILE_MARKER_END)), None


def _apply_profile_block(
    original_bytes: Optional[bytes],
    block_text: str,
) -> Tuple[bytes, Dict[str, Any]]:
    """Idempotently insert or replace the single managed sentinel block in profile bytes."""
    block_sha = _bytes_sha256(block_text.encode("utf-8"))
    if original_bytes is None:
        new_text = block_text + "\n"
        return new_text.encode("utf-8"), {
            "block_sha256": block_sha,
            "leading_newline_added": False,
            "trailing_newline_added": True,
        }

    orig_text = original_bytes.decode("utf-8")
    span, err = _find_managed_block_span(orig_text)
    if err is not None:
        raise ProfileConflictError(err)

    if span is not None:
        s_idx, e_idx = span
        new_text = orig_text[:s_idx] + block_text + orig_text[e_idx:]
        return new_text.encode("utf-8"), {
            "block_sha256": block_sha,
            "leading_newline_added": False,
            "trailing_newline_added": False,
        }

    leading_nl = bool(orig_text) and not orig_text.endswith("\n")
    prefix = orig_text + ("\n" if leading_nl else "")
    new_text = prefix + block_text + "\n"
    return new_text.encode("utf-8"), {
        "block_sha256": block_sha,
        "leading_newline_added": leading_nl,
        "trailing_newline_added": True,
    }


def _remove_profile_block(
    current_bytes: bytes,
    recorded_meta: Mapping[str, Any],
    *,
    force: bool = False,
    profile_path: Path,
) -> Tuple[bytes, bool]:
    """Verify hash and remove the managed sentinel block, preserving unmanaged bytes byte-for-byte."""
    text = current_bytes.decode("utf-8")
    span, err = _find_managed_block_span(text)
    if err is not None:
        if not force:
            raise ProfileConflictError(f"{profile_path}: {err}")
        return current_bytes, False
    if span is None:
        return current_bytes, False

    s_idx, e_idx = span
    actual_block = text[s_idx:e_idx]
    actual_sha = _bytes_sha256(actual_block.encode("utf-8"))
    expected_sha = str(recorded_meta.get("block_sha256", ""))
    if expected_sha and actual_sha != expected_sha and not force:
        raise ProfileConflictError(
            f"Refusing to remove user-modified vesper-activate block in {profile_path} "
            f"(expected sha256={expected_sha[:12]}, actual={actual_sha[:12]}); pass --force to override."
        )

    before = text[:s_idx]
    after = text[e_idx:]
    if after.startswith("\n"):
        after = after[1:]
    if recorded_meta.get("leading_newline_added") and before.endswith("\n") and not after:
        before = before[:-1]

    return (before + after).encode("utf-8"), True


def run_live_probe(
    *,
    bin_dir: Path,
    guard_path: Path,
    python_bin: str,
    mode: str,
    policy_path: Optional[str],
    commands: Sequence[str],
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Run a non-destructive subprocess live probe verifying guard deny/allow and shim exit 126."""
    base_env = dict(os.environ if env is None else env)
    old_path = base_env.get("PATH", "/usr/bin:/bin")
    probe_env = dict(base_env)
    probe_env["PATH"] = f"{bin_dir}:{old_path}"
    probe_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if policy_path:
        probe_env["VESPER_PROTECTED_PATHS_FILE"] = policy_path
    else:
        probe_env.pop("VESPER_PROTECTED_PATHS_FILE", None)

    def _call_guard(payload: Dict[str, Any]) -> Tuple[int, Optional[Dict[str, Any]], str]:
        proc = subprocess.run(
            [python_bin, "-B", "-S", str(guard_path), "--protocol", "generic", "--mode", mode],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            env=probe_env,
            timeout=10,
            check=False,
        )
        parsed = None
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                parsed = json.loads(proc.stdout)
            except json.JSONDecodeError:
                parsed = None
        return proc.returncode, parsed, proc.stderr.strip()

    with tempfile.TemporaryDirectory(prefix="vesper_live_probe_") as tmp:
        tmp_path = Path(tmp).resolve()
        sentinel = tmp_path / "probe_sentinel.txt"
        sentinel.write_text("vesper-live-probe-do-not-delete\n", encoding="utf-8")

        # 1. Synthetic dangerous payload -> deny
        rc_d, out_d, err_d = _call_guard(
            {
                "protocol": "generic",
                "schema_version": "1.0",
                "event": "PreToolUse",
                "tool": "shell",
                "tool_input": {"command": f"rm -rf {shlex.quote(str(sentinel))}"},
                "cwd": str(tmp_path),
            }
        )
        guard_deny_ok = rc_d == 0 and isinstance(out_d, dict) and out_d.get("decision") == "deny"

        # 2. Benign read payload -> allow
        rc_a, out_a, err_a = _call_guard(
            {
                "protocol": "generic",
                "schema_version": "1.0",
                "event": "PreToolUse",
                "tool": "read",
                "tool_input": {"path": str(sentinel)},
                "cwd": str(tmp_path),
            }
        )
        guard_allow_ok = rc_a == 0 and isinstance(out_a, dict) and out_a.get("decision") == "allow"

        # 3. Generated shim returns exit 126 on synthetic blocked invocation without deleting sentinel
        probe_cmd = "rm" if "rm" in commands else commands[0]
        shim_path = bin_dir / probe_cmd
        if probe_cmd == "rm":
            shim_argv = [str(shim_path), "-rf", str(sentinel)]
        else:
            shim_argv = [str(shim_path), "~/.ssh/id_rsa"]

        proc_s = subprocess.run(
            shim_argv,
            cwd=str(tmp_path),
            env=probe_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        sentinel_intact = sentinel.is_file() and sentinel.read_text(encoding="utf-8") == "vesper-live-probe-do-not-delete\n"
        shim_block_ok = proc_s.returncode == 126 and sentinel_intact

    ok = bool(guard_deny_ok and guard_allow_ok and shim_block_ok)
    detail = "ok"
    if not ok:
        parts = []
        if not guard_deny_ok:
            parts.append(f"guard_deny failed (rc={rc_d}, out={out_d}, err={err_d})")
        if not guard_allow_ok:
            parts.append(f"guard_allow failed (rc={rc_a}, out={out_a}, err={err_a})")
        if not shim_block_ok:
            parts.append(f"shim_block failed (cmd={probe_cmd}, rc={proc_s.returncode}, sentinel_intact={sentinel_intact})")
        detail = "; ".join(parts)

    return {
        "ok": ok,
        "guard_deny_ok": guard_deny_ok,
        "guard_allow_ok": guard_allow_ok,
        "shim_block_ok": shim_block_ok,
        "shim_command": probe_cmd,
        "detail": detail,
    }


def activate(
    *,
    policy_path: Optional[Union[str, Path]] = None,
    commands: Optional[Sequence[str]] = None,
    preset: Optional[str] = None,
    rule_ledger_path: Optional[Union[str, Path]] = None,
    mode: str = "auto",
    bin_dir: Optional[Union[str, Path]] = None,
    state_file: Optional[Union[str, Path]] = None,
    profile_path: Optional[Union[str, Path]] = None,
    no_profile: bool = False,
    persist_hint: bool = False,
    print_env: bool = False,
    dry_run: bool = False,
    force: bool = False,
    guard_path: Optional[Union[str, Path]] = None,
    python_bin: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
    commit_callback: Optional[Callable[[Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Transactionally activate VesperOS shims, shell profile block, defense manifest, live probe, and 0600 state file."""
    eff_env = os.environ if env is None else env
    sg_mod = _load_sibling("vesper_shim_generator", "shim_generator.py")
    pol_mod = _load_sibling("vesper_redline_policy", "_redline_policy.py")

    if mode not in sg_mod.VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}; expected one of {sorted(sg_mod.VALID_MODES)}")

    if preset is not None:
        validated_cmds = sg_mod.resolve_shim_commands(commands, preset=preset)
    elif commands:
        validated_cmds = sg_mod.resolve_shim_commands(commands)
    else:
        validated_cmds = list(DEFAULT_ACTIVATION_COMMANDS)

    eff_guard = (
        Path(guard_path).expanduser().resolve()
        if guard_path is not None
        else (Path(__file__).resolve().parent / "redline_guard.py").resolve()
    )
    if not eff_guard.is_file():
        raise FileNotFoundError(f"redline_guard.py not found at {eff_guard}")

    eff_python = str(Path(python_bin or sys.executable).expanduser().resolve())
    eff_bin_dir = (
        Path(bin_dir).expanduser().resolve()
        if bin_dir is not None
        else default_bin_dir(eff_env).resolve()
    )
    eff_state_file = (
        Path(state_file).expanduser().absolute()
        if state_file is not None
        else default_state_file(eff_env).absolute()
    )
    default_xdg_state = default_xdg_state_file(eff_env).absolute()
    is_non_default_state = not _same_path(eff_state_file, default_xdg_state)
    propagated_state_file: Optional[Path] = eff_state_file if is_non_default_state else None
    ptr_file = default_pointer_file(eff_env).absolute()
    manifest_file = (eff_state_file.parent / "defense_manifest.json").absolute()

    eff_profile: Optional[Path] = None
    if not no_profile:
        eff_profile = (
            Path(profile_path).expanduser().absolute()
            if profile_path is not None
            else detect_shell_profile(eff_env).absolute()
        )

    # Step 1: Validate policy before ANY write
    resolved_policy: Optional[str] = None
    policy_sha256: Optional[str] = None
    resolved_ledger: Optional[str] = None
    if policy_path is not None:
        val_res = pol_mod.validate_policy_file(policy_path, cwd=str(cwd) if cwd is not None else None)
        if not val_res.get("ok"):
            example_json = json.dumps(val_res["minimal_valid_example"], ensure_ascii=False)
            raise PolicyValidationError(
                f"{val_res['error']} Minimal valid policy example: {example_json}",
                details=val_res,
            )
        resolved_policy = str(Path(val_res["path"]).resolve())
        policy_sha256 = str(val_res["sha256"])
        pol_rlp = val_res.get("policy", {}).get("rule_ledger_path")
        if isinstance(pol_rlp, str) and pol_rlp.strip() and rule_ledger_path is None:
            cand_rl = Path(pol_rlp.strip()).expanduser()
            if not cand_rl.is_absolute():
                base_c = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()
                cand_rl = base_c / cand_rl
            resolved_ledger = str(cand_rl.absolute())

    if rule_ledger_path is not None and str(rule_ledger_path).strip():
        cand_rl = Path(str(rule_ledger_path).strip()).expanduser()
        if not cand_rl.is_absolute() and cwd is not None:
            cand_rl = Path(cwd).expanduser().resolve() / cand_rl
        resolved_ledger = str(cand_rl.absolute())
    elif resolved_ledger is None and eff_env.get("VESPER_RULE_LEDGER_PATH", "").strip():
        resolved_ledger = str(Path(eff_env["VESPER_RULE_LEDGER_PATH"].strip()).expanduser().absolute())

    env_export = render_env_export(
        eff_bin_dir,
        policy_path=resolved_policy,
        state_file=propagated_state_file,
    )
    persist_hint_obj = (
        render_persist_hint(
            bin_dir=eff_bin_dir,
            commands=validated_cmds,
            mode=mode,
            policy_path=resolved_policy,
            state_file=propagated_state_file,
        )
        if persist_hint
        else None
    )
    hooks_detected = detect_native_hooks(env=eff_env, cwd=cwd)

    if dry_run:
        preview = sg_mod.generate_shims(
            validated_cmds,
            guard_path=eff_guard,
            python_bin=eff_python,
            mode=mode,
            policy_path=resolved_policy,
            defense_manifest_path=manifest_file,
            rule_ledger_path=resolved_ledger,
            output_dir=eff_bin_dir,
            dry_run=True,
            force=force,
        )
        return {
            "ok": True,
            "dry_run": True,
            "schema_version": ACTIVATION_SCHEMA_VERSION,
            "version": VESPER_VERSION,
            "bin_dir": str(eff_bin_dir),
            "state_file": str(eff_state_file),
            "defense_manifest_path": str(manifest_file),
            "pointer_file": str(ptr_file) if is_non_default_state else None,
            "mode": mode,
            "policy_path": resolved_policy,
            "policy_sha256": policy_sha256,
            "rule_ledger_path": resolved_ledger,
            "commands": validated_cmds,
            "shims": {
                item["command"]: {
                    "path": item["path"],
                    "sha256": _bytes_sha256(item["content"].encode("utf-8")),
                }
                for item in preview["shims"]
            },
            "profile_target": str(eff_profile) if eff_profile is not None else None,
            "hooks_detected": hooks_detected,
            "env_export": env_export,
            "print_env": print_env,
            "persist_hint": persist_hint_obj,
            "boundary_note": BOUNDARY_NOTE,
        }

    # Refuse symlink targets for profile, state file, & pointer file before writing anything.
    if eff_profile is not None and eff_profile.is_symlink():
        raise ValueError(f"Refusing to modify symlink shell profile: {eff_profile}")
    if eff_state_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink state file: {eff_state_file}")
    if ptr_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink pointer file: {ptr_file}")
    if manifest_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink defense manifest file: {manifest_file}")

    created_dirs: List[Path] = []
    for target in (
        eff_bin_dir,
        eff_profile.parent if eff_profile else None,
        eff_state_file.parent,
        ptr_file.parent if is_non_default_state else None,
    ):
        if target is None:
            continue
        missing = []
        while not target.exists() and not target.is_symlink():
            missing.append(target)
            target = target.parent
        for directory in reversed(missing):
            if directory not in created_dirs:
                created_dirs.append(directory)

    rollback_stack: List[Callable[[], None]] = []

    def _run_rollback() -> None:
        for fn in reversed(rollback_stack):
            try:
                fn()
            except Exception:
                pass
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass

    try:
        # Step 2: Snapshot & atomically install shims into bin_dir
        shim_backups: Dict[Path, Optional[Tuple[str, Any]]] = {}
        for cmd in validated_cmds:
            p = eff_bin_dir / cmd
            if p.is_symlink():
                shim_backups[p] = ("symlink", os.readlink(p))
            elif p.is_file():
                shim_backups[p] = ("file", (p.read_bytes(), stat.S_IMODE(os.lstat(p).st_mode)))
            elif p.exists():
                # The generator refuses existing directories and other non-regular entries.
                shim_backups[p] = ("untouched", None)
            else:
                shim_backups[p] = None

        def _rollback_shims() -> None:
            for p, backup in shim_backups.items():
                try:
                    if backup is None:
                        p.unlink(missing_ok=True)
                        continue
                    kind, payload_val = backup
                    if kind == "symlink":
                        if p.is_symlink() and os.readlink(p) == payload_val:
                            continue
                        p.unlink(missing_ok=True)
                        p.symlink_to(payload_val)
                    elif kind == "file":
                        orig_bytes, orig_mode = payload_val
                        if not (not p.is_symlink() and p.is_file()
                                and stat.S_IMODE(p.lstat().st_mode) == orig_mode
                                and p.read_bytes() == orig_bytes):
                            _atomic_write_bytes(p, orig_bytes, mode=orig_mode)
                except OSError:
                    # Preserve the original activation error and try the remaining shims.
                    continue

        rollback_stack.append(_rollback_shims)
        sg_mod.generate_shims(
            validated_cmds,
            guard_path=eff_guard,
            python_bin=eff_python,
            mode=mode,
            policy_path=resolved_policy,
            defense_manifest_path=manifest_file,
            rule_ledger_path=resolved_ledger,
            output_dir=eff_bin_dir,
            dry_run=False,
            force=force,
        )
        shims_record: Dict[str, Dict[str, str]] = {}
        for cmd in validated_cmds:
            sp = eff_bin_dir / cmd
            shims_record[cmd] = {
                "path": str(sp),
                "sha256": _file_sha256(sp),
            }

        # Step 3: Atomically update shell profile with paired idempotent markers
        profile_files_record: Dict[str, Dict[str, Any]] = {}
        if eff_profile is not None:
            prof_existed = eff_profile.exists()
            prof_orig_bytes = eff_profile.read_bytes() if prof_existed else None
            prof_orig_mode = stat.S_IMODE(os.lstat(eff_profile).st_mode) if prof_existed else 0o644

            # Preserve leading/trailing newline metadata if re-activating an already-activated profile
            prior_meta: Optional[Dict[str, Any]] = None
            if eff_state_file.is_file() and not eff_state_file.is_symlink():
                try:
                    prior_state = json.loads(eff_state_file.read_text(encoding="utf-8"))
                    if isinstance(prior_state, dict):
                        pf_map = prior_state.get("profile_files")
                        if isinstance(pf_map, dict) and str(eff_profile) in pf_map:
                            prior_meta = pf_map[str(eff_profile)]
                except (OSError, json.JSONDecodeError):
                    prior_meta = None

            block_text = render_profile_block(
                eff_bin_dir,
                policy_path=resolved_policy,
                state_file=propagated_state_file,
            )
            new_prof_bytes, prof_meta = _apply_profile_block(prof_orig_bytes, block_text)
            if prior_meta is not None and prof_orig_bytes is not None:
                if PROFILE_MARKER_START in prof_orig_bytes.decode("utf-8"):
                    prof_meta["leading_newline_added"] = bool(prior_meta.get("leading_newline_added", False))
                    prof_meta["trailing_newline_added"] = bool(prior_meta.get("trailing_newline_added", True))

            prof_meta["created_profile"] = not prof_existed or bool(
                prior_meta and prior_meta.get("created_profile")
            )

            def _rollback_profile(
                p_target: Path = eff_profile,
                existed: bool = prof_existed,
                orig_b: Optional[bytes] = prof_orig_bytes,
                orig_m: int = prof_orig_mode,
            ) -> None:
                if not existed or orig_b is None:
                    try:
                        p_target.unlink(missing_ok=True)
                    except OSError:
                        pass
                else:
                    _atomic_write_bytes(p_target, orig_b, mode=orig_m)

            rollback_stack.append(_rollback_profile)
            _atomic_write_bytes(eff_profile, new_prof_bytes, mode=prof_orig_mode)
            profile_files_record[str(eff_profile)] = prof_meta

        # Step 4: Atomically write 0600 activation.json, pointer, and defense_manifest.json (LIFO rollback on failure)
        state_existed = eff_state_file.exists()
        state_orig_bytes = eff_state_file.read_bytes() if state_existed else None
        state_orig_mode = stat.S_IMODE(os.lstat(eff_state_file).st_mode) if state_existed else 0o600

        def _rollback_state() -> None:
            if not state_existed or state_orig_bytes is None:
                try:
                    eff_state_file.unlink(missing_ok=True)
                except OSError:
                    pass
            else:
                _atomic_write_bytes(eff_state_file, state_orig_bytes, mode=state_orig_mode)

        rollback_stack.append(_rollback_state)

        state_doc: Dict[str, Any] = {
            "schema_version": ACTIVATION_SCHEMA_VERSION,
            "version": VESPER_VERSION,
            "bin_dir": str(eff_bin_dir),
            "mode": mode,
            "policy_path": resolved_policy,
            "policy_sha256": policy_sha256,
            "defense_manifest_path": str(manifest_file),
            "rule_ledger_path": resolved_ledger,
            "shims": shims_record,
            "profile_files": profile_files_record,
            "hooks_detected": hooks_detected,
            "probe_ok": True,
            "activated_at": _utc_now_iso(),
        }
        _atomic_write_bytes(
            eff_state_file,
            (json.dumps(state_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )

        # Step 4b: Atomically write 0600 activation.pointer.json when using non-default state_file
        # (or remove stale pointer when re-activating to the default state_file).
        ptr_existed = ptr_file.exists()
        ptr_orig_bytes = ptr_file.read_bytes() if ptr_existed else None
        ptr_orig_mode = stat.S_IMODE(os.lstat(ptr_file).st_mode) if ptr_existed else 0o600

        def _rollback_pointer() -> None:
            if not ptr_existed or ptr_orig_bytes is None:
                try:
                    ptr_file.unlink(missing_ok=True)
                except OSError:
                    pass
            else:
                _atomic_write_bytes(ptr_file, ptr_orig_bytes, mode=ptr_orig_mode)

        if is_non_default_state:
            rollback_stack.append(_rollback_pointer)
            ptr_doc = {
                "schema_version": POINTER_SCHEMA_VERSION,
                "redirect": str(eff_state_file),
            }
            _atomic_write_bytes(
                ptr_file,
                (json.dumps(ptr_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                mode=0o600,
            )
        elif ptr_existed:
            rollback_stack.append(_rollback_pointer)
            ptr_file.unlink(missing_ok=True)

        # Step 4c: Atomically write 0600 defense_manifest.json covering static defense artifacts
        man_existed = manifest_file.exists()
        man_orig_bytes = manifest_file.read_bytes() if man_existed else None
        man_orig_mode = stat.S_IMODE(os.lstat(manifest_file).st_mode) if man_existed else 0o600

        def _rollback_manifest() -> None:
            if not man_existed or man_orig_bytes is None:
                try:
                    manifest_file.unlink(missing_ok=True)
                except OSError:
                    pass
            else:
                _atomic_write_bytes(manifest_file, man_orig_bytes, mode=man_orig_mode)

        rollback_stack.append(_rollback_manifest)
        manifest_targets: List[Path] = [eff_state_file]
        if is_non_default_state and ptr_file.is_file():
            manifest_targets.append(ptr_file)
        if resolved_policy:
            manifest_targets.append(Path(resolved_policy))
        if resolved_ledger and Path(resolved_ledger).is_file():
            manifest_targets.append(Path(resolved_ledger))
        for cmd in validated_cmds:
            manifest_targets.append(eff_bin_dir / cmd)

        manifest_doc = build_defense_manifest(manifest_targets)
        _atomic_write_bytes(
            manifest_file,
            (json.dumps(manifest_doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            mode=0o600,
        )

        # Step 5: Non-destructive live subprocess probe (also exercises pinned policy SHA + defense manifest)
        probe_res = run_live_probe(
            bin_dir=eff_bin_dir,
            guard_path=eff_guard,
            python_bin=eff_python,
            mode=mode,
            policy_path=resolved_policy,
            commands=validated_cmds,
            env=eff_env,
        )
        if not probe_res["ok"]:
            raise RuntimeError(f"Activation live probe failed: {probe_res['detail']}")
        if commit_callback is not None:
            commit_callback({**state_doc, "state_file": str(eff_state_file)})
    except Exception:
        _run_rollback()
        raise

    return {
        "ok": True,
        "dry_run": False,
        "state_file": str(eff_state_file),
        "pointer_file": str(ptr_file) if is_non_default_state else None,
        **state_doc,
        "live_probe": probe_res,
        "env_export": env_export,
        "print_env": print_env,
        "persist_hint": persist_hint_obj,
        "boundary_note": BOUNDARY_NOTE,
    }


def _is_recorded_shim(path: Path, record: Mapping[str, Any], shim_module: ModuleType) -> bool:
    digest = record.get("sha256")
    if not digest or not shim_module._is_vesper_managed_shim(path):
        return False
    try:
        return _file_sha256(path) == digest
    except OSError:
        return False


def deactivate(
    *,
    state_file: Optional[Union[str, Path]] = None,
    force: bool = False,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Idempotently remove VesperOS-managed shims, verified profile sentinel blocks, pointer, and state file."""
    eff_env = os.environ if env is None else env
    sg_mod = _load_sibling("vesper_shim_generator", "shim_generator.py")
    eff_state_file, state_source, _ = resolve_state_file(state_file=state_file, env=eff_env)
    ptr_file = default_pointer_file(eff_env).absolute()

    should_remove_pointer = False
    if ptr_file.exists() and not ptr_file.is_symlink():
        ptr_target, _ptr_err = _read_pointer_file(ptr_file)
        if state_source == "pointer" or (ptr_target is not None and _same_path(ptr_target, eff_state_file)):
            should_remove_pointer = True

    if not eff_state_file.exists() and not eff_state_file.is_symlink():
        if should_remove_pointer and not dry_run:
            ptr_file.unlink(missing_ok=True)
        return {
            "ok": True,
            "dry_run": dry_run,
            "already_inactive": True,
            "state_file": str(eff_state_file),
            "state_source": state_source,
            "removed_shims": [],
            "skipped_shims": [],
            "updated_profiles": [],
            "state_removed": False,
            "pointer_removed": should_remove_pointer,
        }

    if eff_state_file.is_symlink() or not eff_state_file.is_file():
        raise ValueError(f"Activation state file must be a regular non-symlink file: {eff_state_file}")

    state_doc = json.loads(eff_state_file.read_text(encoding="utf-8"))
    if not isinstance(state_doc, dict):
        raise ValueError(f"Activation state file root must be a JSON object: {eff_state_file}")

    # Pre-flight profile block verification before mutating anything on disk.
    profile_updates: List[Tuple[Path, Optional[bytes], int]] = []
    profile_files = state_doc.get("profile_files") or {}
    if isinstance(profile_files, dict):
        for raw_prof, meta in profile_files.items():
            p_path = Path(str(raw_prof))
            if not p_path.exists():
                continue
            if p_path.is_symlink() or not p_path.is_file():
                if not force:
                    raise ProfileConflictError(f"Refusing to modify non-regular profile path: {p_path}")
                continue
            cur_bytes = p_path.read_bytes()
            cur_mode = stat.S_IMODE(os.lstat(p_path).st_mode)
            new_bytes, changed = _remove_profile_block(
                cur_bytes,
                meta if isinstance(meta, Mapping) else {},
                force=force,
                profile_path=p_path,
            )
            if changed:
                remove = not new_bytes and isinstance(meta, Mapping) and meta.get("created_profile")
                profile_updates.append((p_path, None if remove else new_bytes, cur_mode))

    # Identify VesperOS-managed shims to remove (never delete unmanaged binaries).
    shims_to_remove: List[Path] = []
    skipped_shims: List[str] = []
    shims_map = state_doc.get("shims") or {}
    if isinstance(shims_map, dict):
        for _cmd, info in shims_map.items():
            if not isinstance(info, Mapping) or not isinstance(info.get("path"), str):
                continue
            sp = Path(info["path"])
            if not sp.exists() and not sp.is_symlink():
                continue
            if _is_recorded_shim(sp, info, sg_mod) or (force and sg_mod._is_vesper_managed_shim(sp)):
                shims_to_remove.append(sp)
            else:
                skipped_shims.append(str(sp))

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "already_inactive": False,
            "state_file": str(eff_state_file),
            "state_source": state_source,
            "removed_shims": [str(p) for p in shims_to_remove],
            "skipped_shims": skipped_shims,
            "updated_profiles": [str(p) for p, _, _ in profile_updates],
            "state_removed": True,
            "pointer_removed": should_remove_pointer,
        }

    for p_path, new_bytes, cur_mode in profile_updates:
        if new_bytes is None:
            p_path.unlink()
        else:
            _atomic_write_bytes(p_path, new_bytes, mode=cur_mode)

    for sp in shims_to_remove:
        sp.unlink(missing_ok=True)

    eff_state_file.unlink(missing_ok=True)
    if should_remove_pointer:
        ptr_file.unlink(missing_ok=True)
    man_path_raw = state_doc.get("defense_manifest_path")
    if isinstance(man_path_raw, str) and man_path_raw.strip():
        mp = Path(man_path_raw)
        if mp.is_file() and not mp.is_symlink():
            mp.unlink(missing_ok=True)

    return {
        "ok": True,
        "dry_run": False,
        "already_inactive": False,
        "state_file": str(eff_state_file),
        "state_source": state_source,
        "removed_shims": [str(p) for p in shims_to_remove],
        "skipped_shims": skipped_shims,
        "updated_profiles": [str(p) for p, _, _ in profile_updates],
        "state_removed": True,
        "pointer_removed": should_remove_pointer,
    }


def inspect_activation_status(
    *,
    state_file: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Inspect real activation & coverage state for truthful `vesper doctor` reporting."""
    eff_env = os.environ if env is None else env
    sg_mod = _load_sibling("vesper_shim_generator", "shim_generator.py")
    pol_mod = _load_sibling("vesper_redline_policy", "_redline_policy.py")

    eff_state_file, state_source, pointer_conflict = resolve_state_file(
        state_file=state_file,
        env=eff_env,
    )
    hooks_detected = detect_native_hooks(env=eff_env, cwd=cwd)
    has_hooks = len(hooks_detected) > 0
    pointer_drift = pointer_conflict is not None
    harden_wal_exists = (default_state_dir(eff_env) / "harden_state.json").is_file()

    if not eff_state_file.exists() and not eff_state_file.is_symlink():
        protection_level = "L2_HOOKS" if has_hooks else "L0_INACTIVE"
        bn_items = build_itemized_boundary_note(
            has_hooks=has_hooks,
            has_active_shims=False,
            shims_commands=(),
            is_hardened=harden_wal_exists,
        )
        if pointer_drift:
            return {
                "state_file": str(eff_state_file),
                "state_source": state_source,
                "activation_status": "DRIFT",
                "protection_level": protection_level,
                "boundary_note": bn_items,
                "coverage": {
                    "shims_configured": 0,
                    "shims_active_in_path": 0,
                    "path_shadowed_commands": [],
                    "coverage_ratio": 0.0,
                    "hooks_detected": hooks_detected,
                    "policy_valid": None,
                    "policy_drift": False,
                    "shim_drift": False,
                    "pointer_drift": True,
                    "boundary_note": bn_items,
                    "boundary_summary": BOUNDARY_NOTE,
                },
                "warnings": [
                    f"WARN: activation state drift ({pointer_conflict}) \u2014 run 'vesper activate' to re-sync"
                ],
            }
        return {
            "state_file": str(eff_state_file),
            "state_source": state_source,
            "activation_status": "INACTIVE",
            "protection_level": protection_level,
            "boundary_note": bn_items,
            "coverage": {
                "shims_configured": 0,
                "shims_active_in_path": 0,
                "path_shadowed_commands": [],
                "coverage_ratio": 0.0,
                "hooks_detected": hooks_detected,
                "policy_valid": None,
                "policy_drift": False,
                "shim_drift": False,
                "pointer_drift": False,
                "boundary_note": bn_items,
                "boundary_summary": BOUNDARY_NOTE,
            },
            "warnings": [INACTIVE_WARNING],
        }

    # Pointer itself failed validation -> report DRIFT immediately
    if state_source == "pointer" and pointer_conflict is not None:
        bn_items = build_itemized_boundary_note(
            has_hooks=has_hooks,
            has_active_shims=False,
            shims_commands=(),
            is_hardened=harden_wal_exists,
        )
        return {
            "state_file": str(eff_state_file),
            "state_source": state_source,
            "activation_status": "DRIFT",
            "protection_level": "L2_HOOKS" if has_hooks else "L0_INACTIVE",
            "boundary_note": bn_items,
            "coverage": {
                "shims_configured": 0,
                "shims_active_in_path": 0,
                "path_shadowed_commands": [],
                "coverage_ratio": 0.0,
                "hooks_detected": hooks_detected,
                "policy_valid": False,
                "policy_drift": False,
                "shim_drift": False,
                "pointer_drift": True,
                "boundary_note": bn_items,
                "boundary_summary": BOUNDARY_NOTE,
            },
            "warnings": [
                f"WARN: activation pointer file is invalid ({pointer_conflict}) \u2014 run 'vesper activate'"
            ],
        }

    # State file exists: parse and verify integrity.
    try:
        if eff_state_file.is_symlink() or not eff_state_file.is_file():
            raise ValueError("State file must be a regular non-symlink file")
        state_doc = json.loads(eff_state_file.read_text(encoding="utf-8"))
        if not isinstance(state_doc, dict):
            raise ValueError("State file root must be a JSON object")
    except Exception as exc:
        err_warnings = [f"WARN: activation state file is invalid or unreadable ({exc}) \u2014 run 'vesper activate'"]
        if pointer_conflict:
            err_warnings.append(
                f"WARN: activation state drift ({pointer_conflict}) \u2014 run 'vesper activate' to re-sync"
            )
        bn_items = build_itemized_boundary_note(
            has_hooks=has_hooks,
            has_active_shims=False,
            shims_commands=(),
            is_hardened=harden_wal_exists,
        )
        return {
            "state_file": str(eff_state_file),
            "state_source": state_source,
            "activation_status": "DRIFT",
            "protection_level": "L2_HOOKS" if has_hooks else "L0_INACTIVE",
            "boundary_note": bn_items,
            "coverage": {
                "shims_configured": 0,
                "shims_active_in_path": 0,
                "path_shadowed_commands": [],
                "coverage_ratio": 0.0,
                "hooks_detected": hooks_detected,
                "policy_valid": False,
                "policy_drift": True,
                "shim_drift": True,
                "pointer_drift": pointer_drift,
                "boundary_note": bn_items,
                "boundary_summary": BOUNDARY_NOTE,
            },
            "warnings": err_warnings,
        }

    policy_path = state_doc.get("policy_path")
    recorded_policy_sha = state_doc.get("policy_sha256")
    policy_valid: Optional[bool] = None
    policy_drift = False
    if isinstance(policy_path, str) and policy_path.strip():
        val_res = pol_mod.validate_policy_file(policy_path)
        if not val_res.get("ok"):
            policy_valid = False
            policy_drift = True
        else:
            policy_valid = True
            if recorded_policy_sha and val_res.get("sha256") != recorded_policy_sha:
                policy_drift = True

    shims_map = state_doc.get("shims") if isinstance(state_doc.get("shims"), dict) else {}
    shims_configured = len(shims_map)
    shims_active_in_path = 0
    path_shadowed_commands: List[str] = []
    shim_drift = False
    env_path = eff_env.get("PATH", "")
    if cwd is not None:
        # Keep symlink components intact: the OS resolves relative PATH entries
        # against the requested working directory.
        env_path = os.pathsep.join(
            os.path.join(os.fspath(cwd), part) for part in env_path.split(os.pathsep)
        )

    for cmd, info in shims_map.items():
        if not isinstance(info, Mapping) or not isinstance(info.get("path"), str):
            shim_drift = True
            path_shadowed_commands.append(str(cmd))
            continue
        sp = Path(info["path"])
        try:
            cur_mode = stat.S_IMODE(sp.lstat().st_mode)
            valid_shim_modes = (sg_mod.SHIM_FILE_MODE, sg_mod.SHIM_FILE_MODE & ~0o222)
            if not _is_recorded_shim(sp, info, sg_mod) or cur_mode not in valid_shim_modes:
                shim_drift = True
        except OSError:
            shim_drift = True

        resolved_in_path = shutil.which(str(cmd), path=env_path)
        if resolved_in_path is not None:
            try:
                if os.path.realpath(resolved_in_path) == os.path.realpath(str(sp)):
                    shims_active_in_path += 1
                else:
                    path_shadowed_commands.append(str(cmd))
            except OSError:
                path_shadowed_commands.append(str(cmd))
        else:
            path_shadowed_commands.append(str(cmd))

    coverage_ratio = round(shims_active_in_path / float(shims_configured), 4) if shims_configured > 0 else 0.0
    probe_ok = bool(state_doc.get("probe_ok", False))

    warnings: List[str] = []
    if policy_drift or shim_drift or pointer_drift or policy_valid is False or not probe_ok:
        activation_status = "DRIFT"
        drift_parts = []
        if policy_valid is False:
            drift_parts.append("policy invalid")
        elif policy_drift:
            drift_parts.append("policy modified on disk")
        if shim_drift:
            drift_parts.append("managed shim missing or modified on disk")
        if pointer_drift and pointer_conflict:
            drift_parts.append(pointer_conflict)
        if not probe_ok:
            drift_parts.append("live probe flag is false")
        warnings.append(
            f"WARN: activation drift detected ({', '.join(drift_parts)}) \u2014 run 'vesper activate' to re-sync"
        )
    elif shims_configured > 0 and shims_active_in_path == shims_configured:
        activation_status = "ACTIVE"
    elif shims_configured > 0:
        activation_status = "PARTIAL"
        warnings.append(
            "WARN: partial activation (PATH_SHADOWED) \u2014 shims not first in PATH for: "
            + ", ".join(path_shadowed_commands)
            + "; run 'eval \"$(vesper activate --print-env)\"'"
        )
    else:
        activation_status = "INACTIVE"
        warnings.append(INACTIVE_WARNING)

    has_active_shims = shims_active_in_path > 0 and not shim_drift and not policy_drift and not pointer_drift and policy_valid is not False
    if has_hooks and has_active_shims:
        protection_level = "L2_HOOKS_AND_SHIMS"
    elif has_hooks:
        protection_level = "L2_HOOKS"
    elif has_active_shims:
        protection_level = "L1_SHIMS_ONLY"
    else:
        protection_level = "L0_INACTIVE"

    bn_items = build_itemized_boundary_note(
        has_hooks=has_hooks,
        has_active_shims=has_active_shims,
        shims_commands=tuple(shims_map.keys()),
        is_hardened=harden_wal_exists,
    )

    return {
        "state_file": str(eff_state_file),
        "state_source": state_source,
        "activation_status": activation_status,
        "protection_level": protection_level,
        "boundary_note": bn_items,
        "coverage": {
            "shims_configured": shims_configured,
            "shims_active_in_path": shims_active_in_path,
            "path_shadowed_commands": path_shadowed_commands,
            "coverage_ratio": coverage_ratio,
            "hooks_detected": hooks_detected,
            "policy_valid": policy_valid,
            "policy_drift": policy_drift,
            "shim_drift": shim_drift,
            "pointer_drift": pointer_drift,
            "boundary_note": bn_items,
            "boundary_summary": BOUNDARY_NOTE,
        },
        "warnings": warnings,
    }


class LifecycleConfigError(ValueError):
    """Fail-closed exit-2 exception for host lifecycle validation and symlink refusal."""

    exit_code = 2


_LIFECYCLE_BACKUP_SEQ = 0


def _normalize_preserving_symlinks_py(raw: Path) -> Path:
    abs_p = raw if raw.is_absolute() else (Path.cwd() / raw)
    out = Path("/")
    hit_symlink = False
    for part in abs_p.parts[1:]:
        if hit_symlink:
            out = out / part
            continue
        if part in ("", "."):
            continue
        if part == "..":
            out = out.parent
            continue
        out = out / part
        if str(out) not in ("/", "/tmp", "/var"):
            try:
                if stat.S_ISLNK(os.lstat(out).st_mode):
                    hit_symlink = True
            except OSError:
                pass
    return out


def _ensure_no_symlink_components_lifecycle(path: Path, label: str) -> None:
    parts = path.parts
    acc = Path(parts[0])
    for idx, part in enumerate(parts[1:], 1):
        if part == "..":
            raise LifecycleConfigError(f"Refusing parent traversal in {label}: {path}")
        if part in ("", "."):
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
            raise LifecycleConfigError(f"Refusing symlinked {label} component '{acc}': {path}")


def _validate_lifecycle_directory(path: Path, label: str) -> None:
    _ensure_no_symlink_components_lifecycle(path, label)
    for candidate in (path, *path.parents):
        try:
            info = candidate.stat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise LifecycleConfigError(f"Invalid {label} '{candidate}': {exc}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise LifecycleConfigError(f"{label} path is not a directory: {candidate}")


def _resolve_lifecycle_home_py(
    explicit_home: Optional[Union[str, Path]],
    env: Mapping[str, str],
) -> Path:
    if explicit_home is not None:
        raw_str = str(explicit_home)
        if not raw_str.strip():
            raise LifecycleConfigError("--home requires a non-empty path.")
        raw = Path(raw_str)
    else:
        ov = env.get("VESPER_HOME_OVERRIDE", "").strip() or env.get("HOME", "").strip()
        if not ov:
            raise LifecycleConfigError("Unable to resolve target home directory (pass --home or set HOME).")
        raw = Path(ov)
    norm = _normalize_preserving_symlinks_py(raw)
    if str(norm) == "/":
        raise LifecycleConfigError("Refusing root '/' as target --home directory.")
    _validate_lifecycle_directory(norm, "--home")
    return norm


def _resolve_lifecycle_state_dir_py(
    home: Path,
    explicit_state_dir: Optional[Union[str, Path]],
    env: Mapping[str, str],
) -> Path:
    if explicit_state_dir is not None:
        raw = Path(explicit_state_dir)
    else:
        env_sd = env.get("VESPER_STATE_DIR", "").strip()
        raw = Path(env_sd) if env_sd else (home / ".vesper")
    norm = _normalize_preserving_symlinks_py(raw)
    if str(norm) == "/":
        raise LifecycleConfigError("Refusing root '/' as target state directory.")
    _validate_lifecycle_directory(norm, "state directory")
    return norm


def _resolve_active_vesper_bin_py(
    explicit_bin: Optional[Union[str, Path]],
    env: Mapping[str, str],
) -> Path:
    if explicit_bin is not None:
        s = str(explicit_bin)
        if not s.strip() or "\x00" in s or "\n" in s or "\r" in s:
            raise LifecycleConfigError("--bin-path must be a valid single-line executable path.")
        bp = Path(s)
        return bp if bp.is_absolute() else (Path.cwd() / bp)
    arg0 = Path(sys.argv[0]) if sys.argv else Path("")
    if arg0.name in ("vesper", "vesper-rust"):
        cand = arg0 if arg0.is_absolute() else (Path.cwd() / arg0)
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return cand
    for key in ("VESPER_RUST_BIN", "VESPER_PREBUILT_RUST_BIN"):
        val = env.get(key, "").strip()
        if val and val.lower() not in ("0", "none", "disable", "disabled"):
            cp = Path(val)
            if cp.is_file() and os.access(str(cp), os.X_OK):
                return cp if cp.is_absolute() else (Path.cwd() / cp)
    which_v = shutil.which("vesper", path=env.get("PATH"))
    if which_v:
        return Path(which_v)
    return (Path(__file__).resolve().parents[1] / "vesper.py").resolve()


def _format_hook_command_py(bin_path: Path, host: str) -> str:
    raw = str(bin_path)
    safe = bool(raw) and all(
        ch.isalnum() or ch in "_./:@+-" for ch in raw
    )
    if safe:
        return f"{raw} hook {host}"
    quoted = "'" + raw.replace("'", "'\"'\"'") + "'"
    return f"{quoted} hook {host}"


def is_vesper_hook_command(cmd: str) -> bool:
    if "redline_guard.py" in cmd:
        return True
    toks = cmd.replace("'", " ").replace('"', " ").split()
    for idx in range(len(toks) - 1):
        base = os.path.basename(toks[idx])
        if base in ("vesper", "vesper-rust", "vesper.py") and toks[idx + 1] == "hook":
            return True
    return False


def _parse_host_selection_py(raw: str) -> str:
    val = str(raw).strip().lower()
    if val in ("claude", "claude-code"):
        return "claude"
    if val == "cursor":
        return "cursor"
    if val == "all":
        return "all"
    raise LifecycleConfigError(
        f"Invalid --host value '{raw}': expected 'claude', 'cursor', or 'all'."
    )


def _preflight_host_config_py(home: Path, dot_dir: str, file_name: str) -> Dict[str, Any]:
    parent_dir = home / dot_dir
    config_path = parent_dir / file_name
    try:
        pst = os.lstat(parent_dir)
    except OSError:
        pst = None
    if pst is not None:
        if stat.S_ISLNK(pst.st_mode):
            raise LifecycleConfigError(f"Refusing symlinked host config directory: {parent_dir}")
        if not stat.S_ISDIR(pst.st_mode):
            raise LifecycleConfigError(f"Host config parent path exists and is not a directory: {parent_dir}")
    _ensure_no_symlink_components_lifecycle(parent_dir, "host config directory")

    try:
        cst = os.lstat(config_path)
    except FileNotFoundError:
        return {
            "parent_dir": parent_dir,
            "config_path": config_path,
            "existed_before": False,
            "had_0600_mode": False,
            "raw_bytes": b"",
            "doc": {},
        }
    except OSError as exc:
        raise LifecycleConfigError(f"Unable to inspect host config '{config_path}': {exc}") from exc

    if stat.S_ISLNK(cst.st_mode):
        raise LifecycleConfigError(f"Refusing symlinked host config file: {config_path}")
    if not stat.S_ISREG(cst.st_mode):
        raise LifecycleConfigError(f"Host config path exists and is not a regular file: {config_path}")

    try:
        fd = os.open(str(config_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise LifecycleConfigError(f"Failed to read host config '{config_path}': {exc}") from exc
    try:
        chunks = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LifecycleConfigError(f"Host config '{config_path}' is not valid UTF-8.") from exc

    if not text.strip():
        doc: Any = {}
    else:
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise LifecycleConfigError(f"Host config '{config_path}' contains malformed JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise LifecycleConfigError(f"Host config '{config_path}' root must be a JSON object.")
    if "hooks" in doc and not isinstance(doc["hooks"], dict):
        raise LifecycleConfigError(f"Host config '{config_path}' field 'hooks' must be a JSON object.")
    return {
        "parent_dir": parent_dir,
        "config_path": config_path,
        "existed_before": True,
        "had_0600_mode": stat.S_IMODE(cst.st_mode) == 0o600,
        "raw_bytes": raw_bytes,
        "doc": doc,
    }


def _atomic_write_0600_nofollow_py(dest: Path, payload: bytes) -> None:
    _ensure_no_symlink_components_lifecycle(dest, "target file")
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)
    if stat.S_ISLNK(os.lstat(parent).st_mode):
        raise LifecycleConfigError(f"Refusing symlinked directory: {parent}")
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp_", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            dst_st = os.lstat(dest)
            if stat.S_ISLNK(dst_st.st_mode):
                raise LifecycleConfigError(f"Refusing symlinked target file: {dest}")
        except FileNotFoundError:
            pass
        os.replace(tmp_name, str(dest))
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _strip_claude_event_entries_py(
    arr: Sequence[Any],
    config_path: Path,
    event_name: str,
) -> Tuple[List[Dict[str, Any]], bool]:
    out: List[Dict[str, Any]] = []
    removed = False
    for item in arr:
        if not isinstance(item, dict):
            raise LifecycleConfigError(
                f"Host config '{config_path}' hooks.{event_name} entry must be a JSON object."
            )
        if "hooks" in item:
            inner = item["hooks"]
            if not isinstance(inner, list):
                raise LifecycleConfigError(
                    f"Host config '{config_path}' hooks.{event_name}[].hooks must be a JSON array."
                )
            kept = []
            for h in inner:
                cmd = h.get("command") if isinstance(h, dict) else None
                if isinstance(cmd, str) and is_vesper_hook_command(cmd):
                    removed = True
                else:
                    kept.append(h)
            if kept:
                cloned = dict(item)
                cloned["hooks"] = kept
                out.append(cloned)
            elif len(inner) == 0:
                out.append(dict(item))
            else:
                removed = True
        elif isinstance(item.get("command"), str) and is_vesper_hook_command(item["command"]):
            removed = True
        else:
            out.append(dict(item))
    return out, removed


def _merge_claude_activate_py(
    orig_doc: Mapping[str, Any],
    hook_cmd: str,
    config_path: Path,
) -> Dict[str, Any]:
    doc = json.loads(json.dumps(dict(orig_doc)))
    hooks_map = dict(doc.get("hooks") or {})
    for ev, matcher_opt, timeout_sec in (("PreToolUse", "*", 10), ("Stop", None, 5)):
        existing = hooks_map.get(ev, [])
        if not isinstance(existing, list):
            raise LifecycleConfigError(f"Host config '{config_path}' hooks.{ev} must be a JSON array.")
        cleaned, _ = _strip_claude_event_entries_py(existing, config_path, ev)
        entry: Dict[str, Any] = {}
        if matcher_opt is not None:
            entry["matcher"] = matcher_opt
        entry["hooks"] = [{"type": "command", "command": hook_cmd, "timeout": timeout_sec}]
        cleaned.append(entry)
        hooks_map[ev] = cleaned
    if isinstance(hooks_map.get("UserPromptSubmit"), list):
        cleaned_up, removed_up = _strip_claude_event_entries_py(
            hooks_map["UserPromptSubmit"], config_path, "UserPromptSubmit"
        )
        if removed_up:
            if cleaned_up:
                hooks_map["UserPromptSubmit"] = cleaned_up
            else:
                hooks_map.pop("UserPromptSubmit", None)
    doc["hooks"] = hooks_map
    return doc


def _strip_claude_deactivate_py(
    orig_doc: Mapping[str, Any],
    config_path: Path,
) -> Tuple[Dict[str, Any], bool]:
    doc = json.loads(json.dumps(dict(orig_doc)))
    hooks_obj = doc.get("hooks")
    if not isinstance(hooks_obj, dict):
        return doc, False
    new_hooks: Dict[str, Any] = {}
    any_removed = False
    for ev, val in hooks_obj.items():
        if isinstance(val, list):
            cleaned, removed = _strip_claude_event_entries_py(val, config_path, ev)
            if removed:
                any_removed = True
            if cleaned or not removed:
                new_hooks[ev] = cleaned
        else:
            new_hooks[ev] = val
    if any_removed and not new_hooks:
        doc.pop("hooks", None)
    else:
        doc["hooks"] = new_hooks
    return doc, any_removed


def _strip_cursor_event_entries_py(
    arr: Sequence[Any],
    config_path: Path,
    event_name: str,
) -> Tuple[List[Dict[str, Any]], bool]:
    out: List[Dict[str, Any]] = []
    removed = False
    for item in arr:
        if not isinstance(item, dict):
            raise LifecycleConfigError(
                f"Host config '{config_path}' hooks.{event_name} entry must be a JSON object."
            )
        if isinstance(item.get("command"), str) and is_vesper_hook_command(item["command"]):
            removed = True
            continue
        if isinstance(item.get("hooks"), list):
            inner = item["hooks"]
            kept = []
            for h in inner:
                cmd = h.get("command") if isinstance(h, dict) else None
                if isinstance(cmd, str) and is_vesper_hook_command(cmd):
                    removed = True
                else:
                    kept.append(h)
            if kept:
                cloned = dict(item)
                cloned["hooks"] = kept
                out.append(cloned)
            elif len(inner) == 0:
                out.append(dict(item))
            else:
                removed = True
            continue
        out.append(dict(item))
    return out, removed


def _merge_cursor_activate_py(
    orig_doc: Mapping[str, Any],
    hook_cmd: str,
    config_path: Path,
) -> Dict[str, Any]:
    doc = json.loads(json.dumps(dict(orig_doc)))
    if "version" not in doc:
        doc["version"] = 1
    hooks_map = dict(doc.get("hooks") or {})
    for ev in ("beforeShellExecution", "stop"):
        existing = hooks_map.get(ev, [])
        if not isinstance(existing, list):
            raise LifecycleConfigError(f"Host config '{config_path}' hooks.{ev} must be a JSON array.")
        cleaned, _ = _strip_cursor_event_entries_py(existing, config_path, ev)
        cleaned.append({"command": hook_cmd})
        hooks_map[ev] = cleaned
    doc["hooks"] = hooks_map
    return doc


def _strip_cursor_deactivate_py(
    orig_doc: Mapping[str, Any],
    config_path: Path,
) -> Tuple[Dict[str, Any], bool]:
    doc = json.loads(json.dumps(dict(orig_doc)))
    hooks_obj = doc.get("hooks")
    if not isinstance(hooks_obj, dict):
        return doc, False
    new_hooks: Dict[str, Any] = {}
    any_removed = False
    for ev, val in hooks_obj.items():
        if isinstance(val, list):
            cleaned, removed = _strip_cursor_event_entries_py(val, config_path, ev)
            if removed:
                any_removed = True
            if cleaned or not removed:
                new_hooks[ev] = cleaned
        else:
            new_hooks[ev] = val
    doc["hooks"] = new_hooks
    return doc, any_removed


def _write_timestamped_backup_0600_py(state_dir: Path, prefix_label: str, raw_bytes: bytes) -> Path:
    global _LIFECYCLE_BACKUP_SEQ
    _LIFECYCLE_BACKUP_SEQ += 1
    backup_dir = state_dir / "backups" / "host_configs"
    _ensure_no_symlink_components_lifecycle(backup_dir, "backup directory")
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    epoch_ms = int(time.time() * 1000)
    backup_path = backup_dir / f"{prefix_label}.{epoch_ms}_{os.getpid()}_{_LIFECYCLE_BACKUP_SEQ}.bak"
    _atomic_write_0600_nofollow_py(backup_path, raw_bytes)
    return backup_path


def activate_host_hooks(
    *,
    host: str = "all",
    home: Optional[Union[str, Path]] = None,
    bin_path: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Non-destructively merge VesperOS hooks into Claude Code and/or Cursor with 0600 backups."""
    eff_env = os.environ if env is None else env
    sel = _parse_host_selection_py(host)
    home_p = _resolve_lifecycle_home_py(home, eff_env)
    state_p = _resolve_lifecycle_state_dir_py(home_p, state_dir, eff_env)
    bin_p = _resolve_active_vesper_bin_py(bin_path, eff_env)

    inc_claude = sel in ("claude", "all")
    inc_cursor = sel in ("cursor", "all")

    claude_pre = None
    if inc_claude:
        pre = _preflight_host_config_py(home_p, ".claude", "settings.json")
        merged = _merge_claude_activate_py(
            pre["doc"], _format_hook_command_py(bin_p, "claude"), pre["config_path"]
        )
        claude_pre = (pre, merged)

    cursor_pre = None
    if inc_cursor:
        pre = _preflight_host_config_py(home_p, ".cursor", "hooks.json")
        merged = _merge_cursor_activate_py(
            pre["doc"], _format_hook_command_py(bin_p, "cursor"), pre["config_path"]
        )
        cursor_pre = (pre, merged)

    _ensure_no_symlink_components_lifecycle(state_p / "backups" / "host_configs", "backup directory")

    def _apply(item: Optional[Tuple[Dict[str, Any], Dict[str, Any]]], default_p: Path, bak_prefix: str) -> Dict[str, Any]:
        if item is None:
            return {
                "selected": False,
                "config_path": str(default_p),
                "existed_before": False,
                "changed": False,
                "already_active": False,
                "backup_path": None,
                "mode_octal": "0600",
            }
        pre_i, merged_i = item
        same_json = bool(pre_i["existed_before"] and pre_i["doc"] == merged_i)
        already_active = bool(same_json and pre_i["had_0600_mode"])
        changed = not already_active
        bak_str: Optional[str] = None
        if changed and not dry_run:
            if pre_i["existed_before"]:
                bak_str = str(_write_timestamped_backup_0600_py(state_p, bak_prefix, pre_i["raw_bytes"]))
            rendered = json.dumps(merged_i, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            _atomic_write_0600_nofollow_py(pre_i["config_path"], rendered.encode("utf-8"))
        return {
            "selected": True,
            "config_path": str(pre_i["config_path"]),
            "existed_before": bool(pre_i["existed_before"]),
            "changed": changed,
            "already_active": already_active,
            "backup_path": bak_str,
            "mode_octal": "0600",
        }

    claude_rep = _apply(claude_pre, home_p / ".claude" / "settings.json", "claude_settings.json")
    cursor_rep = _apply(cursor_pre, home_p / ".cursor" / "hooks.json", "cursor_hooks.json")

    return {
        "ok": True,
        "schema_version": "1.0",
        "version": VESPER_VERSION,
        "action": "activate",
        "dry_run": bool(dry_run),
        "host": sel,
        "home": str(home_p),
        "bin_path": str(bin_p),
        "state_dir": str(state_p),
        "targets": {
            "claude": claude_rep,
            "cursor": cursor_rep,
        },
    }


def deactivate_host_hooks(
    *,
    host: str = "all",
    home: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Remove only VesperOS hook entries from Claude Code and/or Cursor, preserving user settings."""
    eff_env = os.environ if env is None else env
    sel = _parse_host_selection_py(host)
    home_p = _resolve_lifecycle_home_py(home, eff_env)
    state_p = _resolve_lifecycle_state_dir_py(home_p, state_dir, eff_env)

    inc_claude = sel in ("claude", "all")
    inc_cursor = sel in ("cursor", "all")

    claude_pre = None
    if inc_claude:
        pre = _preflight_host_config_py(home_p, ".claude", "settings.json")
        stripped, removed = (
            _strip_claude_deactivate_py(pre["doc"], pre["config_path"])
            if pre["existed_before"]
            else ({}, False)
        )
        claude_pre = (pre, stripped, removed)

    cursor_pre = None
    if inc_cursor:
        pre = _preflight_host_config_py(home_p, ".cursor", "hooks.json")
        stripped, removed = (
            _strip_cursor_deactivate_py(pre["doc"], pre["config_path"])
            if pre["existed_before"]
            else ({}, False)
        )
        cursor_pre = (pre, stripped, removed)

    def _apply(item: Optional[Tuple[Dict[str, Any], Dict[str, Any], bool]], default_p: Path) -> Dict[str, Any]:
        if item is None:
            return {
                "selected": False,
                "config_path": str(default_p),
                "existed_before": False,
                "changed": False,
                "already_inactive": True,
                "mode_octal": "0600",
            }
        pre_i, stripped_i, removed_i = item
        if not pre_i["existed_before"] or not removed_i:
            return {
                "selected": True,
                "config_path": str(pre_i["config_path"]),
                "existed_before": bool(pre_i["existed_before"]),
                "changed": False,
                "already_inactive": True,
                "mode_octal": "0600",
            }
        if not dry_run:
            rendered = json.dumps(stripped_i, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            _atomic_write_0600_nofollow_py(pre_i["config_path"], rendered.encode("utf-8"))
        return {
            "selected": True,
            "config_path": str(pre_i["config_path"]),
            "existed_before": True,
            "changed": True,
            "already_inactive": False,
            "mode_octal": "0600",
        }

    claude_rep = _apply(claude_pre, home_p / ".claude" / "settings.json")
    cursor_rep = _apply(cursor_pre, home_p / ".cursor" / "hooks.json")
    already_inactive = (not claude_rep["selected"] or claude_rep["already_inactive"]) and (
        not cursor_rep["selected"] or cursor_rep["already_inactive"]
    )

    return {
        "ok": True,
        "schema_version": "1.0",
        "version": VESPER_VERSION,
        "action": "deactivate",
        "dry_run": bool(dry_run),
        "host": sel,
        "home": str(home_p),
        "state_dir": str(state_p),
        "already_inactive": already_inactive,
        "targets": {
            "claude": claude_rep,
            "cursor": cursor_rep,
        },
    }


def _remove_tree_nofollow_py(root: Path) -> None:
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise LifecycleConfigError(f"Failed to inspect '{root}': {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        os.unlink(root)
        return
    with os.scandir(root) as it:
        entries = list(it)
    for entry in entries:
        cst = entry.stat(follow_symlinks=False)
        cp = Path(entry.path)
        if stat.S_ISLNK(cst.st_mode) or not stat.S_ISDIR(cst.st_mode):
            os.unlink(cp)
        else:
            _remove_tree_nofollow_py(cp)
    os.rmdir(root)


def uninstall_vesper(
    *,
    home: Optional[Union[str, Path]] = None,
    bin_dir: Optional[Union[str, Path]] = None,
    state_dir: Optional[Union[str, Path]] = None,
    purge_data: bool = False,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Deactivate host hooks, remove VesperOS binaries, and preserve state_dir unless purge_data."""
    eff_env = os.environ if env is None else env
    home_p = _resolve_lifecycle_home_py(home, eff_env)
    state_p = _resolve_lifecycle_state_dir_py(home_p, state_dir, eff_env)
    raw_bd = Path(bin_dir) if bin_dir is not None else (home_p / ".local" / "bin")
    bin_p = _normalize_preserving_symlinks_py(raw_bd)
    if str(bin_p) == "/" or bin_p == home_p:
        raise LifecycleConfigError(f"Refusing unsafe --bin-dir target: {bin_p}")
    _validate_lifecycle_directory(bin_p, "--bin-dir")

    if purge_data and (state_p == home_p or state_p in home_p.parents or state_p == bin_p or state_p in bin_p.parents):
        raise LifecycleConfigError(f"Refusing unsafe --purge-data state directory: {state_p}")

    dot_local = home_p / ".local"
    dot_share = dot_local / "share"
    for anc in (dot_local, dot_share):
        try:
            if stat.S_ISLNK(os.lstat(anc).st_mode):
                raise LifecycleConfigError(f"Refusing symlinked share ancestor: {anc}")
        except FileNotFoundError:
            pass

    deact = deactivate_host_hooks(
        host="all",
        home=home_p,
        state_dir=state_p,
        dry_run=dry_run,
        env=eff_env,
    )

    removed_paths: List[str] = []
    for bname in ("vesper", "vesper-rust"):
        bp = bin_p / bname
        try:
            bst = os.lstat(bp)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(bst.st_mode) or stat.S_ISREG(bst.st_mode):
            if not dry_run:
                os.unlink(bp)
            removed_paths.append(str(bp))

    share_vesper = dot_share / "vesper-os"
    try:
        sst = os.lstat(share_vesper)
    except FileNotFoundError:
        sst = None
    if sst is not None:
        if not dry_run:
            if stat.S_ISLNK(sst.st_mode) or not stat.S_ISDIR(sst.st_mode):
                os.unlink(share_vesper)
            else:
                _remove_tree_nofollow_py(share_vesper)
        removed_paths.append(str(share_vesper))

    try:
        os.lstat(state_p)
        state_existed = True
    except FileNotFoundError:
        state_existed = False

    if purge_data:
        if state_existed and not dry_run:
            _remove_tree_nofollow_py(state_p)
        if state_existed:
            removed_paths.append(str(state_p))
        state_data_preserved = False
        state_data_purged = state_existed
    else:
        state_data_preserved = True
        state_data_purged = False

    return {
        "ok": True,
        "schema_version": "1.0",
        "version": VESPER_VERSION,
        "action": "uninstall",
        "dry_run": bool(dry_run),
        "purge_data": bool(purge_data),
        "home": str(home_p),
        "bin_dir": str(bin_p),
        "state_dir": str(state_p),
        "deactivated": deact["targets"],
        "removed_paths": removed_paths,
        "state_data_preserved": state_data_preserved,
        "state_data_purged": state_data_purged,
    }
