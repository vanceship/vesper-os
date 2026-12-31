#!/usr/bin/env python3
"""VesperOS Thin Lazy CLI Router (`vesper.py`).

100% Python 3.9+ stdlib, pure ASCII, zero network stdlib imports.
Handles zero-arg welcome card, concise 7-verb porcelain `--help`, and `--version`
without importing legacy handlers; lazily forwards all subcommands and PEP 562
module attributes (`build_parser`, `cmd_*`, helpers) to `02_kernel/_cli_handlers.py`.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
from types import ModuleType
from typing import Any, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent
__version__ = "2.1.0"

_HANDLERS_ALIAS = "vesper_cli_handlers"
_HANDLERS_MOD: Optional[ModuleType] = None

_DETECTED_AGENT_CLIS: Tuple[str, ...] = ("claude", "codex", "gemini", "cursor")
_STATIC_RULE_CANDIDATES: Tuple[str, ...] = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENTS.local.md",
    "GEMINI.md",
    ".cursorrules",
    "MEMORY.md",
    ".claude/CLAUDE.md",
    ".claude/MEMORY.md",
)


def load_vesper_module(module_alias: str, rel_path: str) -> ModuleType:
    """Dynamically load a pure-stdlib module from `REPO_ROOT / rel_path`."""
    if module_alias in sys.modules:
        return sys.modules[module_alias]
    target = (REPO_ROOT / rel_path).resolve()
    if not target.is_file():
        raise FileNotFoundError(f"Module file not found: {target}")
    spec = importlib.util.spec_from_file_location(module_alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {target}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_alias] = module
    spec.loader.exec_module(module)
    return module


def _load_handlers() -> ModuleType:
    global _HANDLERS_MOD
    if _HANDLERS_MOD is None:
        _HANDLERS_MOD = load_vesper_module(_HANDLERS_ALIAS, "02_kernel/_cli_handlers.py")
    return _HANDLERS_MOD


def _quick_static_startup_bytes(cwd: Path) -> int:
    """Read-only fast byte sum of common root rule/memory files in cwd."""
    total = 0
    seen_inodes = set()
    for rel in _STATIC_RULE_CANDIDATES:
        p = cwd / rel
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        key = (st.st_dev, st.st_ino)
        if key not in seen_inodes:
            seen_inodes.add(key)
            total += int(st.st_size)
    cursor_dir = cwd / ".cursor" / "rules"
    if cursor_dir.is_dir() and not os.path.islink(cursor_dir):
        try:
            for entry in os.scandir(cursor_dir):
                if entry.name.endswith(".mdc") and entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    key = (st.st_dev, st.st_ino)
                    if key not in seen_inodes:
                        seen_inodes.add(key)
                        total += int(st.st_size)
        except OSError:
            pass
    return total


def _quick_activation_state() -> str:
    """Fast read-only check of VesperOS guardrail activation state (ACTIVE / INACTIVE)."""
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    state_root = Path(xdg).expanduser() / "vesper" if xdg else (Path.home() / ".local" / "state" / "vesper")
    candidates: List[Path] = []
    env_state = os.environ.get("VESPER_ACTIVATION_STATE_FILE", "").strip()
    if env_state:
        candidates.append(Path(env_state).expanduser())
    ptr = state_root / "activation.pointer.json"
    if ptr.is_file() and not os.path.islink(ptr):
        try:
            pdoc = json.loads(ptr.read_text(encoding="utf-8"))
            redir = pdoc.get("redirect") if isinstance(pdoc, dict) else None
            if isinstance(redir, str) and redir.strip():
                candidates.append(Path(redir.strip()).expanduser())
        except (OSError, ValueError):
            pass
    candidates.append(state_root / "activation.json")

    for cand in candidates:
        if os.path.islink(cand) or not cand.is_file():
            continue
        try:
            doc = json.loads(cand.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and doc.get("schema_version") == "1.0":
            shims = doc.get("shims")
            hooks = doc.get("hooks_detected")
            if (isinstance(shims, dict) and len(shims) > 0) or (isinstance(hooks, list) and len(hooks) > 0):
                return "ACTIVE"
        break
    return "INACTIVE"


def render_welcome_card(cwd: Optional[Path] = None) -> str:
    """Render crisp pure-English 12-line bare-`vesper` Welcome & Status Card."""
    base = cwd if cwd is not None else Path.cwd()
    detected = [cli for cli in _DETECTED_AGENT_CLIS if shutil.which(cli) is not None]
    cli_str = ", ".join(detected) if detected else "none detected in PATH"
    static_bytes = _quick_static_startup_bytes(base)
    guard_state = _quick_activation_state()
    lines = [
        f"VesperOS v{__version__} -- Context Slimming, Output Paging & Deterministic Guardrails",
        f"Local CLIs  : {cli_str}",
        f"Workspace   : {static_bytes} B static startup rules/memory | Guardrails: {guard_state}",
        "",
        "Quickstart:",
        "  1. vesper up                Run 5s context check + 2 live safety & log-folding drills",
        "  2. vesper exec -- <cmd>     Page out giant test/build logs & break retry loops",
        "  3. vesper xray --share      Print full 3-ledger context tax receipt (or --svg)",
        "",
        "Slim & evolve: vesper slim memory|skills|rules | vesper evolve ruminate|ablate|principles | council",
        "Zero files modified by this status check.",
        "Run 'vesper --help' for the 7 core workflows, or 'vesper --help-all' for all commands.",
    ]
    return "\n".join(lines)


def render_porcelain_help() -> str:
    """Render concise 7-verb porcelain workflow help for `vesper --help`."""
    return "\n".join(
        [
            "usage: vesper [options] <command> [args...]",
            "",
            f"VesperOS v{__version__}: zero-dependency context slimmer, process-boundary output pager,",
            "self-evolution loop, multi-model council, and deterministic safety guardrails (Python stdlib).",
            "",
            "Core Porcelain Workflows:",
            "  1. up / down      vesper up [--activate --preset recommended] | vesper down",
            "                    Run 5s context check + 2 live safety & log-folding drills.",
            "  2. exec / page    vesper exec -- <cmd> | vesper run -- <cmd> | vesper page <id>",
            "                    Page out giant build/test logs losslessly & break retry loops.",
            "  3. xray           vesper xray [path] --share --svg card.svg",
            "                    Zero-write 3-ledger context tax receipt & share-safe SVG card.",
            "  4. slim           vesper slim memory MEMORY.md --plan | skills <dir> | rules --spec <json>",
            "                    Lossless memory offload, skill DMI, 4-client rules & conflict-safe undo.",
            "  5. guardrails     vesper activate --preset recommended | vesper doctor | vesper audit",
            "                    Arm PATH shims, inspect live protection status, and verify integrity.",
            "  6. rules / evolve vesper rules scan|compile|gate | vesper evolve ruminate|ablate|principles|init",
            "                    Compile mechanical rules, mine friction, run blind A/B ablation & trade-off gates.",
            "  7. council / undo vesper council models|ask|review | vesper harden --level immutable | vesper undo",
            "                    Zero-key anti-recursion multi-model review, OS file hardening & instant rollback.",
            "",
            "Options:",
            "  -h, --help        Show this 7-workflow porcelain help and exit",
            "  --help-all        Show the complete grouped reference of all 70+ commands",
            "  --version         Show version and exit",
            "  --state-dir PATH  Override runtime state directory",
            "  --json            Emit structured JSON output",
        ]
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if not raw_args:
        print(render_welcome_card())
        return 0
    if raw_args in (["-h"], ["--help"]):
        print(render_porcelain_help())
        return 0
    if raw_args == ["--version"]:
        print(f"vesper {__version__}")
        return 0
    if raw_args == ["--help-all"]:
        print(_load_handlers().format_help_all())
        return 0
    return int(_load_handlers().main(raw_args))


def __getattr__(name: str) -> Any:
    """PEP 562 lazy attribute forwarding to `02_kernel/_cli_handlers.py`."""
    return getattr(_load_handlers(), name)


def __dir__() -> List[str]:
    base = set(globals().keys())
    try:
        base.update(dir(_load_handlers()))
    except Exception:
        pass
    return sorted(base)


if __name__ == "__main__":
    sys.exit(main())
