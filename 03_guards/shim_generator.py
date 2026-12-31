#!/usr/bin/env python3
"""VesperOS Official Command Shim Generator (`03_guards/shim_generator.py`).

Generates POSIX `/bin/sh` wrapper shims that intercept PATH-resolved command
invocations and route them through `03_guards/redline_guard.py --protocol generic`
before `exec`-ing the real underlying binary.

Boundary:
  Shims intercept PATH-resolved command invocations only. They do NOT intercept
  absolute binary paths (e.g. `/bin/rm`) or in-process language/OS syscalls
  (e.g. Python `os.remove()`).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
from types import ModuleType
from typing import Any, Dict, List, Optional, Sequence, Union

SHIM_MARKER_PREFIX = "# VesperOS-Managed-Shim:"
SHIM_FILE_MODE = 0o755
SHIM_MARKER = "# VesperOS-Managed-Shim: v2"
BOUNDARY_NOTE = (
    "Shims intercept PATH-resolved command invocations only "
    "(not absolute paths like /bin/rm or in-process calls like os.remove())."
)
VALID_MODES: frozenset[str] = frozenset({"auto", "interactive", "unattended"})
RECOMMENDED_WRITE_COMMANDS: tuple[str, ...] = (
    "rm",
    "mv",
    "cp",
    "dd",
    "truncate",
    "sed",
    "tee",
    "ln",
    "install",
    "rsync",
    "patch",
    "tar",
    "unzip",
)
SHIM_PRESETS: Dict[str, tuple[str, ...]] = {
    "recommended": RECOMMENDED_WRITE_COMMANDS,
    "writes": RECOMMENDED_WRITE_COMMANDS,
}
_SAFE_CMD_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# Embedded Python helper executed inside the POSIX shim under `python3 -B -S`.
# Uses only `json`, `os`, `subprocess`, `sys` to construct a safe generic PreToolUse
# payload via `json.dumps` without unsafe shell interpolation of caller arguments.
_SHIM_PY_CHECK = (
    "import json, os, subprocess, sys\n"
    "try:\n"
    "    cmd = os.environ['VESPER_SHIM_CMD']\n"
    "    guard = os.environ['VESPER_SHIM_GUARD']\n"
    "    mode = os.environ['VESPER_SHIM_MODE']\n"
    "    policy = os.environ.get('VESPER_SHIM_POLICY', '')\n"
    "    policy_sha = os.environ.get('VESPER_SHIM_POLICY_SHA256', '')\n"
    "    manifest = os.environ.get('VESPER_SHIM_DEFENSE_MANIFEST', '')\n"
    "    ledger = os.environ.get('VESPER_SHIM_RULE_LEDGER', '')\n"
    "    meta = \" \\t\\n\\r'\\\"\\\\|&;<>()$`*?[]#~=%!{}\"\n"
    "    def _q(s):\n"
    "        if s == '' or any(c in meta for c in s):\n"
    "            return \"'\" + s.replace(\"'\", \"'\\\"'\\\"'\") + \"'\"\n"
    "        return s\n"
    "    cmdline = ' '.join([_q(cmd)] + [_q(a) for a in sys.argv[1:]])\n"
    "    payload = {\n"
    "        'protocol': 'generic',\n"
    "        'schema_version': '1.0',\n"
    "        'event': 'PreToolUse',\n"
    "        'tool': 'shell',\n"
    "        'tool_input': {'command': cmdline},\n"
    "        'cwd': os.getcwd(),\n"
    "    }\n"
    "    env = dict(os.environ)\n"
    "    env['PYTHONDONTWRITEBYTECODE'] = '1'\n"
    "    if policy:\n"
    "        env['VESPER_PROTECTED_PATHS_FILE'] = policy\n"
    "    if policy_sha:\n"
    "        env['VESPER_POLICY_SHA256'] = policy_sha\n"
    "    if manifest:\n"
    "        env['VESPER_DEFENSE_MANIFEST'] = manifest\n"
    "    if ledger and not env.get('VESPER_RULE_LEDGER_PATH'):\n"
    "        env['VESPER_RULE_LEDGER_PATH'] = ledger\n"
    "    proc = subprocess.run(\n"
    "        [sys.executable, '-B', '-S', guard, '--protocol', 'generic', '--mode', mode],\n"
    "        input=json.dumps(payload, ensure_ascii=False),\n"
    "        capture_output=True,\n"
    "        text=True,\n"
    "        env=env,\n"
    "        check=False,\n"
    "    )\n"
    "    if proc.returncode != 0:\n"
    "        sys.stderr.write('vesper-shim: redline_guard exited non-zero (fail-closed)\\n')\n"
    "        sys.exit(126)\n"
    "    data = json.loads(proc.stdout)\n"
    "    if not isinstance(data, dict) or data.get('decision') != 'allow':\n"
    "        reason = data.get('reason', 'denied by VesperOS redline_guard') if isinstance(data, dict) else 'invalid guard JSON'\n"
    "        sys.stderr.write(f'vesper-shim: blocked {cmd!r}: {reason}\\n')\n"
    "        sys.exit(126)\n"
    "    sys.exit(0)\n"
    "except Exception as exc:\n"
    "    sys.stderr.write(f'vesper-shim: guard evaluation error ({type(exc).__name__}) (fail-closed)\\n')\n"
    "    sys.exit(126)\n"
)


def resolve_shim_commands(
    commands: Optional[Sequence[str]] = None,
    *,
    preset: Optional[str] = None,
) -> List[str]:
    """Expand optional shim preset (`recommended` / `writes`) and merge explicit commands."""
    raw: List[str] = []
    if preset is not None:
        key = str(preset).strip().lower()
        if key not in SHIM_PRESETS:
            raise ValueError(f"Unknown shim preset {preset!r}; expected one of {sorted(SHIM_PRESETS)}")
        raw.extend(SHIM_PRESETS[key])
    if commands is not None:
        if isinstance(commands, (str, bytes)):
            raise ValueError("commands must be a sequence of command names")
        raw.extend(commands)
    if not raw:
        raise ValueError("At least one command name or --preset recommended|writes is required")
    validated: List[str] = []
    seen: set[str] = set()
    for c in raw:
        clean = validate_command_name(c)
        if clean not in seen:
            seen.add(clean)
            validated.append(clean)
    return validated


def _load_policy_module() -> ModuleType:
    alias = "vesper_redline_policy"
    if alias in sys.modules:
        return sys.modules[alias]
    pol_path = Path(__file__).resolve().parent / "_redline_policy.py"
    spec = importlib.util.spec_from_file_location(alias, str(pol_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load _redline_policy from {pol_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def validate_command_name(raw_name: str) -> str:
    """Strictly validate a shim command name (`^[A-Za-z0-9._-]+$`, rejecting `.` and `..`)."""
    if not isinstance(raw_name, str):
        raise ValueError(f"Command name must be a string, got {type(raw_name).__name__}")
    if "\x00" in raw_name or raw_name != raw_name.strip():
        raise ValueError(f"Invalid command name {raw_name!r}: whitespace or null byte is not allowed")
    name = raw_name
    if not name or name in (".", "..") or not _SAFE_CMD_NAME_RE.match(name):
        raise ValueError(
            f"Invalid command name {raw_name!r}: must match ^[A-Za-z0-9._-]+$ and must not be '.' or '..'"
        )
    return name


def render_shim_script(
    command: str,
    *,
    guard_path: Union[str, Path],
    python_bin: Optional[str] = None,
    mode: str = "auto",
    policy_path: Optional[Union[str, Path]] = None,
    policy_sha256: Optional[str] = None,
    defense_manifest_path: Optional[Union[str, Path]] = None,
    rule_ledger_path: Optional[Union[str, Path]] = None,
) -> str:
    """Render a self-contained POSIX `/bin/sh` fail-closed command shim with pinned SHA drift gate."""
    cmd = validate_command_name(command)
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}; expected one of {sorted(VALID_MODES)}")

    guard_resolved = str(Path(guard_path).expanduser().resolve())
    if "\x00" in guard_resolved:
        raise ValueError("guard_path must not contain null bytes")
    py_resolved = str(Path(python_bin or sys.executable).expanduser().resolve())
    if "\x00" in py_resolved:
        raise ValueError("python_bin must not contain null bytes")

    policy_resolved = ""
    if policy_path is not None and str(policy_path).strip():
        raw_pol = str(policy_path).strip()
        if "\x00" in raw_pol:
            raise ValueError("policy_path must not contain null bytes")
        policy_resolved = str(Path(raw_pol).expanduser().resolve())

    policy_sha_clean = (policy_sha256 or "").strip().lower()
    if "\x00" in policy_sha_clean:
        raise ValueError("policy_sha256 must not contain null bytes")

    manifest_resolved = ""
    if defense_manifest_path is not None and str(defense_manifest_path).strip():
        raw_man = str(defense_manifest_path).strip()
        if "\x00" in raw_man:
            raise ValueError("defense_manifest_path must not contain null bytes")
        manifest_resolved = str(Path(raw_man).expanduser().absolute())

    ledger_resolved = ""
    if rule_ledger_path is not None and str(rule_ledger_path).strip():
        raw_led = str(rule_ledger_path).strip()
        if "\x00" in raw_led:
            raise ValueError("rule_ledger_path must not contain null bytes")
        ledger_resolved = str(Path(raw_led).expanduser().absolute())

    lines = [
        "#!/bin/sh",
        f"{SHIM_MARKER} (command={cmd})",
        f"# Boundary: {BOUNDARY_NOTE}",
        "set -e",
        "",
        f"VESPER_CMD={shlex.quote(cmd)}",
        f"VESPER_PYTHON={shlex.quote(py_resolved)}",
        f"VESPER_GUARD={shlex.quote(guard_resolved)}",
        f"VESPER_MODE={shlex.quote(mode)}",
        f"VESPER_POLICY={shlex.quote(policy_resolved)}",
        f"VESPER_POLICY_SHA256={shlex.quote(policy_sha_clean)}",
        f"VESPER_DEFENSE_MANIFEST={shlex.quote(manifest_resolved)}",
        f"VESPER_RULE_LEDGER={shlex.quote(ledger_resolved)}",
        "",
        "# Resolve shim directory (literal and canonical physical path) using POSIX builtins only to prevent recursion.",
        'case "$0" in',
        '  */*) SHIM_RAW_DIR="${0%/*}"; [ -n "$SHIM_RAW_DIR" ] || SHIM_RAW_DIR="/" ;;',
        '  *)   SHIM_RAW_DIR="." ;;',
        "esac",
        'SHIM_DIR=$(CDPATH= cd -- "$SHIM_RAW_DIR" 2>/dev/null && pwd) || {',
        '  printf \'vesper-shim: failed to resolve shim directory for %s\\n\' "$VESPER_CMD" >&2',
        "  exit 126",
        "}",
        'SHIM_DIR_REAL=$(CDPATH= cd -- "$SHIM_RAW_DIR" 2>/dev/null && pwd -P) || SHIM_DIR_REAL="$SHIM_DIR"',
        "",
        "# Walk PATH skipping this shim directory to locate the real underlying binary.",
        'REAL_BIN=""',
        "OLD_IFS=$IFS",
        "set -f",
        "IFS=:",
        'for DIR in ${PATH:-}; do',
        '  [ -n "$DIR" ] || DIR="."',
        '  DIR_NORM=$(CDPATH= cd -- "$DIR" 2>/dev/null && pwd) || DIR_NORM="$DIR"',
        '  DIR_REAL=$(CDPATH= cd -- "$DIR" 2>/dev/null && pwd -P) || DIR_REAL="$DIR_NORM"',
        '  if [ "$DIR_NORM" = "$SHIM_DIR" ] || [ "$DIR_REAL" = "$SHIM_DIR_REAL" ] || [ "$DIR_NORM" = "$SHIM_DIR_REAL" ] || [ "$DIR_REAL" = "$SHIM_DIR" ]; then',
        "    continue",
        "  fi",
        '  CAND="$DIR/$VESPER_CMD"',
        '  if [ -f "$CAND" ] && [ -x "$CAND" ]; then',
        '    REAL_BIN="$CAND"',
        "    break",
        "  fi",
        "done",
        "IFS=$OLD_IFS",
        "set +f",
        "",
        'if [ -z "$REAL_BIN" ]; then',
        '  printf \'vesper-shim: real binary for %s not found in PATH (fail-closed)\\n\' "$VESPER_CMD" >&2',
        "  exit 126",
        "fi",
        "",
        'if [ ! -x "$VESPER_PYTHON" ] || [ ! -f "$VESPER_GUARD" ]; then',
        '  printf \'vesper-shim: guard script or Python runtime missing for %s (fail-closed)\\n\' "$VESPER_CMD" >&2',
        "  exit 126",
        "fi",
        "",
        "# Evaluate invocation via redline_guard.py (--protocol generic); allow ONLY on decision == allow.",
        "set +e",
        "PYTHONDONTWRITEBYTECODE=1 \\",
        'VESPER_SHIM_CMD="$VESPER_CMD" \\',
        'VESPER_SHIM_GUARD="$VESPER_GUARD" \\',
        'VESPER_SHIM_MODE="$VESPER_MODE" \\',
        'VESPER_SHIM_POLICY="$VESPER_POLICY" \\',
        'VESPER_SHIM_POLICY_SHA256="$VESPER_POLICY_SHA256" \\',
        'VESPER_SHIM_DEFENSE_MANIFEST="$VESPER_DEFENSE_MANIFEST" \\',
        'VESPER_SHIM_RULE_LEDGER="$VESPER_RULE_LEDGER" \\',
        f'"$VESPER_PYTHON" -B -S -c {shlex.quote(_SHIM_PY_CHECK)} ${{1+"$@"}} </dev/null >/dev/null',
        "GUARD_RC=$?",
        "set -e",
        "",
        'if [ "$GUARD_RC" -ne 0 ]; then',
        "  exit 126",
        "fi",
        "",
        'exec "$REAL_BIN" ${1+"$@"}',
        "",
    ]
    return "\n".join(lines)


def _is_vesper_managed_shim(path: Path) -> bool:
    """Return True iff `path` is a regular non-symlink file carrying the VesperOS shim marker."""
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            head = fh.read(512).decode("utf-8", errors="replace")
    except OSError:
        return False
    return SHIM_MARKER_PREFIX in head


def _atomic_write_executable(dest_path: Path, content: str) -> None:
    """Atomically write an executable (`0755`) shim file inside `dest_path.parent`."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_path.name}.vesper_shim_", dir=str(dest_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, SHIM_FILE_MODE)
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def generate_shims(
    commands: Optional[Sequence[str]] = None,
    *,
    preset: Optional[str] = None,
    guard_path: Union[str, Path],
    python_bin: Optional[str] = None,
    mode: str = "auto",
    policy_path: Optional[Union[str, Path]] = None,
    defense_manifest_path: Optional[Union[str, Path]] = None,
    rule_ledger_path: Optional[Union[str, Path]] = None,
    output_dir: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """Validate command names, render shims, and optionally install them atomically with 0755 mode."""
    validated_cmds = resolve_shim_commands(commands, preset=preset)

    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}; expected one of {sorted(VALID_MODES)}")

    guard_resolved = Path(guard_path).expanduser().resolve()
    if not guard_resolved.is_file():
        raise FileNotFoundError(f"redline_guard.py not found at {guard_resolved}")

    policy_resolved: Optional[str] = None
    policy_sha256: Optional[str] = None
    if policy_path is not None:
        raw_pol = str(policy_path).strip()
        if not raw_pol or "\x00" in raw_pol:
            pol_mod = _load_policy_module()
            example_json = json.dumps(pol_mod.MINIMAL_VALID_POLICY_EXAMPLE, ensure_ascii=False)
            raise ValueError(
                "[G6:PROTECTED_PATHS_POLICY_INVALID] policy_path must be a non-empty path without null bytes. "
                f"Minimal valid policy example: {example_json}"
            )
        pol_mod = _load_policy_module()
        val_res = pol_mod.validate_policy_file(raw_pol)
        if not val_res.get("ok"):
            example_json = json.dumps(
                val_res.get("minimal_valid_example", pol_mod.MINIMAL_VALID_POLICY_EXAMPLE),
                ensure_ascii=False,
            )
            raise ValueError(f"{val_res['error']} Minimal valid policy example: {example_json}")
        policy_resolved = str(Path(val_res["path"]).expanduser().resolve())
        policy_sha256 = str(val_res["sha256"])

    is_dry_run = bool(dry_run or output_dir is None)
    rendered: Dict[str, str] = {
        cmd: render_shim_script(
            cmd,
            guard_path=guard_resolved,
            python_bin=python_bin,
            mode=mode,
            policy_path=policy_resolved,
            policy_sha256=policy_sha256,
            defense_manifest_path=defense_manifest_path,
            rule_ledger_path=rule_ledger_path,
        )
        for cmd in validated_cmds
    }

    resolved_out_dir: Optional[Path] = None
    if output_dir is not None:
        resolved_out_dir = Path(output_dir).expanduser().resolve()

    if not is_dry_run:
        assert resolved_out_dir is not None
        if resolved_out_dir.exists() and not resolved_out_dir.is_dir():
            raise NotADirectoryError(f"Output path is not a directory: {resolved_out_dir}")
        resolved_out_dir.mkdir(parents=True, exist_ok=True)

        # Pre-flight overwrite verification across all commands before writing any file.
        for cmd in validated_cmds:
            dest = resolved_out_dir / cmd
            if dest.is_symlink() or dest.exists():
                if dest.is_dir() and not dest.is_symlink():
                    raise IsADirectoryError(f"Refusing to overwrite directory: {dest}")
                if not dest.is_symlink() and not dest.is_file():
                    raise OSError(f"Refusing to overwrite non-regular path: {dest}")
                if not force and not _is_vesper_managed_shim(dest):
                    raise FileExistsError(
                        f"Refusing to overwrite existing non-VesperOS file at {dest}; pass --force to override"
                    )

        for cmd in validated_cmds:
            _atomic_write_executable(resolved_out_dir / cmd, rendered[cmd])

    shims_info: List[Dict[str, Any]] = []
    for cmd in validated_cmds:
        dest_str = str((resolved_out_dir / cmd)) if resolved_out_dir is not None else None
        shims_info.append(
            {
                "command": cmd,
                "path": dest_str,
                "written": not is_dry_run,
                "content": rendered[cmd],
            }
        )

    return {
        "ok": True,
        "dry_run": is_dry_run,
        "mode": mode,
        "policy": policy_resolved,
        "policy_sha256": policy_sha256,
        "guard_path": str(guard_resolved),
        "output_dir": str(resolved_out_dir) if resolved_out_dir is not None else None,
        "commands": validated_cmds,
        "shims": shims_info,
        "boundary_note": BOUNDARY_NOTE,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VesperOS Official Command Shim Generator (routes PATH-resolved commands through redline_guard.py)."
    )
    parser.add_argument("commands", nargs="*", help="Command name(s) to wrap (e.g. rm git curl).")
    parser.add_argument(
        "--preset",
        choices=("recommended", "writes"),
        default=None,
        help="Install the recommended 13-command write shim preset (rm mv cp dd truncate sed tee ln install rsync patch tar unzip).",
    )
    parser.add_argument("--policy", type=Path, default=None, help="Optional protected_paths.json policy file.")
    parser.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Supervision mode passed to redline_guard.py (default: auto).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Target directory for executable shims (defaults to dry-run preview when omitted).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview generated shims without writing files to disk.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting existing non-VesperOS files in --output-dir.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    guard_path = Path(__file__).resolve().parent / "redline_guard.py"
    try:
        res = generate_shims(
            args.commands,
            preset=args.preset,
            guard_path=guard_path,
            mode=args.mode,
            policy_path=args.policy,
            output_dir=args.output_dir,
            dry_run=args.dry_run,
            force=args.force,
        )
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc), "error_type": type(exc).__name__}, ensure_ascii=False, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if res["dry_run"]:
            for item in res["shims"]:
                print(f"# --- dry-run shim: {item['command']} ---")
                print(item["content"], end="")
        else:
            print(f"Installed {len(res['shims'])} VesperOS shim(s) in {res['output_dir']}: {', '.join(res['commands'])}")
            print(f"Activate with: export PATH={shlex.quote(res['output_dir'])}:$PATH")
        print(f"Note: {res['boundary_note']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
