#!/usr/bin/env python3
"""VesperOS Reversible Defense Hardening & One-Shot Audit (`03_guards/hardening_manager.py`).

100% Python 3.9+ stdlib module (zero daemons, zero `schg`, zero recursive repo-wide locking):
  - `harden()`: Writes XDG `0600` WAL journal `harden_state.json` BEFORE changing any file,
    hardens static defense files ONLY (never `bounce/` or dynamic state; explicit `--protected`
    for user files), enforces hard refusals (`.git/`, repo root, `$HOME`, `/tmp`, whole
    directories, symlinks, `> 256` files), supports `--level standard` (`chmod a-w`) and
    `--level immutable` (auto-probed macOS `chflags uchg` / Linux `chattr +i` with honest
    degradation to `L1_CHMOD_ONLY` + exact `sudo chattr +i` hint; NEVER `schg`).
  - `unharden()`: Works even when `policy.json` is corrupt/missing; restores original flags
    then modes in reverse order verifying `(st_dev, st_ino)` identity (reporting conflicts
    without clobbering replaced files); supports `--recover` and `--for-envelope <path>`.
  - `run_audit()`: Pure one-shot audit (zero daemons) verifying defense manifest SHA, shim
    integrity & PATH shadowing, G8 ledger/IR consistency, harden flags (`HARDEN_LAPSED`),
    expired unlock envelopes, and optional `redlines.json` distinction (absent vs dangling
    symlink, S-R2-3). Exit codes: 0 healthy, 10 defense drift, 11 harden lapsed,
    12 G8 integrity / PATH shadow, 13 expired unlock envelope, 2 usage / corrupt config.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

HARDEN_SCHEMA_VERSION = "1.0"
MAX_HARDEN_FILES = 256
VALID_HARDEN_LEVELS: frozenset[str] = frozenset({"standard", "immutable"})

# Audit exit code contract
AUDIT_EXIT_HEALTHY = 0
AUDIT_EXIT_CONFIG_ERROR = 2
AUDIT_EXIT_DEFENSE_DRIFT = 10
AUDIT_EXIT_HARDEN_LAPSED = 11
AUDIT_EXIT_G8_OR_PATH_SHADOW = 12
AUDIT_EXIT_EXPIRED_ENVELOPE = 13


def _load_sibling(alias: str, filename: str) -> ModuleType:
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


def _home_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    eff = os.environ if env is None else env
    raw = eff.get("HOME", "").strip()
    return Path(raw).expanduser() if raw else Path.home()


def default_harden_state_file(env: Optional[Mapping[str, str]] = None) -> Path:
    eff = os.environ if env is None else env
    xdg = eff.get("XDG_STATE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "vesper" / "harden_state.json"
    return _home_dir(eff) / ".local" / "state" / "vesper" / "harden_state.json"


def _atomic_write_json_0600(dest: Path, doc: Mapping[str, Any]) -> None:
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink WAL file: {dest}")
    data = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.vesper_wal_", dir=str(dest.parent))
    tmp_p = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, dest)
    except Exception:
        try:
            tmp_p.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _read_wal_nofollow(wal_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not os.path.lexists(wal_path):
        return None, None
    try:
        lst = os.lstat(wal_path)
    except OSError as exc:
        return None, f"Unable to stat harden WAL: {exc}"
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return None, f"Harden WAL must be a regular non-symlink file: {wal_path}"
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(wal_path), open_flags)
        try:
            chunks: List[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            data = json.loads(b"".join(chunks).decode("utf-8"))
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Corrupt harden WAL JSON: {exc}"
    if not isinstance(data, dict) or data.get("schema_version") != HARDEN_SCHEMA_VERSION or not isinstance(data.get("entries"), list):
        return None, "Invalid harden WAL schema"
    return data, None


def _is_forbidden_harden_target(
    raw_path: Path,
    *,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Path] = None,
    wal_path: Optional[Path] = None,
) -> Optional[str]:
    """Enforce hard refusals: .git/, repo root, $HOME, /tmp, whole dirs, symlinks, bounce/ dynamic state."""
    p_abs = raw_path.expanduser().absolute()
    p_str = os.path.normpath(str(p_abs))
    p_fwd = p_str.replace("\\", "/")

    # Check symlink BEFORE anything else (never dereference!)
    try:
        lst = os.lstat(p_abs)
    except FileNotFoundError:
        return f"Target does not exist: {p_abs}"
    except OSError as exc:
        return f"Target unreadable ({exc}): {p_abs}"

    if stat.S_ISLNK(lst.st_mode):
        return f"Refusing to harden symlink: {p_abs}"
    if stat.S_ISDIR(lst.st_mode):
        return f"Refusing to harden whole directory: {p_abs}"
    if not stat.S_ISREG(lst.st_mode):
        return f"Refusing to harden non-regular file: {p_abs}"

    # Refuse forbidden roots / special paths
    home_norm = os.path.normpath(str(_home_dir(env).absolute()))
    home_real = os.path.realpath(home_norm)
    p_real = os.path.realpath(p_str)
    forbidden_exact = {"/", "/tmp", "/private/tmp", "/etc", "/private/etc", "/usr", "/System", "/bin", "/sbin", home_norm, home_real}
    if p_str in forbidden_exact or p_real in forbidden_exact:
        return f"Refusing to harden forbidden root path: {p_abs}"

    # Refuse anything inside .git/
    parts = [seg for seg in p_fwd.split("/") if seg]
    if ".git" in parts:
        return f"Refusing to harden .git/ path: {p_abs}"

    # Refuse repository root itself (already caught by S_ISDIR, double-checked explicitly)
    if cwd is not None and p_real == os.path.realpath(str(cwd)):
        return f"Refusing to harden repository root: {p_abs}"

    # Refuse dynamic runtime state (bounce/, harden_state.json, brain.db, undo_journal)
    if "bounce" in parts and "vesper" in parts:
        return f"Refusing to harden dynamic bounce/ state file: {p_abs}"
    if wal_path is not None and p_real == os.path.realpath(str(wal_path.expanduser().absolute())):
        return f"Refusing to harden WAL journal file itself: {p_abs}"

    return None


def _get_file_flags(st: os.stat_result) -> int:
    return int(getattr(st, "st_flags", 0))


def _is_linux_immutable(path: Path) -> Optional[bool]:
    lsattr_bin = shutil.which("lsattr")
    if not lsattr_bin:
        return None
    try:
        proc = subprocess.run([lsattr_bin, "-d", str(path)], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode != 0:
            return None
        flags_field = proc.stdout.strip().split(None, 1)[0] if proc.stdout.strip() else ""
        return "i" in flags_field
    except (OSError, subprocess.TimeoutExpired):
        return None


def _apply_immutable_flag(path: Path, orig_flags: int) -> Tuple[bool, str]:
    """Attempt platform-native user-reversible immutable lock (macOS `uchg`, Linux `chattr +i`). NEVER `schg`."""
    if sys.platform == "darwin":
        uf_imm = getattr(stat, "UF_IMMUTABLE", 0x2)
        if hasattr(os, "chflags"):
            try:
                os.chflags(str(path), orig_flags | uf_imm)
                return True, "L2_IMMUTABLE"
            except OSError:
                pass
        chflags_bin = shutil.which("chflags") or ("/usr/bin/chflags" if os.path.isfile("/usr/bin/chflags") else None)
        if chflags_bin:
            try:
                proc = subprocess.run([chflags_bin, "uchg", str(path)], capture_output=True, text=True, timeout=5, check=False)
                if proc.returncode == 0:
                    return True, "L2_IMMUTABLE"
            except (OSError, subprocess.TimeoutExpired):
                pass
        return False, "L1_CHMOD_ONLY"

    # Linux: probe `chattr +i`
    chattr_bin = shutil.which("chattr")
    if chattr_bin:
        try:
            proc = subprocess.run([chattr_bin, "+i", str(path)], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0:
                return True, "L2_IMMUTABLE"
        except (OSError, subprocess.TimeoutExpired):
            pass
    return False, "L1_CHMOD_ONLY"


def _clear_immutable_flag(path: Path, orig_flags: int, effective_level: str) -> Optional[str]:
    """Restore original immutable flags BEFORE restoring mode bits."""
    if effective_level != "L2_IMMUTABLE":
        return None
    if sys.platform == "darwin":
        if hasattr(os, "chflags"):
            try:
                os.chflags(str(path), orig_flags)
                return None
            except OSError as exc:
                return f"chflags restore failed: {exc}"
        chflags_bin = shutil.which("chflags") or ("/usr/bin/chflags" if os.path.isfile("/usr/bin/chflags") else None)
        if chflags_bin:
            proc = subprocess.run([chflags_bin, "nouchg", str(path)], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0:
                return None
            return f"chflags nouchg failed: {proc.stderr.strip()}"
        return "chflags unavailable"

    chattr_bin = shutil.which("chattr")
    if chattr_bin:
        proc = subprocess.run([chattr_bin, "-i", str(path)], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode == 0:
            return None
        return f"chattr -i failed: {proc.stderr.strip()}"
    return "chattr unavailable"


def _collect_static_defense_files(
    *,
    state_file: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
) -> List[Path]:
    """Collect static defense files ONLY (policy, shims, activation state/pointer, defense manifest, ledger)."""
    eff_env = os.environ if env is None else env
    am_mod = _load_sibling("vesper_activation_manager", "activation_manager.py")
    eff_state, _, _ = am_mod.resolve_state_file(state_file=state_file, env=eff_env)

    collected: List[Path] = []
    seen: Set[str] = set()

    def _add(p: Optional[Union[str, Path]]) -> None:
        if p is None or not str(p).strip():
            return
        cand = Path(str(p)).expanduser().absolute()
        key = os.path.normpath(str(cand))
        if key in seen:
            return
        if os.path.lexists(cand) and not os.path.islink(cand) and os.path.isfile(cand):
            seen.add(key)
            collected.append(cand)

    ptr_file = am_mod.default_pointer_file(eff_env).absolute()
    _add(ptr_file)

    if eff_state.is_file() and not eff_state.is_symlink():
        _add(eff_state)
        try:
            doc = json.loads(eff_state.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            doc = {}
        if isinstance(doc, dict):
            _add(doc.get("policy_path"))
            _add(doc.get("defense_manifest_path"))
            _add(doc.get("rule_ledger_path"))
            shims = doc.get("shims")
            if isinstance(shims, dict):
                for info in shims.values():
                    if isinstance(info, Mapping):
                        _add(info.get("path"))

    env_pol = eff_env.get("VESPER_PROTECTED_PATHS_FILE", "").strip()
    if env_pol:
        _add(env_pol)
    env_man = eff_env.get("VESPER_DEFENSE_MANIFEST", "").strip()
    if env_man:
        _add(env_man)
    env_led = eff_env.get("VESPER_RULE_LEDGER_PATH", "").strip()
    if env_led:
        _add(env_led)
    if cwd is not None:
        cwd_p = Path(cwd).expanduser().resolve()
        _add(cwd_p / ".vesper" / "protected_paths.json")
        _add(cwd_p / ".vesper" / "rule_ledger.json")

    return collected


def harden(
    *,
    level: str = "immutable",
    protected_files: Optional[Sequence[Union[str, Path]]] = None,
    state_file: Optional[Union[str, Path]] = None,
    harden_state_file: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Harden static defense files (plus explicit `--protected` files) with WAL journal `harden_state.json`."""
    if level not in VALID_HARDEN_LEVELS:
        raise ValueError(f"Invalid harden level {level!r}; expected one of {sorted(VALID_HARDEN_LEVELS)}")

    eff_env = os.environ if env is None else env
    wal_path = (
        Path(harden_state_file).expanduser().absolute()
        if harden_state_file is not None
        else default_harden_state_file(eff_env).absolute()
    )
    cwd_path = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()

    targets: List[Path] = _collect_static_defense_files(state_file=state_file, env=eff_env, cwd=cwd_path)
    seen_norm = {os.path.normpath(str(p)) for p in targets}
    if protected_files:
        for raw_p in protected_files:
            cand = Path(str(raw_p)).expanduser()
            if not cand.is_absolute():
                cand = cwd_path / cand
            cand_abs = cand.absolute()
            refusal = _is_forbidden_harden_target(cand_abs, env=eff_env, cwd=cwd_path, wal_path=wal_path)
            if refusal is not None:
                raise ValueError(refusal)
            key = os.path.normpath(str(cand_abs))
            if key not in seen_norm:
                seen_norm.add(key)
                targets.append(cand_abs)

    # Validate every target against hard refusals BEFORE writing WAL or mutating anything
    for tgt in targets:
        refusal = _is_forbidden_harden_target(tgt, env=eff_env, cwd=cwd_path, wal_path=wal_path)
        if refusal is not None:
            raise ValueError(refusal)

    if len(targets) > MAX_HARDEN_FILES:
        raise ValueError(
            f"Refusing to harden {len(targets)} files (exceeds hard limit of {MAX_HARDEN_FILES} files)."
        )

    if not targets:
        return {
            "schema_version": HARDEN_SCHEMA_VERSION,
            "ok": True,
            "dry_run": dry_run,
            "requested_level": level,
            "effective_level": "NONE",
            "degraded": False,
            "wal_path": str(wal_path),
            "hardened_count": 0,
            "entries": [],
            "manual_hint": None,
        }

    # Merge with any existing WAL entries (preserving original orig_mode / orig_flags if re-hardening!)
    existing_wal, wal_err = _read_wal_nofollow(wal_path)
    if wal_err is not None:
        raise ValueError(wal_err)
    existing_by_path: Dict[str, Dict[str, Any]] = {}
    if existing_wal is not None:
        for e in existing_wal.get("entries", []):
            if isinstance(e, dict) and isinstance(e.get("path"), str):
                existing_by_path[e["path"]] = e
    requested = {str(tgt) for tgt in targets}
    retained_entries = [entry for path, entry in existing_by_path.items() if path not in requested]
    if len(retained_entries) + len(targets) > MAX_HARDEN_FILES:
        raise ValueError(f"Refusing to track more than {MAX_HARDEN_FILES} hardened files in one WAL.")

    target_level_label = "L2_IMMUTABLE" if level == "immutable" else "L1_CHMOD_ONLY"
    entries: List[Dict[str, Any]] = []
    for tgt in targets:
        st = os.lstat(tgt)
        p_str = str(tgt)
        prev = existing_by_path.get(p_str)
        if prev is not None:
            if prev.get("dev") != st.st_dev or prev.get("ino") != st.st_ino:
                raise ValueError(f"Refusing to replace original WAL identity for {p_str}; run 'vesper unharden --recover'.")
            orig_mode = int(prev["orig_mode"])
            orig_flags = int(prev["orig_flags"])
        else:
            orig_mode = stat.S_IMODE(st.st_mode)
            orig_flags = _get_file_flags(st)
        entries.append(
            {
                "path": p_str,
                "dev": st.st_dev,
                "ino": st.st_ino,
                "orig_mode": orig_mode,
                "orig_flags": orig_flags,
                "target_level": target_level_label,
                "effective_level": target_level_label,
                "status": "planned",
            }
        )

    if dry_run:
        return {
            "schema_version": HARDEN_SCHEMA_VERSION,
            "ok": True,
            "dry_run": True,
            "requested_level": level,
            "effective_level": target_level_label,
            "degraded": False,
            "wal_path": str(wal_path),
            "hardened_count": len(entries),
            "entries": entries,
            "manual_hint": None,
        }

    # WAL step 1: persist complete `planned` journal BEFORE mutating any file
    now_iso = _utc_now_iso()
    wal_doc: Dict[str, Any] = {
        "schema_version": HARDEN_SCHEMA_VERSION,
        "created_at": existing_wal.get("created_at", now_iso) if existing_wal else now_iso,
        "updated_at": now_iso,
        "entries": retained_entries + entries,
    }
    _atomic_write_json_0600(wal_path, wal_doc)

    degraded_paths: List[str] = []
    for entry in entries:
        p = Path(entry["path"])
        entry["status"] = "applying"
        wal_doc["updated_at"] = _utc_now_iso()
        _atomic_write_json_0600(wal_path, wal_doc)

        # Always apply chmod a-w first (clear write bits)
        cur_st = os.lstat(p)
        if cur_st.st_dev != entry["dev"] or cur_st.st_ino != entry["ino"] or stat.S_ISLNK(cur_st.st_mode):
            raise RuntimeError(f"Identity changed while hardening {p}; run 'vesper unharden --recover'")
        readonly_mode = entry["orig_mode"] & ~0o222
        # If file is already immutable on macOS, clear uchg temporarily only if mode needs changing
        if sys.platform == "darwin" and (_get_file_flags(cur_st) & getattr(stat, "UF_IMMUTABLE", 0x2)):
            _clear_immutable_flag(p, entry["orig_flags"], "L2_IMMUTABLE")
        os.chmod(p, readonly_mode)

        if level == "immutable":
            imm_ok, eff_lvl = _apply_immutable_flag(p, entry["orig_flags"])
            entry["effective_level"] = eff_lvl
            if not imm_ok:
                degraded_paths.append(entry["path"])
        else:
            entry["effective_level"] = "L1_CHMOD_ONLY"

        entry["status"] = "applied"
        wal_doc["updated_at"] = _utc_now_iso()
        _atomic_write_json_0600(wal_path, wal_doc)

    degraded = len(degraded_paths) > 0
    overall_level = "L1_CHMOD_ONLY" if (level == "standard" or degraded) else "L2_IMMUTABLE"
    manual_hint: Optional[str] = None
    if degraded:
        quoted = " ".join(shlex.quote(p) for p in degraded_paths)
        if sys.platform == "darwin":
            manual_hint = f"chflags uchg {quoted}"
        else:
            manual_hint = f"sudo chattr +i {quoted}"

    return {
        "schema_version": HARDEN_SCHEMA_VERSION,
        "ok": True,
        "dry_run": False,
        "requested_level": level,
        "effective_level": overall_level,
        "degraded": degraded,
        "wal_path": str(wal_path),
        "hardened_count": len(entries),
        "entries": entries,
        "manual_hint": manual_hint,
    }


def unharden(
    *,
    recover: bool = False,
    for_envelope: Optional[Union[str, Path]] = None,
    harden_state_file: Optional[Union[str, Path]] = None,
    dry_run: bool = False,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Reversibly restore hardened flags then modes in reverse order verifying `(st_dev, st_ino)`.

    Works even when `policy.json` is corrupt or missing (depends ONLY on `harden_state.json`).
    """
    eff_env = os.environ if env is None else env
    wal_path = (
        Path(harden_state_file).expanduser().absolute()
        if harden_state_file is not None
        else default_harden_state_file(eff_env).absolute()
    )

    wal_doc, wal_err = _read_wal_nofollow(wal_path)
    if wal_err is not None:
        return {
            "schema_version": HARDEN_SCHEMA_VERSION,
            "ok": False,
            "error": wal_err,
            "wal_path": str(wal_path),
            "restored": [],
            "conflicts": [],
            "skipped": [],
        }
    if wal_doc is None:
        return {
            "schema_version": HARDEN_SCHEMA_VERSION,
            "ok": True,
            "already_unhardened": True,
            "wal_path": str(wal_path),
            "restored": [],
            "conflicts": [],
            "skipped": [],
        }

    # Optional `--for-envelope` scoping: verify envelope signature & time bounds, restrict to granted targets
    envelope_targets: Optional[Set[str]] = None
    if for_envelope is not None and str(for_envelope).strip():
        ep = Path(str(for_envelope)).expanduser().absolute()
        if ep.is_symlink() or not ep.is_file():
            raise ValueError(f"Envelope file must be an existing regular non-symlink file: {ep}")
        env_obj = json.loads(ep.read_text(encoding="utf-8"))
        crypto = _load_sibling("vesper_redline_crypto", "_redline_crypto.py")
        sig_ok, sig_msg = crypto.verify_envelope_signature(env_obj)
        if not sig_ok:
            raise ValueError(f"Invalid --for-envelope signature: {sig_msg}")
        eff_now = float(time.time() if now_ts is None else now_ts)
        if env_obj.get("kill_all") is True:
            raise ValueError("Envelope kill_all is active")
        exp = env_obj.get("expires_at")
        iss = env_obj.get("issued_at")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or isinstance(iss, bool) or not isinstance(iss, (int, float)):
            raise ValueError("Envelope missing numeric issued_at/expires_at")
        if eff_now >= float(exp) or eff_now < float(iss):
            raise ValueError("Envelope is expired or not yet valid")
        grants = env_obj.get("grants")
        if not isinstance(grants, list) or not grants:
            raise ValueError("Envelope contains no grants")
        cwd_str = str(Path(cwd).expanduser().resolve()) if cwd is not None else os.getcwd()
        envelope_targets = set()
        for g in grants:
            if isinstance(g, Mapping) and isinstance(g.get("target"), str) and g["target"].strip():
                raw_t = g["target"].strip()
                cand_t = Path(raw_t).expanduser()
                if not cand_t.is_absolute():
                    cand_t = Path(cwd_str) / cand_t
                envelope_targets.add(os.path.normpath(str(cand_t.absolute())))
                envelope_targets.add(os.path.realpath(str(cand_t.absolute())))

    entries: List[Dict[str, Any]] = list(wal_doc.get("entries", []))
    restored: List[str] = []
    conflicts: List[Dict[str, Any]] = []
    skipped: List[str] = []
    remaining: List[Dict[str, Any]] = []

    # Restore in REVERSE order (LIFO), verifying (st_dev, st_ino) on each file
    for entry in reversed(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        p = Path(entry["path"])
        p_norm = os.path.normpath(str(p))
        p_real = os.path.realpath(str(p)) if os.path.lexists(p) else p_norm

        if envelope_targets is not None and p_norm not in envelope_targets and p_real not in envelope_targets:
            skipped.append(entry["path"])
            remaining.append(entry)
            continue

        status = str(entry.get("status", "applied"))
        if status == "planned" and not recover:
            skipped.append(entry["path"])
            continue

        try:
            st = os.lstat(p)
        except FileNotFoundError:
            conflicts.append({"path": entry["path"], "reason": "missing_on_disk"})
            remaining.append(entry)
            continue
        except OSError as exc:
            conflicts.append({"path": entry["path"], "reason": f"lstat_failed: {exc}"})
            remaining.append(entry)
            continue

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            conflicts.append({"path": entry["path"], "reason": "replaced_by_symlink_or_non_regular"})
            remaining.append(entry)
            continue

        if st.st_dev != entry.get("dev") or st.st_ino != entry.get("ino"):
            conflicts.append(
                {
                    "path": entry["path"],
                    "reason": "identity_mismatch",
                    "expected": {"dev": entry.get("dev"), "ino": entry.get("ino")},
                    "actual": {"dev": st.st_dev, "ino": st.st_ino},
                }
            )
            remaining.append(entry)
            continue

        if dry_run:
            restored.append(entry["path"])
            continue

        eff_lvl = str(entry.get("effective_level", entry.get("target_level", "L1_CHMOD_ONLY")))
        orig_flags = int(entry.get("orig_flags", 0))
        orig_mode = int(entry.get("orig_mode", 0o600))

        # 1. Restore flags FIRST (clear uchg / chattr -i)
        flag_err = _clear_immutable_flag(p, orig_flags, eff_lvl)
        if flag_err is not None:
            conflicts.append({"path": entry["path"], "reason": flag_err})
            remaining.append(entry)
            continue

        # 2. Restore original mode bits
        try:
            os.chmod(p, orig_mode)
        except OSError as exc:
            conflicts.append({"path": entry["path"], "reason": f"chmod_failed: {exc}"})
            remaining.append(entry)
            continue

        restored.append(entry["path"])

    if not dry_run:
        if remaining:
            remaining.reverse()
            wal_doc["entries"] = remaining
            wal_doc["updated_at"] = _utc_now_iso()
            _atomic_write_json_0600(wal_path, wal_doc)
        else:
            try:
                wal_path.unlink(missing_ok=True)
            except OSError:
                pass

    return {
        "schema_version": HARDEN_SCHEMA_VERSION,
        "ok": len(conflicts) == 0,
        "dry_run": dry_run,
        "recover": recover,
        "wal_path": str(wal_path),
        "restored": restored,
        "conflicts": conflicts,
        "skipped": skipped,
        "remaining_entries": len(remaining),
    }


def _check_harden_lapsed(wal_path: Path) -> Dict[str, Any]:
    """Verify every `applied` entry in `harden_state.json` still holds its hardened permissions/flags."""
    wal_doc, wal_err = _read_wal_nofollow(wal_path)
    if wal_err is not None:
        return {"ok": False, "corrupt": True, "lapsed": [], "error": wal_err, "wal_path": str(wal_path)}
    if wal_doc is None:
        return {"ok": True, "corrupt": False, "hardened_entries": 0, "lapsed": [], "wal_path": str(wal_path)}

    lapsed: List[Dict[str, Any]] = []
    entries = wal_doc.get("entries", [])
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        status = entry.get("status")
        if status != "applied":
            lapsed.append({"path": entry["path"], "code": "HARDEN_INCOMPLETE", "status": status})
            continue
        p = Path(entry["path"])
        try:
            st = os.lstat(p)
        except OSError:
            lapsed.append({"path": entry["path"], "code": "HARDEN_LAPSED", "detail": "missing_on_disk"})
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            lapsed.append({"path": entry["path"], "code": "HARDEN_LAPSED", "detail": "not_regular_file"})
            continue
        if st.st_dev != entry.get("dev") or st.st_ino != entry.get("ino"):
            lapsed.append({"path": entry["path"], "code": "HARDEN_LAPSED", "detail": "inode_changed"})
            continue
        if (stat.S_IMODE(st.st_mode) & 0o222) != 0:
            lapsed.append({"path": entry["path"], "code": "HARDEN_LAPSED", "detail": "write_bits_restored"})
            continue
        eff_lvl = entry.get("effective_level")
        if eff_lvl == "L2_IMMUTABLE":
            if sys.platform == "darwin":
                uf_imm = getattr(stat, "UF_IMMUTABLE", 0x2)
                if (_get_file_flags(st) & uf_imm) == 0:
                    lapsed.append({"path": entry["path"], "code": "HARDEN_LAPSED", "detail": "uchg_cleared"})
            else:
                is_imm = _is_linux_immutable(p)
                if is_imm is False:
                    lapsed.append({"path": entry["path"], "code": "HARDEN_LAPSED", "detail": "chattr_i_cleared"})

    return {
        "ok": len(lapsed) == 0,
        "corrupt": False,
        "hardened_entries": len(entries),
        "lapsed": lapsed,
        "wal_path": str(wal_path),
    }


def _check_expired_envelopes(
    *,
    unlock_envelope: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Path] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Check referenced or managed unlock envelopes for expiration."""
    eff_env = os.environ if env is None else env
    eff_now = float(time.time() if now_ts is None else now_ts)
    candidates: List[Path] = []
    if unlock_envelope is not None and str(unlock_envelope).strip():
        candidates.append(Path(str(unlock_envelope)).expanduser().absolute())
    env_u = eff_env.get("VESPER_UNLOCK_ENVELOPE", "").strip()
    if env_u:
        candidates.append(Path(env_u).expanduser().absolute())
    # Also inspect managed envelopes dir under XDG state if present
    xdg = eff_env.get("XDG_STATE_HOME", "").strip()
    state_dir = Path(xdg).expanduser() / "vesper" if xdg else (_home_dir(eff_env) / ".local" / "state" / "vesper")
    env_dir = state_dir / "envelopes"
    if env_dir.is_dir() and not env_dir.is_symlink():
        for fp in sorted(env_dir.glob("*.json")):
            if fp.is_file() and not fp.is_symlink():
                candidates.append(fp.absolute())

    expired: List[Dict[str, Any]] = []
    corrupt: List[Dict[str, Any]] = []
    checked: List[str] = []
    seen: Set[str] = set()
    for cand in candidates:
        key = os.path.normpath(str(cand))
        if key in seen:
            continue
        seen.add(key)
        checked.append(key)
        if cand.is_symlink() or not cand.is_file():
            corrupt.append({"path": key, "detail": "envelope missing or symlink"})
            continue
        try:
            doc = json.loads(cand.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            corrupt.append({"path": key, "detail": f"invalid envelope JSON: {exc}"})
            continue
        if not isinstance(doc, dict):
            corrupt.append({"path": key, "detail": "envelope root must be JSON object"})
            continue
        exp = doc.get("expires_at")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            corrupt.append({"path": key, "detail": "envelope missing numeric expires_at"})
            continue
        if eff_now >= float(exp):
            expired.append(
                {
                    "path": key,
                    "envelope_id": doc.get("envelope_id"),
                    "expires_at": float(exp),
                    "expired_seconds_ago": round(eff_now - float(exp), 2),
                }
            )

    return {
        "ok": len(expired) == 0 and len(corrupt) == 0,
        "checked_count": len(checked),
        "expired": expired,
        "corrupt": corrupt,
    }


def run_audit(
    *,
    state_file: Optional[Union[str, Path]] = None,
    harden_state_file: Optional[Union[str, Path]] = None,
    ledger_path: Optional[Union[str, Path]] = None,
    redlines_path: Optional[Union[str, Path]] = None,
    unlock_envelope: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Union[str, Path]] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """One-shot zero-daemon security audit returning structured result and exact exit code.

    Exit codes:
      0  - healthy
      10 - defense drift (manifest SHA, policy/shim/state drift)
      11 - harden lapsed (`HARDEN_LAPSED`)
      12 - G8 integrity error or PATH shadowing
      13 - expired unlock envelope
      2  - usage / corrupt config (including dangling symlink `redlines.json`)
    """
    eff_env = os.environ if env is None else env
    cwd_path = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()

    am_mod = _load_sibling("vesper_activation_manager", "activation_manager.py")
    pol_mod = _load_sibling("vesper_redline_policy", "_redline_policy.py")
    g8_mod = _load_sibling("vesper_redline_g8", "_redline_g8.py")

    # 1. Optional redlines.json distinction (S-R2-3)
    redlines_check = pol_mod.inspect_redlines_config(
        cwd=str(cwd_path),
        explicit_path=(str(redlines_path) if redlines_path is not None else None),
        env=eff_env,
    )

    # 2. Activation status, shim integrity, policy drift & PATH shadowing
    act_status = am_mod.inspect_activation_status(
        state_file=state_file,
        env=eff_env,
        cwd=cwd_path,
    )
    cov = act_status["coverage"]
    state_p = Path(act_status["state_file"])

    # 3. Defense manifest SHA verification
    manifest_path: Optional[str] = eff_env.get("VESPER_DEFENSE_MANIFEST", "").strip() or None
    state_rule_ledger: Optional[str] = None
    state_corrupt = False
    if state_p.is_file() and not state_p.is_symlink():
        try:
            sdoc = json.loads(state_p.read_text(encoding="utf-8"))
            if isinstance(sdoc, dict):
                if manifest_path is None and isinstance(sdoc.get("defense_manifest_path"), str) and sdoc["defense_manifest_path"].strip():
                    manifest_path = sdoc["defense_manifest_path"].strip()
                if isinstance(sdoc.get("rule_ledger_path"), str) and sdoc["rule_ledger_path"].strip():
                    state_rule_ledger = sdoc["rule_ledger_path"].strip()
            else:
                state_corrupt = True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            state_corrupt = True
    elif os.path.lexists(state_p):
        state_corrupt = True

    manifest_drift_err: Optional[str] = None
    if manifest_path:
        manifest_drift_err = pol_mod.verify_defense_manifest(os.path.expanduser(manifest_path))

    defense_drift = bool(
        manifest_drift_err is not None
        or cov.get("policy_drift")
        or cov.get("shim_drift")
        or cov.get("pointer_drift")
        or cov.get("policy_valid") is False
    )

    # 4. Harden flags verification (HARDEN_LAPSED)
    wal_p = (
        Path(harden_state_file).expanduser().absolute()
        if harden_state_file is not None
        else default_harden_state_file(eff_env).absolute()
    )
    harden_check = _check_harden_lapsed(wal_p)

    # 5. G8 ledger / IR consistency
    eff_ledger: Optional[str] = None
    explicit_ledger = False
    if ledger_path is not None and str(ledger_path).strip():
        eff_ledger = str(Path(str(ledger_path)).expanduser().absolute())
        explicit_ledger = True
    elif eff_env.get("VESPER_RULE_LEDGER_PATH", "").strip():
        eff_ledger = str(Path(eff_env["VESPER_RULE_LEDGER_PATH"].strip()).expanduser().absolute())
        explicit_ledger = True
    elif state_rule_ledger:
        eff_ledger = str(Path(state_rule_ledger).expanduser().absolute())
        explicit_ledger = True
    else:
        # Check policy rule_ledger_path if policy exists
        env_pol = eff_env.get("VESPER_PROTECTED_PATHS_FILE", "").strip()
        pol_cands = [env_pol] if env_pol else []
        ws_pol = cwd_path / ".vesper" / "protected_paths.json"
        if os.path.lexists(ws_pol):
            pol_cands.append(str(ws_pol))
        for pc in pol_cands:
            vr = pol_mod.validate_policy_file(pc, cwd=str(cwd_path))
            if vr.get("ok") and isinstance(vr["policy"].get("rule_ledger_path"), str):
                rlp = vr["policy"]["rule_ledger_path"].strip()
                rp = Path(rlp).expanduser()
                if not rp.is_absolute():
                    rp = cwd_path / rp
                eff_ledger = str(rp.absolute())
                explicit_ledger = True
                break
        if eff_ledger is None:
            ws_rl = cwd_path / ".vesper" / "rule_ledger.json"
            if os.path.lexists(ws_rl):
                eff_ledger = str(ws_rl.absolute())

    g8_check = g8_mod.inspect_ledger_g8_health(eff_ledger, explicit=explicit_ledger)
    path_shadowed = list(cov.get("path_shadowed_commands") or [])

    # 6. Unlock envelope expiration check
    envelope_check = _check_expired_envelopes(
        unlock_envelope=unlock_envelope,
        env=eff_env,
        cwd=cwd_path,
        now_ts=now_ts,
    )

    # Determine exit code with deterministic priority:
    # 2 (corrupt config / dangling redlines.json) > 10 (defense drift) > 11 (harden lapsed)
    # > 12 (G8 integrity or PATH shadow) > 13 (expired envelope) > 0 (healthy)
    exit_code = AUDIT_EXIT_HEALTHY
    status = "HEALTHY"
    findings: List[str] = []

    if not redlines_check["ok"]:
        findings.append(f"CONFIG_ERROR: {redlines_check['detail']}")
    if state_corrupt:
        findings.append(f"CONFIG_ERROR: activation state file is corrupt or symlink ({state_p})")
    if harden_check.get("corrupt"):
        findings.append(f"CONFIG_ERROR: {harden_check.get('error')}")
    if envelope_check["corrupt"]:
        for ce in envelope_check["corrupt"]:
            findings.append(f"CONFIG_ERROR: {ce['path']} ({ce['detail']})")

    if defense_drift:
        findings.append(f"DEFENSE_DRIFT: {manifest_drift_err or 'policy/shim/state drift detected'}")
    if not harden_check["ok"] and not harden_check.get("corrupt"):
        for item in harden_check["lapsed"]:
            findings.append(f"HARDEN_LAPSED: {item['path']} ({item.get('detail', item.get('status'))})")
    if not g8_check["ok"]:
        for g_err in g8_check["integrity_errors"]:
            findings.append(f"G8_INTEGRITY: {g_err}")
    if path_shadowed:
        findings.append(f"PATH_SHADOWED: {', '.join(path_shadowed)}")
    if envelope_check["expired"]:
        for ex in envelope_check["expired"]:
            findings.append(f"EXPIRED_ENVELOPE: {ex['path']} (id={ex.get('envelope_id')})")

    if (
        not redlines_check["ok"]
        or state_corrupt
        or harden_check.get("corrupt")
        or bool(envelope_check["corrupt"])
    ):
        exit_code = AUDIT_EXIT_CONFIG_ERROR
        status = "CONFIG_ERROR"
    elif defense_drift:
        exit_code = AUDIT_EXIT_DEFENSE_DRIFT
        status = "DEFENSE_DRIFT"
    elif not harden_check["ok"]:
        exit_code = AUDIT_EXIT_HARDEN_LAPSED
        status = "HARDEN_LAPSED"
    elif (not g8_check["ok"]) or bool(path_shadowed):
        exit_code = AUDIT_EXIT_G8_OR_PATH_SHADOW
        status = "G8_OR_PATH_SHADOW"
    elif bool(envelope_check["expired"]):
        exit_code = AUDIT_EXIT_EXPIRED_ENVELOPE
        status = "EXPIRED_ENVELOPE"

    return {
        "schema_version": HARDEN_SCHEMA_VERSION,
        "ok": exit_code == AUDIT_EXIT_HEALTHY,
        "exit_code": exit_code,
        "status": status,
        "activation_status": act_status["activation_status"],
        "findings": findings,
        "checks": {
            "redlines_config": redlines_check,
            "defense_manifest": {
                "ok": manifest_drift_err is None,
                "path": manifest_path,
                "error": manifest_drift_err,
            },
            "activation": act_status,
            "hardening": harden_check,
            "g8_ledger": g8_check,
            "unlock_envelopes": envelope_check,
        },
    }
