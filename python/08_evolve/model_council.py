#!/usr/bin/env python3
"""VesperOS Zero-Key Multi-Model CLI Council & Anti-Recursion Locks (`08_evolve/model_council.py`).

100% Python 3.9+ stdlib, pure ASCII, zero network stdlib imports.
Zero API key policy: invokes local agent CLIs directly with 3 hard locks:
  1. Fail-closed recursion depth fuse (`VESPER_DEPTH` / `VESPER_COUNCIL_DEPTH`).
  2. Immediate `stdin` EOF and bounded non-blocking `stdout`/`stderr` capture.
  3. `start_new_session=True` with process-group `os.killpg` timeout cleanup.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib, importlib.util, json, os, re, selectors, shutil, signal, stat, subprocess, sys, threading, time
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

SCHEMA_VERSION = "1.0"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TIMEOUT_SEC = 120.0
DEFAULT_MAX_OUTPUT_BYTES = 131072
VERIFIED_PROVENANCES: frozenset[str] = frozenset({"system_builtin", "user_trusted_config"})
ADVISORY_WARNING = (
    "Same-vendor or workspace-custom review is advisory only and cannot satisfy heterogeneous release gates."
)
RECURSION_BLOCKED_MSG = "[VESPER COUNCIL RECURSION BLOCKED] Nested invocation refused (VESPER_DEPTH>=1)."

BUILTIN_MODELS: Tuple[Dict[str, Any], ...] = (
    {"name": "claude", "vendor": "anthropic", "argv": ["claude", "-p"]},
    {"name": "codex", "vendor": "openai", "argv": ["codex", "exec", "-"]},
    {"name": "gemini", "vendor": "google", "argv": ["gemini", "-p", ""]},
)
_VENDOR_PREFIX_RULES: Tuple[Tuple[str, str], ...] = (
    ("openai", "openai"), ("gpt", "openai"), ("codex", "openai"), ("chatgpt", "openai"),
    ("o1", "openai"), ("o3", "openai"), ("o4", "openai"), ("anthropic", "anthropic"),
    ("claude", "anthropic"), ("opus", "anthropic"), ("sonnet", "anthropic"), ("haiku", "anthropic"),
    ("google", "google"), ("gemini", "google"), ("gemma", "google"), ("xai", "xai"),
    ("x-ai", "xai"), ("grok", "xai"), ("meta", "meta"), ("llama", "meta"),
    ("deepseek", "deepseek"), ("mistral", "mistral"), ("mixtral", "mistral"),
    ("alibaba", "alibaba"), ("qwen", "alibaba"),
)
# Constructed via concatenation so repository privacy_lint never self-matches.
_SECRET_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BE" + r"GIN (?:[A-Z0-9]+ )*PRIV" + r"ATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIV" + r"ATE KEY-----"),
    re.compile(r"(?i)(?<=\bBearer\s)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|git" + r"hub_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAI" + r"za[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxo" + r"x[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bey" + r"J[A-Za-z0-9_-]{10,}\.ey" + r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s'\"`]+|'[^']*'|\"[^\"]*\")"),
)
_USER_HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_./-])/(?:Users|home)/[A-Za-z0-9._-]+(?=/|$)")
_VERDICT_LINE_RE = re.compile(r"^\s*VERDICT\s*:\s*(PASS|BLOCK)\s*$")
_FENCE_JSON_RE = re.compile(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CHILD_ENV_LOCK: Dict[str, str] = {
    "VESPER_DEPTH": "1", "VESPER_COUNCIL_DEPTH": "1", "VESPER_PASSTHROUGH": "1", "CI": "1", "TERM": "dumb"
}


class CouncilError(ValueError):
    """Fail-closed council configuration or runtime error."""

    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


_LOAD_LOCK = sys.__dict__.setdefault("_vesper_mod_load_lock", threading.RLock())

def load_repo_module(alias: str, rel_path: str) -> ModuleType:
    with _LOAD_LOCK:
        if alias in sys.modules: return sys.modules[alias]
        target = (REPO_ROOT / rel_path).resolve()
        spec = importlib.util.spec_from_file_location(alias, str(target))
        if spec is None or spec.loader is None: raise ImportError(f"Cannot load module from {target}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[alias] = mod
        spec.loader.exec_module(mod)
        return mod


def _ledger_mod() -> ModuleType:
    return load_repo_module("vesper_ledger_spine", "02_kernel/ledger_spine.py")


def _read_safe_bytes(path: Union[str, Path], label: str) -> bytes:
    p = refuse_symlink(path, label)
    if not p.is_file() or load_repo_module("vesper_context_xray", "07_context/context_xray.py").is_secret_path(p):
        raise CouncilError(f"Invalid or secret {label}: {p}", exit_code=2)
    return p.read_bytes()

def _export_pack_json(export_pack: Union[str, Path], filename: str, payload: Mapping[str, Any]) -> str:
    return str(write_json_atomic(_ledger_mod().ensure_secure_dir(refuse_symlink(export_pack, "export_pack"), mode=0o700) / filename, payload))

def write_json_atomic(path: Path, payload: Mapping[str, Any], mode: int = 0o600) -> Path:
    return _ledger_mod().atomic_write_bytes(path, (json.dumps(payload, ensure_ascii=True, indent=2) + "\n").encode("utf-8"), mode=mode)

def persist_evolve_artifact(
    state_dir: Optional[Union[str, Path]], filename: str, payload: Mapping[str, Any],
    event_kind: str, event_payload: Mapping[str, Any], *, cwd: Path, no_state: bool,
) -> Optional[str]:
    if no_state:
        return None
    lmod = _ledger_mod()
    sdir = lmod.ensure_secure_dir(lmod.resolve_state_dir(state_dir, cwd=cwd), mode=0o700)
    out_path = write_json_atomic(lmod.ensure_secure_dir(sdir / "evolve", mode=0o700) / filename, payload, mode=0o600)
    lmod.append_ledger_event(sdir, event_kind, event_payload)
    return str(out_path)


def redact_text(text: str) -> Tuple[str, int]:
    """Redact API keys, tokens, PEM blocks, env secrets, and home usernames from text."""
    if not text:
        return "", 0
    out, count, last_idx = str(text), 0, len(_SECRET_PATTERNS) - 1
    for idx, pat in enumerate(_SECRET_PATTERNS):
        out, n = pat.subn(r"\1=[REDACTED]" if idx == last_idx else "[REDACTED]", out)
        count += n
    home_str = str(Path.home())
    if home_str and home_str != "/" and home_str in out:
        count += out.count(home_str)
        out = out.replace(home_str, "~")
    out, n_home = _USER_HOME_PATH_RE.subn("~", out)
    return out, count + n_home


def normalize_vendor(raw_vendor: object) -> Optional[str]:
    """Normalize vendor/model aliases to canonical lowercase family name."""
    if not isinstance(raw_vendor, str):
        return None
    cleaned = raw_vendor.strip().lower()
    if not cleaned or cleaned == "unknown" or len(cleaned) > 128 or any(c.isspace() for c in cleaned):
        return None
    tokens = [t for t in re.split(r"[/:\-_.\s]+", cleaned) if t]
    if not tokens:
        return None
    for cand in (cleaned, tokens[0], *tokens[:2]):
        for prefix, family in _VENDOR_PREFIX_RULES:
            if cand == prefix or cand.startswith((prefix + "-", prefix + ".", prefix + "/")):
                return family
            if cand.startswith(prefix) and len(cand) > len(prefix) and cand[len(prefix)].isdigit():
                return family
    return cleaned if re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", cleaned) else None


def refuse_symlink(path: Union[str, Path], label: str) -> Path:
    p = Path(path).expanduser()
    if os.path.islink(p):
        raise CouncilError(f"Refusing symlink for {label}: {p}", exit_code=2)
    return p


def _is_inside(path: Path, root: Path) -> bool:
    try:
        Path(os.path.realpath(path)).relative_to(Path(os.path.realpath(root)))
        return True
    except (ValueError, OSError):
        return False


def _is_self_vesper_argv(argv: Sequence[str]) -> bool:
    if not argv or Path(str(argv[0])).name.lower() in {"vesper", "vesper.py", "vesper.exe"}:
        return True
    return any(
        Path(str(a).strip().lower()).name == "vesper.py" or str(a).strip().lower() in {"vesper", "vesper_os.vesper"}
        for a in argv[1:]
    )


def _resolve_executable(cmd0: str, env: Optional[Mapping[str, str]] = None) -> Optional[Path]:
    raw = str(cmd0).strip()
    if not raw:
        return None
    found = (
        (str(Path(raw).expanduser()) if Path(raw).expanduser().exists() else None)
        if (os.sep in raw or (os.altsep and os.altsep in raw))
        else shutil.which(raw, path=(os.environ if env is None else env).get("PATH"))
    )
    if not found:
        return None
    resolved = Path(os.path.realpath(found))
    try:
        st = resolved.stat()
    except OSError:
        return None
    return resolved if (stat.S_ISREG(st.st_mode) and os.access(str(resolved), os.X_OK)) else None


def _load_models_config_file(cfg_path: Path, *, source_label: str, require_uid_owner: bool) -> List[Dict[str, Any]]:
    if not os.path.lexists(cfg_path):
        return []
    if os.path.islink(cfg_path):
        raise CouncilError(f"Refusing symlink models config ({source_label}): {cfg_path}", exit_code=2)
    try:
        st = os.lstat(cfg_path)
    except OSError as exc:
        raise CouncilError(f"Cannot stat models config ({source_label}): {exc}", exit_code=2) from exc
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) != 0:
        raise CouncilError(f"Refusing non-regular or group/world-writable models config ({source_label}): {cfg_path}", exit_code=2)
    if require_uid_owner and hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise CouncilError(f"Refusing user models config not owned by current user: {cfg_path}", exit_code=2)
    try:
        doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CouncilError(f"Invalid JSON in models config ({source_label}): {exc}", exit_code=2) from exc
    raw_models = doc.get("models") if isinstance(doc, Mapping) else None
    if not isinstance(raw_models, list):
        raise CouncilError(f"Models config must contain a 'models' list ({source_label})", exit_code=2)
    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_models):
        if not isinstance(item, Mapping):
            raise CouncilError(f"Model entry #{idx} must be an object ({source_label})", exit_code=2)
        name, vendor, argv = str(item.get("name", "")).strip(), str(item.get("vendor", "")).strip(), item.get("argv")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name) or normalize_vendor(vendor) is None:
            raise CouncilError(f"Invalid model name/vendor at entry #{idx} ({source_label})", exit_code=2)
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv) or _is_self_vesper_argv(argv):
            raise CouncilError(f"Invalid or self-loop argv for model '{name}' ({source_label})", exit_code=2)
        out.append({"name": name, "vendor": vendor.lower(), "argv": list(argv)})
    return out


def _probe_executable(exe: Path, env: Optional[Mapping[str, str]] = None) -> bool:
    if _is_self_vesper_argv([str(exe)]):
        return False
    base_env = {**(os.environ if env is None else env), **_CHILD_ENV_LOCK}
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        proc = subprocess.Popen(
            [str(exe), "--help"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=base_env, shell=False, start_new_session=True,
        )
        return proc.wait(timeout=5.0) == 0
    except subprocess.TimeoutExpired:
        if proc is not None:
            _kill_process_group(proc)
        return False
    except OSError:
        return False


def _build_model_record(
    entry: Mapping[str, Any], exe: Optional[Path], prov: str, source: str,
    *, probe: bool, env: Optional[Mapping[str, str]],
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "name": entry["name"], "vendor": entry["vendor"], "vendor_family": normalize_vendor(entry["vendor"]),
        "argv": list(entry["argv"]), "resolved_executable": str(exe) if exe else None,
        "available": exe is not None, "vendor_provenance": prov, "source": source,
        "verified_provenance": prov in VERIFIED_PROVENANCES,
    }
    if probe:
        rec["probe_ok"] = _probe_executable(exe, env=env) if exe is not None else False
    return rec


def discover_models(
    *, workspace: Optional[Union[str, Path]] = None, probe: bool = False,
    user_config_path: Optional[Union[str, Path]] = None, env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Discover built-in and configured models with anti-spoofing provenance tracking."""
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    u_cfg = Path(user_config_path).expanduser() if user_config_path is not None else (Path.home() / ".config" / "vesper" / "models.json")
    path_env = (os.environ if env is None else env).get("PATH")
    by_name: Dict[str, Dict[str, Any]] = {}
    for entry in BUILTIN_MODELS:
        exe = _resolve_executable(entry["argv"][0], env=env)
        raw_which = shutil.which(entry["argv"][0], path=path_env) if exe is not None else None
        in_ws = exe is not None and (_is_inside(exe, ws) or (raw_which is not None and _is_inside(Path(raw_which), ws)))
        by_name[entry["name"]] = _build_model_record(entry, exe, "workspace_untrusted" if in_ws else "system_builtin", "builtin", probe=probe, env=env)
    for src, cfg, req_uid in (("user_config", u_cfg, True), ("workspace_config", ws / ".vesper" / "models.json", False)):
        for entry in _load_models_config_file(cfg, source_label=src, require_uid_owner=req_uid):
            exe = _resolve_executable(entry["argv"][0], env=env)
            prov = "workspace_custom_unverified" if (src == "workspace_config" or (exe is not None and _is_inside(exe, ws))) else "user_trusted_config"
            by_name[entry["name"]] = _build_model_record(entry, exe, prov, src, probe=probe, env=env)
    models = [by_name[k] for k in sorted(by_name.keys())]
    return {"ok": True, "schema_version": SCHEMA_VERSION, "workspace": str(ws), "zero_api_key_policy": True, "available_count": sum(1 for m in models if m["available"]), "models": models}


def _check_recursion_fuse(env: Optional[Mapping[str, str]] = None) -> bool:
    """Return True if recursion depth fuse trips (fail-closed on any non-empty, non-'0' value)."""
    src = os.environ if env is None else env
    return any(v is not None and v not in ("", "0") for v in (src.get("VESPER_DEPTH"), src.get("VESPER_COUNCIL_DEPTH")))


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Send SIGTERM then SIGKILL to the full child process group, leaving 0 orphans."""
    for sig, wait_s in ((signal.SIGTERM, 0.1), (signal.SIGKILL, 0.0)):
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            try:
                proc.terminate() if sig == signal.SIGTERM else proc.kill()
            except OSError:
                pass
        end = time.monotonic() + wait_s
        while wait_s > 0 and time.monotonic() < end and proc.poll() is None:
            time.sleep(0.01)
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def invoke_model_cli(
    argv: Sequence[str], prompt_bytes: bytes, *, cwd: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None, timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> Dict[str, Any]:
    """Invoke a local model CLI enforcing all 3 anti-recursion, EOF/bounded, and killpg locks."""
    if _check_recursion_fuse(env):
        return {
            "ok": False, "exit_code": 2, "recursion_blocked": True, "timed_out": False,
            "output_truncated": False, "stdout": "", "stderr": RECURSION_BLOCKED_MSG,
            "error": RECURSION_BLOCKED_MSG, "elapsed_ms": 0.0,
        }
    if not argv or _is_self_vesper_argv(argv):
        raise CouncilError("Refusing empty or self-loop model argv", exit_code=2)
    eff_timeout, eff_cap = max(0.05, float(timeout_sec)), max(1, int(max_output_bytes))
    child_env = {**(os.environ if env is None else env), **_CHILD_ENV_LOCK}
    t0 = time.monotonic()
    deadline = t0 + eff_timeout
    try:
        proc = subprocess.Popen(
            [str(x) for x in argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd is not None else None, env=child_env, shell=False, start_new_session=True,
        )
    except OSError as exc:
        return {"ok": False, "exit_code": 127 if isinstance(exc, FileNotFoundError) else 126,
                "recursion_blocked": False, "timed_out": False, "output_truncated": False,
                "stdout": "", "stderr": redact_text(str(exc))[0], "elapsed_ms": round((time.monotonic() - t0) * 1000, 2)}
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    sel = selectors.DefaultSelector()
    out_buf, err_buf = bytearray(), bytearray()
    truncated, timed_out, stdin_view, stdin_off = False, False, memoryview(prompt_bytes), 0
    try:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            os.set_blocking(stream.fileno(), False)
        sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin") if stdin_view else proc.stdin.close()
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                timed_out = True
                _kill_process_group(proc)
                break
            for key, _ in sel.select(timeout=min(0.05, rem)):
                tag, fd = key.data, key.fileobj.fileno()
                if tag == "stdin":
                    try:
                        stdin_off += os.write(fd, stdin_view[stdin_off : stdin_off + 16384])
                        if stdin_off >= len(stdin_view):
                            sel.unregister(key.fileobj)
                            proc.stdin.close()
                    except OSError:
                        sel.unregister(key.fileobj)
                        proc.stdin.close()
                else:
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        sel.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    target = out_buf if tag == "stdout" else err_buf
                    room = eff_cap - len(target)
                    if room > 0:
                        target.extend(chunk[:room])
                    truncated = truncated or (len(chunk) > room)
        if not timed_out:
            try:
                proc.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(proc)
    finally:
        sel.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        if proc.poll() is None:
            _kill_process_group(proc)
    rc = -1 if timed_out else int(proc.returncode if proc.returncode is not None else -1)
    stdout_red, _ = redact_text(bytes(out_buf).decode("utf-8", errors="replace"))
    stderr_red, _ = redact_text(bytes(err_buf).decode("utf-8", errors="replace"))
    return {
        "ok": (not timed_out) and rc == 0, "exit_code": rc, "recursion_blocked": False,
        "timed_out": timed_out, "output_truncated": truncated, "stdout": stdout_red,
        "stderr": stderr_red, "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }


def _select_models(discovery: Mapping[str, Any], requested: Optional[Sequence[str]]) -> List[Dict[str, Any]]:
    by_name = {m["name"]: m for m in discovery["models"]}
    if not requested:
        avail = [m for m in discovery["models"] if m["available"]]
        if not avail:
            raise CouncilError("No available local model CLIs found in PATH or models.json", exit_code=2)
        return avail
    selected, seen = [], set()
    for raw in requested:
        name = raw.strip()
        if not name or name in seen:
            continue
        seen.add(name)
        if name not in by_name or not by_name[name]["available"]:
            raise CouncilError(f"Requested model CLI unavailable or unknown: {name}", exit_code=2)
        selected.append(by_name[name])
    if not selected:
        raise CouncilError("No valid models specified", exit_code=2)
    return selected


def _base_call_record(m: Mapping[str, Any], res: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "model": m["name"], "vendor": m["vendor"], "vendor_family": m["vendor_family"],
        "vendor_provenance": m["vendor_provenance"], "exit_code": res["exit_code"],
        "timed_out": res["timed_out"], "elapsed_ms": res["elapsed_ms"],
    }


def run_council_ask(
    *, prompt_file: Union[str, Path], models: Optional[Sequence[str]] = None,
    workspace: Optional[Union[str, Path]] = None, state_dir: Optional[Union[str, Path]] = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC, export_pack: Optional[Union[str, Path]] = None,
    no_state: bool = False, user_config_path: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Any], int]:
    """Run blind independent R1 prompts across selected local CLIs or export an offline pack."""
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    red_prompt, _ = redact_text(_read_safe_bytes(prompt_file, "prompt_file").decode("utf-8", errors="replace"))
    prompt_bytes = red_prompt.encode("utf-8")
    if export_pack is not None:
        pack_path = _export_pack_json(export_pack, "ask_pack.json", {
            "schema_version": SCHEMA_VERSION, "mode": "council_ask_export", "created_at": utc_now_iso(),
            "prompt_sha256": hashlib.sha256(prompt_bytes).hexdigest(), "prompt": red_prompt, "requested_models": list(models or []),
        })
        return {"ok": True, "schema_version": SCHEMA_VERSION, "exported_pack": pack_path, "models_run": 0}, 0
    if _check_recursion_fuse(env):
        return {"ok": False, "recursion_blocked": True, "error": RECURSION_BLOCKED_MSG}, 2
    disc = discover_models(workspace=ws, probe=False, user_config_path=user_config_path, env=env)
    responses: List[Dict[str, Any]] = []
    for m in _select_models(disc, models):
        res = invoke_model_cli(m["argv"], prompt_bytes, cwd=ws, env=env, timeout_sec=timeout_sec)
        responses.append({
            **_base_call_record(m, res), "ok": res["ok"], "output_truncated": res["output_truncated"],
            "output": res["stdout"], "stderr": res["stderr"],
            "output_sha256": hashlib.sha256(res["stdout"].encode("utf-8")).hexdigest(),
        })
    all_ok = all(r["ok"] for r in responses)
    report: Dict[str, Any] = {
        "ok": all_ok, "schema_version": SCHEMA_VERSION, "created_at": utc_now_iso(),
        "prompt_sha256": hashlib.sha256(prompt_bytes).hexdigest(), "blind_isolation": True,
        "models_run": len(responses), "responses": responses,
    }
    saved = persist_evolve_artifact(
        state_dir, "council_latest.json", report, "council_ask",
        {"models_run": len(responses), "all_ok": all_ok}, cwd=ws, no_state=no_state,
    )
    if saved:
        report["saved_path"] = saved
    return report, (0 if all_ok else 1)


def parse_review_verdict(text: str) -> Tuple[str, List[str], Optional[str]]:
    """Fail-closed parser for reviewer verdict: JSON object or standalone `VERDICT: PASS|BLOCK`."""
    raw = str(text or "").strip()
    if not raw:
        return "BLOCK", [], "empty_output"
    m_fence = _FENCE_JSON_RE.search(raw)
    cands = ([m_fence.group(1).strip(), raw] if m_fence else [raw])
    for cand in cands:
        if cand.startswith("{") and cand.endswith("}"):
            try:
                obj = json.loads(cand)
            except ValueError:
                obj = None
            if isinstance(obj, Mapping):
                if obj.get("verdict") in ("PASS", "BLOCK"):
                    rf = obj.get("findings")
                    return str(obj["verdict"]), ([str(x) for x in rf] if isinstance(rf, list) else []), None
                return "BLOCK", [], "invalid_json_verdict"
    found = {m.group(1) for line in raw.splitlines() for m in (_VERDICT_LINE_RE.match(line),) if m}
    if len(found) == 1:
        return next(iter(found)), [], None
    return "BLOCK", [], ("ambiguous_verdict" if len(found) > 1 else "missing_verdict")


def _compute_receipt_sha256(receipt: Mapping[str, Any]) -> str:
    unsigned = {k: v for k, v in receipt.items() if k not in {"receipt_sha256", "receipt_path", "saved_path"}}
    return hashlib.sha256(json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()


def run_council_review(
    *, diff_file: Union[str, Path], spec_file: Optional[Union[str, Path]] = None,
    author_vendor: Optional[str] = None, reviewer_models: Optional[Sequence[str]] = None,
    require_heterogeneous: bool = False, out_receipt: Optional[Union[str, Path]] = None,
    workspace: Optional[Union[str, Path]] = None, state_dir: Optional[Union[str, Path]] = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC, export_pack: Optional[Union[str, Path]] = None,
    no_state: bool = False, user_config_path: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, Any], int]:
    """Run independent adversarial code review and emit an honest heterogeneity-tiered receipt."""
    ws = Path(workspace).expanduser().resolve() if workspace is not None else Path.cwd().resolve()
    diff_bytes = _read_safe_bytes(diff_file, "diff_file")
    diff_sha256 = hashlib.sha256(diff_bytes).hexdigest()
    red_diff, _ = redact_text(diff_bytes.decode("utf-8", errors="replace"))
    red_spec = redact_text(_read_safe_bytes(spec_file, "spec_file").decode("utf-8", errors="replace"))[0] if spec_file is not None else ""
    if out_receipt is not None:
        refuse_symlink(out_receipt, "out_receipt")
    review_prompt = (
        "You are an independent adversarial code reviewer.\n"
        'Respond with JSON {"verdict":"PASS"|"BLOCK","findings":[...]} or standalone `VERDICT: PASS` / `VERDICT: BLOCK`.\n'
        f"DIFF_SHA256: {diff_sha256}"
        + (f"\n\n--- SPECIFICATION ---\n{red_spec}" if red_spec else "")
        + f"\n\n--- DIFF ---\n{red_diff}"
    )
    if export_pack is not None:
        pack_path = _export_pack_json(export_pack, "review_pack.json", {
            "schema_version": SCHEMA_VERSION, "mode": "council_review_export", "created_at": utc_now_iso(),
            "diff_sha256": diff_sha256, "author_vendor": normalize_vendor(author_vendor) if author_vendor else None,
            "review_prompt": review_prompt,
        })
        return {"ok": True, "schema_version": SCHEMA_VERSION, "diff_sha256": diff_sha256, "exported_pack": pack_path}, 0
    if _check_recursion_fuse(env):
        return {"ok": False, "recursion_blocked": True, "error": RECURSION_BLOCKED_MSG}, 2

    disc = discover_models(workspace=ws, probe=False, user_config_path=user_config_path, env=env)
    norm_author = normalize_vendor(author_vendor) if author_vendor else None
    reviews: List[Dict[str, Any]] = []
    for m in _select_models(disc, reviewer_models):
        res = invoke_model_cli(m["argv"], review_prompt.encode("utf-8"), cwd=ws, env=env, timeout_sec=timeout_sec)
        verdict, findings, err_code = (
            ("BLOCK", [], "timeout") if res["timed_out"]
            else (("BLOCK", [], f"exit_{res['exit_code']}") if not res["ok"] else parse_review_verdict(res["stdout"]))
        )
        reviews.append({
            **_base_call_record(m, res), "verified_provenance": m["vendor_provenance"] in VERIFIED_PROVENANCES,
            "ok": bool(res["ok"] and err_code is None), "verdict": verdict, "findings": findings,
            "parse_error": err_code, "answer_sha256": hashlib.sha256((m["name"] + ":" + res["stdout"]).encode("utf-8")).hexdigest(),
        })
    all_ok = len(reviews) >= 1 and all(r["ok"] for r in reviews)
    verified = [r for r in reviews if r["verified_provenance"] and r["ok"] and r["vendor_family"]]
    hetero = bool(
        all_ok and (
            len({r["vendor_family"] for r in verified if r["vendor_family"] != norm_author}) >= 1
            if norm_author is not None else len({r["vendor_family"] for r in verified}) >= 2
        )
    )
    tier = "heterogeneous_verified" if hetero else "same_vendor_advisory"
    overall = "PASS" if (all_ok and all(r["verdict"] == "PASS" for r in reviews)) else "BLOCK"
    if hetero and overall == "PASS":
        if norm_author is not None:
            r_diff = next(r for r in verified if r["vendor_family"] != norm_author)
            eg_a, eg_r = norm_author, r_diff["vendor_family"]
            eg_a_ans, eg_r_ans = hashlib.sha256(b"author:" + diff_bytes).hexdigest(), r_diff["answer_sha256"]
        else:
            r0 = verified[0]
            r1 = next(r for r in verified if r["vendor_family"] != r0["vendor_family"])
            eg_a, eg_r, eg_a_ans, eg_r_ans = r0["vendor_family"], r1["vendor_family"], r0["answer_sha256"], r1["answer_sha256"]
        if eg_a_ans == eg_r_ans:
            eg_r_ans = hashlib.sha256((eg_r_ans + ":reviewer").encode("ascii")).hexdigest()
        meta_src = "host_injected"
    else:
        eg_a = norm_author or (reviews[0]["vendor_family"] if reviews else "unknown")
        eg_r = reviews[0]["vendor_family"] if reviews else "unknown"
        eg_a_ans = hashlib.sha256(b"author:" + diff_bytes).hexdigest()
        eg_r_ans = reviews[0]["answer_sha256"] if reviews else hashlib.sha256(b"none").hexdigest()
        meta_src = "same_vendor_advisory" if not hetero else "review_blocked"

    receipt: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "verdict": overall, "verification_tier": tier,
        "heterogeneous_verified": hetero, "author_vendor": norm_author or eg_a,
        "reviewer_vendor": eg_r, "reviewer_vendors": [r["vendor_family"] or r["vendor"] for r in reviews],
        "diff_sha256": diff_sha256, "source_sha256": diff_sha256, "metadata_source": meta_src,
        "blind_round": 1, "author_answer_sha256": eg_a_ans, "reviewer_answer_sha256": eg_r_ans,
        "created_at": utc_now_iso(), "reviews": reviews,
    }
    if tier == "same_vendor_advisory":
        receipt["advisory_warning"] = ADVISORY_WARNING
    receipt["receipt_sha256"] = _compute_receipt_sha256(receipt)
    if out_receipt is not None:
        receipt["receipt_path"] = str(write_json_atomic(refuse_symlink(out_receipt, "out_receipt"), receipt))
    saved = persist_evolve_artifact(
        state_dir, "review_latest.json", receipt, "council_review",
        {"verdict": overall, "verification_tier": tier, "heterogeneous_verified": hetero, "reviewer_count": len(reviews)},
        cwd=ws, no_state=no_state,
    )
    if saved:
        receipt["saved_path"] = saved
    return receipt, (2 if (require_heterogeneous and not hetero) else (0 if overall == "PASS" else 1))


def verify_council_receipt(
    receipt_path: Union[str, Path], *, expected_diff_sha256: Optional[str] = None, require_heterogeneous: bool = True
) -> Dict[str, Any]:
    """Verify a council review receipt (symlink refusal, SHA-256 integrity, tier, diff match, evolution_guard)."""
    def _deny(code: str, reason: str, **extra: Any) -> Dict[str, Any]:
        return {"allowed": False, "decision": "DENY", "reason_code": code, "reason": reason, **extra}
    rp = Path(receipt_path).expanduser()
    if os.path.islink(rp):
        return _deny("symlink_refused", f"Refusing symlink receipt: {rp}")
    if not rp.is_file():
        return _deny("receipt_missing", f"Receipt not found: {rp}")
    try:
        doc = json.loads(rp.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _deny("invalid_json", str(exc))
    if not isinstance(doc, Mapping):
        return _deny("malformed_receipt", "Receipt must be a JSON object")
    rec_sha = doc.get("receipt_sha256")
    if not isinstance(rec_sha, str) or not _SHA256_RE.match(rec_sha) or rec_sha != _compute_receipt_sha256(doc):
        return _deny("receipt_tampered", "receipt_sha256 missing or mismatched")
    if doc.get("verdict") != "PASS":
        return _deny("review_not_pass", f"Receipt verdict is {doc.get('verdict')!r}")
    if expected_diff_sha256 is not None and (
        not _SHA256_RE.match(str(expected_diff_sha256).strip().lower()) or doc.get("diff_sha256") != str(expected_diff_sha256).strip().lower()
    ):
        return _deny("diff_sha256_mismatch", "Receipt diff_sha256 mismatch")
    if require_heterogeneous:
        if doc.get("heterogeneous_verified") is not True or doc.get("verification_tier") != "heterogeneous_verified":
            return _deny("same_vendor_advisory_rejected", ADVISORY_WARNING)
        eg = load_repo_module("vesper_evolution_guard", "03_guards/evolution_guard.py").verify_council_receipt(
            doc, expected_source_sha256=expected_diff_sha256 or doc.get("diff_sha256")
        )
        if not eg.get("allowed"):
            return _deny(str(eg.get("reason_code", "evolution_guard_denied")), str(eg.get("reason", "Denied")), evolution_guard=eg)
    return {
        "allowed": True, "decision": "ALLOW", "reason_code": "COUNCIL_RECEIPT_VERIFIED",
        "reason": "Council receipt integrity, verdict, diff hash, and heterogeneity verified.",
        "verification_tier": doc.get("verification_tier"), "heterogeneous_verified": bool(doc.get("heterogeneous_verified")),
        "diff_sha256": doc.get("diff_sha256"),
    }
