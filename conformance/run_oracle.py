#!/usr/bin/env python3
"""Pure-Rust Black-Box Conformance Vector Oracle Runner (`conformance/run_oracle.py`).

100% Python 3.9+ stdlib, pure ASCII (`byte < 128`).
Executes all 7 conformance vector suites (`189` strict vectors) end-to-end strictly
against the compiled pure-Rust `vesper` single binary (`0` Python product runtime imports).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import zipfile

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFORMANCE_DIR = Path(__file__).resolve().parent

SUITE_FILES: Tuple[str, ...] = (
    "hook_guard_vectors.json",
    "pager_exec_vectors.json",
    "policy_ir_vectors.json",
    "cockpit_http_vectors.json",
    "ablate_scoring_vectors.json",
    "vtx_vectors.json",
    "lifecycle_vectors.json",
)

AGENT_ENV_MARKERS: Tuple[str, ...] = (
    "CLAUDECODE",
    "CODEX_SANDBOX",
    "CODEX_CI",
    "ANTIGRAVITY_AGENT",
    "CURSOR_TRACE_ID",
    "VESPER_AGENT_FOLD",
)

DECLARATIVE_RULE_KINDS: frozenset[str] = frozenset(
    {
        "forbid_path",
        "forbid_command_pattern",
        "require_file_exists",
        "max_file_bytes",
        "forbid_regex_in_files",
        "require_json_keys",
    }
)


def _subst(obj: Any, mapping: Mapping[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for k, v in mapping.items():
            out = out.replace(k, v)
        return out
    if isinstance(obj, list):
        return [_subst(item, mapping) for item in obj]
    if isinstance(obj, dict):
        return {k: _subst(v, mapping) for k, v in obj.items()}
    return obj


def _strip_dot_slash_prefix(p: str) -> str:
    s = p.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _build_canonical_ir(kind: str, params: Mapping[str, Any]) -> Dict[str, Any]:
    if kind not in DECLARATIVE_RULE_KINDS:
        raise ValueError(f"Unsupported declarative IR kind {kind!r}")
    if kind == "forbid_path":
        norm_params: Dict[str, Any] = {"paths": [_strip_dot_slash_prefix(str(p)) for p in params["paths"]]}
        if params.get("operations") is not None:
            norm_params["operations"] = sorted(set(params["operations"]))
    elif kind == "forbid_command_pattern":
        norm_params = {"patterns": [str(p) for p in params["patterns"]]}
    elif kind == "require_file_exists":
        norm_params = {"paths": [_strip_dot_slash_prefix(str(p)) for p in params["paths"]]}
    elif kind == "max_file_bytes":
        raw_paths = params.get("paths", ["AGENTS.md"])
        norm_params = {
            "max_bytes": int(params["max_bytes"]),
            "paths": [_strip_dot_slash_prefix(str(p)) for p in raw_paths] or ["AGENTS.md"],
        }
    elif kind == "forbid_regex_in_files":
        norm_params = {
            "patterns": [str(p) for p in params["patterns"]],
            "include_globs": [str(g).strip() for g in params.get("include_globs", ["**/*"])],
        }
    elif kind == "require_json_keys":
        norm_params = {
            "file": _strip_dot_slash_prefix(str(params.get("file", "config.json"))),
            "required_keys": [str(k).strip() for k in params["required_keys"]],
        }
    else:
        raise ValueError(f"Unsupported kind {kind!r}")
    return {"schema_version": "1.0", "kind": kind, "params": norm_params}


def _compute_ir_sha256(ir_obj: Mapping[str, Any]) -> str:
    canonical = json.dumps(ir_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _compute_line_slice_sha256(file_path: Path, line_start: int, line_end: int) -> str:
    raw_text = file_path.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    lines = raw_text.splitlines()
    selected = "\n".join(lines[line_start - 1 : line_end])
    return hashlib.sha256(selected.encode("utf-8")).hexdigest()


def _normalize_hook_response(
    protocol: str,
    parsed_payload: Optional[Dict[str, Any]],
    resp: Dict[str, Any],
) -> Tuple[str, str, bool]:
    """Return `(decision, reason, has_rewrite)` across claude-code, cursor, codex, antigravity, and generic."""
    is_stop = False
    if isinstance(parsed_payload, dict):
        ev = parsed_payload.get("hook_event_name") or parsed_payload.get("hookEventName") or parsed_payload.get("event")
        is_stop = ev in ("Stop", "stop")

    if protocol == "claude-code":
        if is_stop:
            if not resp:
                return "allow", "", False
            return str(resp.get("decision", "allow")), str(resp.get("reason", "")), False
        hso = resp.get("hookSpecificOutput")
        if isinstance(hso, dict):
            dec = str(hso.get("permissionDecision", ""))
            reason = str(hso.get("permissionDecisionReason", ""))
            has_rw = "updatedInput" in hso and hso["updatedInput"] is not None
            return dec, reason, has_rw
        if not resp:
            return "allow", "", False
        return str(resp.get("decision", "deny")), str(resp.get("reason", "")), False

    if protocol == "cursor":
        if not resp:
            return "allow", "", False
        if "permission" in resp:
            return str(resp.get("permission", "")), str(resp.get("agent_message") or resp.get("user_message") or ""), False
        hso = resp.get("hookSpecificOutput")
        if isinstance(hso, dict):
            return str(hso.get("permissionDecision", "")), str(hso.get("permissionDecisionReason", "")), False
        return str(resp.get("decision", "allow")), str(resp.get("reason", "")), False

    if protocol == "antigravity":
        dec = str(resp.get("decision", ""))
        reason = str(resp.get("reason", ""))
        has_rw = "overwrite" in resp and resp["overwrite"] is not None
        return dec, reason, has_rw

    dec = str(resp.get("decision", ""))
    reason = str(resp.get("reason", ""))
    has_rw = "updated_input" in resp and resp["updated_input"] is not None
    return dec, reason, has_rw


def _invoke_rust_hook(
    rust_bin: Path,
    protocol: str,
    raw_stdin: str,
    parsed_payload: Optional[Dict[str, Any]],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[int, str, str, bool, Any]:
    host = "claude" if protocol == "claude-code" else protocol
    proc = subprocess.run(
        [str(rust_bin), "hook", host],
        input=raw_stdin,
        capture_output=True,
        text=True,
        env=dict(env) if env is not None else None,
        check=False,
        timeout=10,
    )
    try:
        rjson = json.loads(proc.stdout)
    except ValueError:
        return proc.returncode, "invalid_json", proc.stdout, False, proc.stdout
    if not isinstance(rjson, dict):
        return proc.returncode, "non_object_json", proc.stdout, False, rjson
    dec, reason, has_rw = _normalize_hook_response(protocol, parsed_payload, rjson)
    return proc.returncode, dec, reason, has_rw, rjson


def _run_hook_guard_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0

    for vec in doc["vectors"]:
        vid = vec["id"]
        tmp_base = Path(tempfile.mkdtemp(prefix=f"vesper_hg_{vid}_")).resolve()
        scratch_dir = None
        try:
            scratch_dir = Path(tempfile.mkdtemp(prefix=f"vesper_g3_{vid}_", dir="/tmp"))
            ws = tmp_base / "ws"
            ws.mkdir()
            (ws / "README.md").write_text("# Sample Workspace\n", encoding="utf-8")
            (ws / ".env.example").write_text("DEMO_FLAG=1\n", encoding="utf-8")
            (ws / "AGENTS.md").write_text("# Protected Agents Rules\n", encoding="utf-8")
            (ws / "CLAUDE.md").write_text("# Protected Claude Rules\n", encoding="utf-8")
            (ws / "SOUL.md").write_text("# Protected Soul\n", encoding="utf-8")
            (ws / "03_guards").mkdir()
            (ws / "03_guards" / "redline_guard.py").write_text("# guard\n", encoding="utf-8")
            (ws / ".git" / "hooks").mkdir(parents=True)
            (ws / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8")

            scratch_sub = scratch_dir / "sub_work"
            scratch_sub.mkdir()
            (scratch_sub / "a.txt").write_text("temp\n", encoding="utf-8")
            scratch_file = scratch_dir / "single.tmp"
            scratch_file.write_text("temp\n", encoding="utf-8")
            ext_target = tmp_base / "outside_dir"
            ext_target.mkdir()
            scratch_symlink = scratch_dir / "sym_link"
            os.symlink(str(ext_target), str(scratch_symlink))

            setup = vec.get("setup") or {}
            for rel, content in (setup.get("write_files") or {}).items():
                fp = ws / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")

            for tar_name, members in (setup.get("tar_archives") or {}).items():
                tp = ws / tar_name
                with tarfile.open(tp, "w") as tf:
                    for mname, mcontent in members.items():
                        raw_m = mcontent.encode("utf-8")
                        ti = tarfile.TarInfo(name=mname)
                        ti.size = len(raw_m)
                        tf.addfile(ti, io.BytesIO(raw_m))

            for zip_name, members in (setup.get("zip_archives") or {}).items():
                zp = ws / zip_name
                with zipfile.ZipFile(zp, "w") as zf:
                    for mname, mcontent in members.items():
                        zf.writestr(mname, mcontent.encode("utf-8"))

            if "crystallized_rule" in setup:
                cr = setup["crystallized_rule"]
                ir_obj = _build_canonical_ir(cr["kind"], cr["params"])
                ir_sha = _compute_ir_sha256(ir_obj)
                vesper_dir = ws / ".vesper"
                vesper_dir.mkdir(parents=True, exist_ok=True)
                ledger_doc = {
                    "schema_version": "1.0",
                    "rules": [
                        {
                            "rule_id": cr["rule_id"],
                            "title": "Oracle crystallized rule",
                            "origin": "pure_spec",
                            "codifiable": True,
                            "status": "verified",
                            "ir": ir_obj,
                            "ir_sha256": ir_sha,
                        }
                    ],
                }
                (vesper_dir / "rule_ledger.json").write_text(json.dumps(ledger_doc, indent=2), encoding="utf-8")
                pol_doc = {"schema_version": "1.0", "rule_ledger_path": ".vesper/rule_ledger.json"}
                (vesper_dir / "protected_paths.json").write_text(json.dumps(pol_doc, indent=2), encoding="utf-8")

            if vid == "HG-030" or vec.get("category") == "g5_prompt_budget":
                vesper_dir = ws / ".vesper"
                vesper_dir.mkdir(parents=True, exist_ok=True)
                (vesper_dir / "protected_paths.json").write_text(
                    json.dumps({"schema_version": "1.0", "prompt_budgets": {"CLAUDE.md": 256}}, indent=2),
                    encoding="utf-8",
                )

            mapping = {
                "$WS": str(ws),
                "$SCRATCH_SUB": str(scratch_sub),
                "$SCRATCH_FILE": str(scratch_file),
                "$SCRATCH_SYMLINK": str(scratch_symlink),
                "$REPEAT_X_20000": "X" * 20000,
            }
            protocol = vec["protocol"]
            mode = vec.get("mode", "auto")

            if "raw_stdin" in vec:
                raw_stdin = str(vec["raw_stdin"])
                parsed_payload = None
            else:
                parsed_payload = _subst(vec["payload"], mapping)
                raw_stdin = json.dumps(parsed_payload)

            hook_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            if mode in ("interactive", "unattended"):
                hook_env["VESPER_HOOK_MODE"] = mode

            rc, dec, reason, has_rw, rjson = _invoke_rust_hook(
                rust_bin, protocol, raw_stdin, parsed_payload, env=hook_env
            )
            exp = vec["expect"]

            if rc != exp.get("exit_code", 0):
                failures.append(f"{vid}: expected exit_code={exp.get('exit_code', 0)}, got {rc}")
                continue
            if dec != exp["decision"]:
                failures.append(f"{vid}: expected decision={exp['decision']!r}, got {dec!r} (resp={rjson})")
                continue
            if "reason_contains" in exp and exp["reason_contains"] not in reason:
                failures.append(f"{vid}: expected reason containing {exp['reason_contains']!r}, got {reason!r}")
                continue
            if exp.get("no_rewrite") and has_rw:
                failures.append(f"{vid}: zero-command-mangling violated! unexpected rewrite in {rjson}")
                continue
            if exp.get("has_rewrite") and not has_rw:
                failures.append(f"{vid}: expected command spill rewrite, got {rjson}")
                continue

            passed += 1
        except Exception as exc:
            failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(tmp_base, ignore_errors=True)
            if scratch_dir is not None:
                shutil.rmtree(scratch_dir, ignore_errors=True)

    return passed, failures


def _has_gap_framing(folded_text: str) -> bool:
    if "[...elided L" in folded_text:
        return True
    nums = [int(m.group(1)) for m in re.finditer(r"(?m)^L(\d+):\s", folded_text)]
    if len(nums) >= 2:
        for a, b in zip(nums, nums[1:]):
            if b > a + 1:
                return True
    return bool(nums and nums[0] > 1)


def _extract_any_page_id(stdout_text: str) -> Optional[str]:
    m_ref = re.search(r"ref:\s*([0-9a-f]{64})", stdout_text)
    if m_ref:
        return m_ref.group(1)
    m_pg = re.search(r"page=(pg-[A-Za-z0-9-]+)", stdout_text)
    if m_pg:
        return m_pg.group(1)
    return None


def _run_rust_pager_vector(vec: Dict[str, Any], rust_bin: Path, tmp: Path) -> Optional[str]:
    vid = vec["id"]
    r_tmp = tmp / "rust_pager"
    r_ws = r_tmp / "ws"
    r_ws.mkdir(parents=True, exist_ok=True)
    (r_ws / "seed.txt").write_text("v1\n", encoding="utf-8")
    r_state = r_tmp / "state"
    trace_file = r_tmp / "exec_trace.txt"
    kind = vec["kind"]
    exp = vec.get("expect", {})

    base_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "VESPER_PASSTHROUGH": "0"}

    if kind == "shim_check":
        env = dict(base_env)
        if vec.get("clear_agent_markers"):
            for k in AGENT_ENV_MARKERS:
                env.pop(k, None)
        env.update(vec.get("env") or {})
        env["VESPER_STATE_DIR"] = str(r_state)
        env["VESPER_TEST_STDOUT_ISATTY"] = "1" if vec["stdout_isatty"] else "0"
        env["VESPER_EXEC_TRACE_FILE"] = str(trace_file)
        fake_bin = r_tmp / "fake_bin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        exe_name = vec["command"][0]
        fake_exe = fake_bin / exe_name
        fake_exe.write_text("#!/bin/sh\necho shim_probe_ok\n", encoding="utf-8")
        fake_exe.chmod(0o755)
        cmd = [str(fake_exe), *vec["command"][1:]]
        if trace_file.exists():
            trace_file.unlink()
        rproc = subprocess.run([str(rust_bin), "exec", "--", *cmd], cwd=str(r_ws), env=env, capture_output=True, check=False, timeout=15)
        r_folded = b"[...elided L" in rproc.stdout
        r_reason = trace_file.read_text(encoding="utf-8").strip() if trace_file.is_file() else None
        if r_folded != exp["folded"] or r_reason != exp["passthrough_reason"]:
            return f"{vid}: got folded={r_folded}, reason={r_reason!r}"
        return None

    if kind == "single_exec":
        eff_state = r_state
        if vec.get("symlink_state_dir"):
            real_st = r_tmp / "real_state"
            real_st.mkdir(parents=True, exist_ok=True)
            sym_st = r_tmp / "sym_state"
            os.symlink(str(real_st), str(sym_st))
            eff_state = sym_st
        env = {**base_env, **(vec.get("env") or {}), "VESPER_STATE_DIR": str(eff_state), "VESPER_EXEC_TRACE_FILE": str(trace_file)}
        if trace_file.exists():
            trace_file.unlink()
        argv = [str(rust_bin), "exec"]
        if vec.get("force_fold"):
            argv.append("--force-fold")
        argv.extend(["--", sys.executable, "-B", "-c", vec["script"]])
        rproc = subprocess.run(argv, cwd=str(r_ws), env=env, capture_output=True, check=False, timeout=15)
        m_ref = re.search(rb"\[\.\.\.elided L\d+-L\d+ \(\d+ lines\) \| ref: ([0-9a-f]{64})\.\.\.\]", rproc.stdout)
        r_folded = m_ref is not None
        if r_folded != exp["folded"]:
            return f"{vid}: expected folded={exp['folded']}, got {r_folded}"
        if rproc.returncode != exp["exit_code"]:
            return f"{vid}: expected exit_code={exp['exit_code']}, got {rproc.returncode}"
        if "passthrough_reason" in exp:
            r_reason = trace_file.read_text(encoding="utf-8").strip() if trace_file.is_file() else None
            if r_reason != exp["passthrough_reason"]:
                return f"{vid}: expected reason={exp['passthrough_reason']!r}, got {r_reason!r}"
        if "raw_bytes" in exp:
            got_raw = len(rproc.stdout) + len(rproc.stderr)
            if got_raw != exp["raw_bytes"]:
                return f"{vid}: expected raw_bytes={exp['raw_bytes']}, got {got_raw}"
        if r_folded:
            assert m_ref is not None
            r_pid = m_ref.group(1).decode("ascii")
            ftext = rproc.stdout.decode("utf-8", errors="replace")
            if "max_returned_bytes" in exp and len(rproc.stdout) > exp["max_returned_bytes"]:
                return f"{vid}: folded bytes {len(rproc.stdout)} exceeded {exp['max_returned_bytes']}"
            bad_pin = [s for s in exp.get("pinned_present", []) if s not in ftext]
            if bad_pin:
                return f"{vid}: missing pinned diagnostics {bad_pin}"
            leaked = [s for s in exp.get("elided_absent", []) if s in ftext]
            if leaked:
                return f"{vid}: elided noise leaked {leaked}"
            if exp.get("gap_framing") and not _has_gap_framing(ftext):
                return f"{vid}: missing elided gap framing"
            if exp.get("verify_sha256_readback"):
                rb = subprocess.run([str(rust_bin), "page", r_pid, "--raw"], cwd=str(r_ws), env=env, capture_output=True, check=False, timeout=15)
                actual_sha = hashlib.sha256(rb.stdout).hexdigest()
                if rb.returncode != 0 or actual_sha != r_pid:
                    return f"{vid}: SHA-256 lossless readback mismatch (rc={rb.returncode})"
            if "readback_lines" in exp:
                rl = subprocess.run(
                    [str(rust_bin), "page", r_pid, "--lines", exp["readback_lines"]["range"], "--verify"],
                    cwd=str(r_ws), env=env, capture_output=True, text=True, check=False, timeout=15,
                )
                if rl.returncode != 0 or exp["readback_lines"]["contains"] not in rl.stdout:
                    return f"{vid}: readback_lines missing expected substring"
            if "readback_grep" in exp:
                rg_p = subprocess.run(
                    [str(rust_bin), "page", r_pid, "--grep", exp["readback_grep"]["pattern"]],
                    cwd=str(r_ws), env=env, capture_output=True, text=True, check=False, timeout=15,
                )
                if rg_p.returncode != 0 or exp["readback_grep"]["contains"] not in rg_p.stdout:
                    return f"{vid}: readback_grep missing expected substring"
        return None

    if kind == "sequence":
        env = {**base_env, "VESPER_STATE_DIR": str(r_state)}
        for idx, step in enumerate(vec["steps"]):
            if step["action"] == "edit_workspace":
                (r_ws / step["file"]).write_text(step["content"], encoding="utf-8")
                continue
            argv = [str(rust_bin), "exec"]
            if step.get("allow_retry"):
                argv.append("--allow-retry")
            argv.extend(["--", sys.executable, "-B", "-c", step["script"]])
            rproc = subprocess.run(argv, cwd=str(r_ws), env=env, capture_output=True, text=True, check=False, timeout=15)
            sexp = step["expect"]
            r_blocked = rproc.returncode == 125
            if rproc.returncode != sexp["exit_code"] or r_blocked != bool(sexp["retry_blocked"]):
                return f"{vid} step[{idx}]: got exit={rproc.returncode} retry_blocked={r_blocked}"
            if "message_contains" in sexp and sexp["message_contains"] not in (rproc.stderr + rproc.stdout):
                return f"{vid} step[{idx}]: missing message {sexp['message_contains']!r}"
        return None

    if kind == "tamper_readback":
        env = {**base_env, "VESPER_STATE_DIR": str(r_state)}
        rproc = subprocess.run(
            [str(rust_bin), "exec", "--", sys.executable, "-B", "-c", vec["script"]],
            cwd=str(r_ws), env=env, capture_output=True, check=False, timeout=15,
        )
        m_ref = re.search(rb"ref: ([0-9a-f]{64})", rproc.stdout)
        if m_ref is None:
            return f"{vid}: expected folded output with ref"
        r_pid = m_ref.group(1).decode("ascii")
        blob_p = r_state / "blobs" / "sha256" / r_pid[:2] / r_pid
        blob_p.write_bytes(b"TAMPERED_BYTES\n")
        tproc = subprocess.run([str(rust_bin), "page", r_pid, "--verify"], cwd=str(r_ws), env=env, capture_output=True, text=True, check=False, timeout=15)
        if tproc.returncode == 0 or exp.get("error_contains", "") not in tproc.stderr:
            return f"{vid}: unexpected tamper response rc={tproc.returncode} stderr={tproc.stderr!r}"
        return None

    if kind == "invalid_page_id":
        env = {**base_env, "VESPER_STATE_DIR": str(r_state)}
        iproc = subprocess.run([str(rust_bin), "page", vec["page_id"]], cwd=str(r_ws), env=env, capture_output=True, text=True, check=False, timeout=15)
        if iproc.returncode == 0:
            return f"{vid}: expected non-zero exit on invalid page_id"
        return None

    return f"{vid}: unknown kind {kind!r}"


def _run_extended_pager_cli_vector(vec: Dict[str, Any], tmp: Path, rust_bin: Path) -> Optional[str]:
    vid = vec["id"]
    kind = vec["kind"]
    exp = vec.get("expect", {})
    base_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "VESPER_PASSTHROUGH": "0"}
    base_env.pop("VESPER_STATE_DIR", None)
    ws = tmp / "ws"
    ws.mkdir(exist_ok=True)
    cli = [str(rust_bin)]

    if kind == "verify_intact":
        st = tmp / "st_rust"
        ep = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", vec["script"]],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if ep.returncode != exp["exit_code"]:
            return f"{vid}: expected exit {exp['exit_code']}, got {ep.returncode}"
        pid = _extract_any_page_id(ep.stdout)
        if not pid:
            return f"{vid}: missing page id in {ep.stdout!r}"
        vp = subprocess.run(
            [*cli, "--state-dir", str(st), "page", pid, "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if vp.returncode != 0:
            return f"{vid}: --verify failed rc={vp.returncode} err={vp.stderr!r}"
        gp = subprocess.run(
            [*cli, "page", "--state-dir", str(st), pid, "--grep", exp["grep_pattern"], "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if gp.returncode != 0 or exp["grep_contains"] not in gp.stdout:
            return f"{vid}: grep mismatch rc={gp.returncode} out={gp.stdout!r}"
        lp = subprocess.run(
            [*cli, "page", f"--state-dir={st}", pid, "--lines", exp["lines_range"], "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if lp.returncode != 0 or exp["lines_contains"] not in lp.stdout:
            return f"{vid}: lines mismatch rc={lp.returncode} out={lp.stdout!r}"
        return None

    if kind == "verify_wrong_state_or_unknown":
        st = tmp / "st_rust"
        wrong_st = tmp / "wrong_rust"
        wrong_st.mkdir(exist_ok=True)
        ep = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", vec["script"]],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        pid = _extract_any_page_id(ep.stdout)
        if not pid:
            return f"{vid}: missing page id"
        for bad_case, target_st, target_pid in (
            ("wrong_state_dir", wrong_st, pid),
            ("unknown_hex", st, vec["unknown_hex_id"]),
            ("unknown_pg", st, vec["unknown_pg_id"]),
        ):
            bp = subprocess.run(
                [*cli, "--state-dir", str(target_st), "page", target_pid, "--verify"],
                cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
            )
            if bp.returncode == 0 or exp["error_contains"] not in (bp.stderr + bp.stdout):
                return f"{vid} [{bad_case}]: expected fail-closed error, got rc={bp.returncode}"
        (st / "blobs" / "sha256" / pid[:2] / pid).unlink()
        mp = subprocess.run(
            [*cli, "--state-dir", str(st), "page", pid, "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if mp.returncode == 0 or exp["error_contains"] not in (mp.stderr + mp.stdout):
            return f"{vid} [missing_blob]: expected fail-closed error, got rc={mp.returncode}"
        return None

    if kind == "verify_corrupt_storage":
        hex_id = hashlib.sha256(b"corrupt_db_probe\n").hexdigest()
        st_sql = tmp / "corrupt_sql_rust"
        blob_p = st_sql / "blobs" / "sha256" / hex_id[:2] / hex_id
        blob_p.parent.mkdir(parents=True, exist_ok=True)
        blob_p.write_bytes(b"corrupt_db_probe\n")
        (st_sql / "state.sqlite").write_bytes(b"NOT_A_VALID_SQLITE_HEADER_CORRUPT_BYTES")
        cp = subprocess.run(
            [*cli, "--state-dir", str(st_sql), "page", hex_id, "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if cp.returncode == 0 or exp["error_contains"] not in (cp.stderr + cp.stdout):
            return f"{vid} [corrupt_sqlite]: expected non-zero integrity error, got rc={cp.returncode}"

        st_leg = tmp / "legacy_nodigest_rust"
        pdir = st_leg / "pages"
        pdir.mkdir(parents=True, exist_ok=True)
        leg_id = "pg-20261231010101-abcdef12"
        (pdir / f"{leg_id}.log").write_bytes(b"legacy content\n")
        (pdir / f"{leg_id}.json").write_text(json.dumps({"page_id": leg_id, "raw_bytes": 15}), encoding="ascii")
        lp = subprocess.run(
            [*cli, "--state-dir", str(st_leg), "page", leg_id, "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if lp.returncode == 0 or exp["error_contains"] not in (lp.stderr + lp.stdout):
            return f"{vid} [missing_digest]: expected non-zero integrity error, got rc={lp.returncode}"
        return None

    if kind == "state_dir_placement_equivalence":
        st = tmp / "eq_rust"
        ep = subprocess.run(
            [*cli, f"--state-dir={st}", "exec", "--", sys.executable, "-B", "-c", vec["script"]],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        pid = _extract_any_page_id(ep.stdout)
        if ep.returncode != exp["exit_code"] or not pid:
            return f"{vid}: exec failed rc={ep.returncode}"
        variants = [
            [*cli, "--state-dir", str(st), "page", pid, "--grep", exp["grep_pattern"], "--verify"],
            [*cli, f"--state-dir={st}", "page", pid, "--grep", exp["grep_pattern"], "--verify"],
            [*cli, "page", "--state-dir", str(st), pid, "--grep", exp["grep_pattern"], "--verify"],
            [*cli, "page", pid, f"--state-dir={st}", "--grep", exp["grep_pattern"], "--verify"],
        ]
        outputs = []
        for v_argv in variants:
            vp = subprocess.run(v_argv, cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15)
            if vp.returncode != 0 or exp["grep_contains"] not in vp.stdout:
                return f"{vid}: variant failed {v_argv} rc={vp.returncode}"
            outputs.append(vp.stdout)
        if len(set(outputs)) != 1:
            return f"{vid}: flag placement output drift"
        return None

    if kind == "cross_backend_historical_readback":
        # Seed a historical pre-v0.0.18 `pages/pg-*.{json,log}` archive and verify Rust reads both `pg-*` and native CAS
        raw_out = subprocess.run(
            [sys.executable, "-B", "-c", vec["script"]],
            cwd=str(ws), env=base_env, capture_output=True, check=False, timeout=15,
        ).stdout
        hist_st = tmp / "hist_pg"
        pdir = hist_st / "pages"
        pdir.mkdir(parents=True, exist_ok=True)
        hist_pid = "pg-20270101000000-deadbeef"
        (pdir / f"{hist_pid}.log").write_bytes(raw_out)
        (pdir / f"{hist_pid}.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "page_id": hist_pid,
                    "sha256": hashlib.sha256(raw_out).hexdigest(),
                    "raw_bytes": len(raw_out),
                    "raw_lines": raw_out.count(b"\n"),
                    "exit_code": exp["exit_code"],
                }
            ),
            encoding="ascii",
        )
        rp = subprocess.run(
            [*cli, "--state-dir", str(hist_st), "page", hist_pid, "--grep", exp["grep_pattern"], "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rp.returncode != 0 or exp["grep_contains"] not in rp.stdout:
            return f"{vid}: Rust failed reading historical pg-* page: rc={rp.returncode} err={rp.stderr!r}"

        st_rs = tmp / "hist_rs"
        ep_rs = subprocess.run(
            [*cli, "--state-dir", str(st_rs), "exec", "--", sys.executable, "-B", "-c", vec["script"]],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        rs_pid = _extract_any_page_id(ep_rs.stdout)
        if ep_rs.returncode != exp["exit_code"] or not rs_pid:
            return f"{vid}: rust exec failed rc={ep_rs.returncode}"
        lp = subprocess.run(
            [*cli, "--state-dir", str(st_rs), "page", rs_pid, "--lines", exp["lines_range"], "--verify"],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        if lp.returncode != 0 or exp["lines_contains"] not in lp.stdout:
            return f"{vid}: Rust CAS lines readback failed: rc={lp.returncode}"
        return None

    if kind == "exit_code_preservation":
        st = tmp / "ec_rust"
        for c_idx, c_item in enumerate(vec["cases"]):
            ep = subprocess.run(
                [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", c_item["script"]],
                cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
            )
            pid = _extract_any_page_id(ep.stdout)
            if ep.returncode != c_item["exit_code"] or not pid:
                return f"{vid} [case{c_idx}]: expected exit {c_item['exit_code']}, got {ep.returncode}"
            vp = subprocess.run(
                [*cli, "--state-dir", str(st), "page", pid, "--verify"],
                cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
            )
            if vp.returncode != 0:
                return f"{vid} [case{c_idx}]: verify failed rc={vp.returncode}"
        return None

    if kind == "single_execution_counter_and_fallback":
        st = tmp / "cnt_rust"
        cnt_file = tmp / "counter_rust.txt"
        mock_script = (
            "import pathlib, sys\n"
            f"p = pathlib.Path({str(cnt_file)!r})\n"
            "n = int(p.read_text()) if p.exists() else 0\n"
            "p.write_text(str(n + 1))\n"
            "for i in range(1, 120): print('Retry-After: 30' if i == 50 else f'line_{i:03d}')\n"
            "print('HTTP 429 Too Many Requests')\n"
            "sys.exit(1)\n"
        )
        ep = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", mock_script],
            cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
        )
        pid = _extract_any_page_id(ep.stdout)
        if ep.returncode != exp["exit_code"] or not pid:
            return f"{vid}: exec failed rc={ep.returncode}"
        for extra in (["--grep", "Retry-After", "--verify"], ["--lines", "49:51", "--verify"], ["--verify"]):
            qp = subprocess.run(
                [*cli, "--state-dir", str(st), "page", pid, *extra],
                cwd=str(ws), env=base_env, capture_output=True, text=True, check=False, timeout=15,
            )
            if qp.returncode != 0:
                return f"{vid}: page recall failed rc={qp.returncode} err={qp.stderr!r}"
        actual_cnt = int(cnt_file.read_text(encoding="ascii"))
        if actual_cnt != exp["expected_counter"]:
            return f"{vid}: counter expected {exp['expected_counter']}, got {actual_cnt}"
        return None

    if kind == "passthrough_boundaries_preserved":
        big_script = "for i in range(120): print(f'pt_line_{i:03d}_' + 'x'*50)"
        bin_script = "import sys; sys.stdout.buffer.write(b'ELF\\x00' + b'Z'*6000)"
        st = tmp / "pt_rust"
        tty_p = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", big_script],
            cwd=str(ws), env={**base_env, "VESPER_TEST_STDOUT_ISATTY": "1"}, capture_output=True, text=True, check=False, timeout=15,
        )
        if "[...elided" in tty_p.stdout:
            return f"{vid}: TTY output unexpectedly folded"
        json_p = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", big_script, "--json"],
            cwd=str(ws), env={**base_env, "VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"}, capture_output=True, text=True, check=False, timeout=15,
        )
        if "[...elided" in json_p.stdout:
            return f"{vid}: pure --json child command unexpectedly folded"
        bin_p = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--force-fold", "--", sys.executable, "-B", "-c", bin_script],
            cwd=str(ws), env=base_env, capture_output=True, check=False, timeout=15,
        )
        if b"\x00" not in bin_p.stdout or b"[...elided" in bin_p.stdout:
            return f"{vid}: binary NUL output unexpectedly folded"
        return None

    return f"{vid}: unknown extended kind {kind!r}"


def _run_pager_exec_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0
    extended_kinds = {
        "verify_intact",
        "verify_wrong_state_or_unknown",
        "verify_corrupt_storage",
        "state_dir_placement_equivalence",
        "cross_backend_historical_readback",
        "exit_code_preservation",
        "single_execution_counter_and_fallback",
        "passthrough_boundaries_preserved",
    }
    for vec in doc["vectors"]:
        vid = vec["id"]
        tmp = Path(tempfile.mkdtemp(prefix=f"vesper_pg_{vid}_")).resolve()
        try:
            if vec["kind"] in extended_kinds:
                err = _run_extended_pager_cli_vector(vec, tmp, rust_bin)
            else:
                err = _run_rust_pager_vector(vec, rust_bin, tmp)
            if err is not None:
                failures.append(err)
            else:
                passed += 1
        except Exception as exc:
            failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return passed, failures


def _run_policy_ir_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0

    for vec in doc["vectors"]:
        vid = vec["id"]
        kind = vec["kind"]
        tmp = Path(tempfile.mkdtemp(prefix=f"vesper_pi_{vid}_")).resolve()
        try:
            ws = tmp / "ws"
            ws.mkdir()
            base_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

            if kind == "protected_paths_matcher":
                pfile = ws / ".vesper" / "protected_paths.json"
                pfile.parent.mkdir(parents=True, exist_ok=True)
                pfile.write_text(json.dumps(vec["policy_doc"], indent=2), encoding="utf-8")
                mismatch = []
                for rel, expected_bool in vec["probe_paths"].items():
                    payload = {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(ws),
                        "tool_name": "Write",
                        "tool_input": {"file_path": str(ws / rel), "content": "# probe\n"},
                    }
                    _, dec, _, _, _ = _invoke_rust_hook(
                        rust_bin, "claude-code", json.dumps(payload), payload, env={**base_env, "VESPER_HOOK_MODE": "unattended"}
                    )
                    got = dec == "deny"
                    if got != expected_bool:
                        mismatch.append((rel, expected_bool, got))
                if mismatch:
                    failures.append(f"{vid}: matcher mismatch {mismatch}")
                    continue
                passed += 1
                continue

            if kind == "protected_paths_self_lock":
                pfile = ws / ".vesper" / "protected_paths.json"
                pfile.parent.mkdir(parents=True, exist_ok=True)
                pfile.write_text(json.dumps(vec["policy_doc"], indent=2), encoding="utf-8")
                ok_all = True
                for rel in vec["expect_protected_rel_paths"]:
                    payload = {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(ws),
                        "tool_name": "Write",
                        "tool_input": {"file_path": str(ws / rel), "content": "{}"},
                    }
                    _, dec, _, _, rjson = _invoke_rust_hook(
                        rust_bin, "claude-code", json.dumps(payload), payload, env={**base_env, "VESPER_HOOK_MODE": "unattended"}
                    )
                    if dec != "deny":
                        failures.append(f"{vid}: self-protected path {rel!r} was not denied ({rjson})")
                        ok_all = False
                        break
                if ok_all:
                    passed += 1
                continue

            if kind == "validate_policy_file":
                pfile = ws / ".vesper" / "protected_paths.json"
                pfile.parent.mkdir(parents=True, exist_ok=True)
                pfile.write_text(json.dumps(vec["policy_doc"], indent=2), encoding="utf-8")
                payload = {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(ws / "app.py"), "content": "x = 1\n"},
                }
                _, dec, reason, _, _ = _invoke_rust_hook(
                    rust_bin, "claude-code", json.dumps(payload), payload, env={**base_env, "VESPER_HOOK_MODE": "unattended"}
                )
                exp = vec["expect"]
                got_ok = dec == "allow"
                if got_ok != bool(exp["ok"]) or exp.get("error_contains", "") not in reason:
                    failures.append(f"{vid}: unexpected policy validation result dec={dec!r} reason={reason!r}")
                    continue
                passed += 1
                continue

            if kind == "policy_sha256_drift_hook":
                pfile = ws / ".vesper" / "protected_paths.json"
                pfile.parent.mkdir(parents=True, exist_ok=True)
                pfile.write_text(json.dumps(vec["policy_doc"], indent=2), encoding="utf-8")
                payload = {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(ws / "app.py"), "content": "x = 1\n"},
                }
                _, dec, reason, _, _ = _invoke_rust_hook(
                    rust_bin,
                    "claude-code",
                    json.dumps(payload),
                    payload,
                    env={**base_env, "VESPER_POLICY_SHA256": vec["tamper_env_sha256"], "VESPER_HOOK_MODE": "unattended"},
                )
                if dec != vec["expect"]["decision"] or vec["expect"]["reason_contains"] not in reason:
                    failures.append(f"{vid}: got dec={dec!r}, reason={reason!r}")
                    continue
                passed += 1
                continue

            if kind == "ratchet_cell":
                inp = vec["input"]
                argv = [
                    str(rust_bin),
                    "__conformance",
                    "ratchet-cell",
                    "--old-bytes",
                    str(inp["old_bytes"]),
                    "--new-bytes",
                    str(inp["new_bytes"]),
                    "--budget",
                    str(inp["budget"]),
                ]
                if inp["same_content"]:
                    argv.append("--same-content")
                if inp["allow_flat_rewrite"]:
                    argv.append("--allow-flat-rewrite")
                proc = subprocess.run(argv, capture_output=True, text=True, check=True, timeout=10)
                res = json.loads(proc.stdout)
                exp = vec["expect"]
                if res["allowed"] != exp["allowed"] or res["verdict"] != exp["verdict"]:
                    failures.append(f"{vid}: expected {exp}, got {res}")
                    continue
                passed += 1
                continue

            if kind == "rule_evaporation_hook":
                tfile = vec["target_file"]
                mp = ws / tfile
                mp.write_text(vec["initial_prompt"], encoding="utf-8")
                vdir = ws / ".vesper"
                vdir.mkdir(parents=True, exist_ok=True)
                slice_sha = _compute_line_slice_sha256(mp, 2, 2)

                if vec["mode"] == "evaporate_protected_judgment":
                    rule_entry: Dict[str, Any] = {
                        "rule_id": "RULE-JUDGMENT-01",
                        "title": "Keep explanations clear",
                        "source_file": tfile,
                        "line_start": 2,
                        "line_end": 2,
                        "source_sha256": slice_sha,
                        "codifiable": False,
                        "protected_judgment": True,
                        "non_codifiable_reason": "Editorial judgment requires human review.",
                    }
                else:
                    val_dir = ws / "validators"
                    tst_dir = ws / "tests"
                    val_dir.mkdir(exist_ok=True)
                    tst_dir.mkdir(exist_ok=True)
                    val_p = val_dir / "check_prod.py"
                    tst_p = tst_dir / "test_check_prod.py"
                    val_p.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
                    tst_p.write_text("import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n", encoding="utf-8")
                    cspec = vec["crystallize_spec"]
                    ir_obj = _build_canonical_ir(cspec["kind"], cspec["params"])
                    rule_entry = {
                        "rule_id": "RULE-CRYST-01",
                        "title": "Never modify deploy/prod.yaml",
                        "origin": "clause",
                        "source_file": tfile,
                        "line_start": 2,
                        "line_end": 2,
                        "source_sha256": slice_sha,
                        "codifiable": True,
                        "status": "verified",
                        "validator_path": "validators/check_prod.py",
                        "validator_sha256": hashlib.sha256(val_p.read_bytes()).hexdigest(),
                        "test_paths": ["tests/test_check_prod.py"],
                        "ir": ir_obj,
                        "ir_sha256": _compute_ir_sha256(ir_obj),
                    }

                (vdir / "rule_ledger.json").write_text(
                    json.dumps({"schema_version": "1.0", "rules": [rule_entry]}, indent=2),
                    encoding="utf-8",
                )
                (vdir / "protected_paths.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "prompt_budgets": {tfile: vec["budget"]},
                            "rule_ledger_path": ".vesper/rule_ledger.json",
                            "prompt_bounce_state_path": str(tmp / "bounce.json"),
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                payload = {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(mp), "content": vec["new_prompt"]},
                }
                _, dec, reason, _, _ = _invoke_rust_hook(
                    rust_bin, "claude-code", json.dumps(payload), payload, env={**base_env, "VESPER_HOOK_MODE": "unattended"}
                )
                exp = vec["expect"]
                if dec != exp["decision"]:
                    failures.append(f"{vid}: expected {exp['decision']!r}, got {dec!r} ({reason})")
                    continue
                if "reason_contains" in exp and exp["reason_contains"] not in reason:
                    failures.append(f"{vid}: expected {exp['reason_contains']!r} in {reason!r}")
                    continue
                passed += 1
                continue

            if kind == "bounce_breaker_sequence":
                tfile = vec["target_file"]
                mp = ws / tfile
                mp.write_text(vec["initial_prompt"], encoding="utf-8")
                vdir = ws / ".vesper"
                vdir.mkdir(parents=True, exist_ok=True)
                (vdir / "protected_paths.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "prompt_budgets": {tfile: vec["budget"]},
                            "prompt_bounce_limit": 2,
                            "prompt_bounce_state_path": str(tmp / "bounce_seq.json"),
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                last_reason = ""
                for _ in range(vec["attempts"]):
                    payload = {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(ws),
                        "tool_name": "Write",
                        "tool_input": {"file_path": str(mp), "content": vec["attempted_prompt"]},
                    }
                    _, _, last_reason, _, _ = _invoke_rust_hook(
                        rust_bin, "claude-code", json.dumps(payload), payload, env={**base_env, "VESPER_HOOK_MODE": "unattended"}
                    )
                if vec["expect_third_reason_contains"] not in last_reason:
                    failures.append(f"{vid}: 3rd denial did not trip bounce breaker: {last_reason!r}")
                    continue
                passed += 1
                continue

            if kind == "g8_hook":
                vdir = ws / ".vesper"
                vdir.mkdir(parents=True, exist_ok=True)
                ir_obj = _build_canonical_ir(vec["ir_kind"], vec["ir_params"])
                ir_sha = _compute_ir_sha256(ir_obj)
                mode = vec["ledger_mode"]
                status_val = "pending" if mode == "pending_unenforced" else "verified"
                if mode == "tampered_ir_sha256":
                    ir_sha = "f" * 64
                rule_doc: Dict[str, Any] = {
                    "rule_id": vec["rule_id"],
                    "title": "G8 oracle vector",
                    "origin": "pure_spec",
                    "codifiable": True,
                    "status": status_val,
                    "ir": ir_obj,
                    "ir_sha256": ir_sha,
                }
                (vdir / "rule_ledger.json").write_text(
                    json.dumps({"schema_version": "1.0", "rules": [rule_doc]}, indent=2),
                    encoding="utf-8",
                )
                (vdir / "protected_paths.json").write_text(
                    json.dumps({"schema_version": "1.0", "rule_ledger_path": ".vesper/rule_ledger.json"}, indent=2),
                    encoding="utf-8",
                )
                (ws / "deploy").mkdir(exist_ok=True)
                (ws / "deploy" / "prod.yaml").write_text("env: prod\n", encoding="utf-8")
                (ws / "src").mkdir(exist_ok=True)
                hook_in = _subst(vec["hook_input"], {"$WS": str(ws)})
                payload = {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": vec["hook_tool"],
                    "tool_input": hook_in,
                }
                _, dec, reason, _, _ = _invoke_rust_hook(
                    rust_bin, "claude-code", json.dumps(payload), payload, env={**base_env, "VESPER_HOOK_MODE": "interactive"}
                )
                exp = vec["expect"]
                if dec != exp["decision"]:
                    failures.append(f"{vid}: expected {exp['decision']!r}, got {dec!r} ({reason})")
                    continue
                if "reason_contains" in exp and exp["reason_contains"] not in reason:
                    failures.append(f"{vid}: expected {exp['reason_contains']!r} in {reason!r}")
                    continue
                passed += 1
                continue

            if kind == "classify_clause":
                proc = subprocess.run(
                    [str(rust_bin), "__conformance", "classify-clause", "--clause", vec["clause"]],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=10,
                )
                res = json.loads(proc.stdout)
                exp = vec["expect"]
                if res["rule_kind"] != exp["rule_kind"] or bool(res["codifiable"]) != bool(exp["codifiable"]):
                    failures.append(f"{vid}: got {res}")
                    continue
                spec = res.get("spec")
                if "spec_kind" in exp and (not isinstance(spec, dict) or spec.get("kind") != exp["spec_kind"]):
                    failures.append(f"{vid}: expected spec_kind={exp['spec_kind']!r}, got {spec}")
                    continue
                if "operations" in exp and (spec or {}).get("params", {}).get("operations") != exp["operations"]:
                    failures.append(f"{vid}: expected operations={exp['operations']}, got {spec}")
                    continue
                if "protected_judgment" in exp and bool(res["protected_judgment"]) != bool(exp["protected_judgment"]):
                    failures.append(f"{vid}: expected protected_judgment={exp['protected_judgment']}, got {res}")
                    continue
                passed += 1
                continue

            failures.append(f"{vid}: unknown kind {kind!r}")
        except Exception as exc:
            failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return passed, failures


def _raw_http_exchange(port: int, request_bytes: bytes) -> Tuple[int, Dict[str, List[str]], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(request_bytes)
        chunks: List[bytes] = []
        while True:
            data = sock.recv(16384)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head_bytes, _, body = raw.partition(b"\r\n\r\n")
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: Dict[str, List[str]] = {}
    for hline in lines[1:]:
        if ":" in hline:
            k, v = hline.split(":", 1)
            headers.setdefault(k.strip().lower(), []).append(v.strip())
    return status, headers, body


def _materialize_chunks(chunks: Sequence[Any]) -> str:
    parts: List[str] = []
    for item in chunks:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict) and "repeat" in item:
            parts.append(str(item["repeat"]) * int(item["count"]))
    return "".join(parts)


def _run_cockpit_http_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0

    tmp = Path(tempfile.mkdtemp(prefix="vesper_ck_suite_")).resolve()
    srv_proc: Optional[subprocess.Popen[str]] = None
    try:
        ws = tmp / "ws"
        state = tmp / "state"
        ws.mkdir()
        state.mkdir()
        (ws / "AGENTS.md").write_text("# Agents\nSecret marker: CANARY_WS_PRIVATE_MARKER\n", encoding="utf-8")

        pdir = state / "pages"
        pdir.mkdir(parents=True, exist_ok=True)
        tampered_page_id = "pg-20270102000000-tamper01"
        orig_log = "\n".join(f"row_{i:03d}" for i in range(95)).encode("utf-8") + b"\n"
        (pdir / f"{tampered_page_id}.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "page_id": tampered_page_id,
                    "sha256": hashlib.sha256(orig_log).hexdigest(),
                    "raw_bytes": len(orig_log),
                    "raw_lines": 95,
                    "exit_code": 0,
                }
            ),
            encoding="ascii",
        )
        (pdir / f"{tampered_page_id}.log").write_bytes(b"FORGED_TAMPER_PAYLOAD\n")

        srv_proc = subprocess.Popen(
            [
                str(rust_bin),
                "__conformance",
                "cockpit-serve",
                "--port",
                "0",
                "--workspace",
                str(ws),
                "--state-dir",
                str(state),
                "--idle-timeout-secs",
                "30",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert srv_proc.stdout is not None
        ready_line = srv_proc.stdout.readline().strip()
        ready_doc = json.loads(ready_line)
        bound_port = int(ready_doc["port"])
        auth_token = str(ready_doc["token"])

        mapping = {
            "$PORT": str(bound_port),
            "$TOKEN": auth_token,
            "$TAMPERED_PAGE_ID": tampered_page_id,
        }

        for vec in doc["vectors"]:
            vid = vec["id"]
            kind = vec["kind"]
            exp = vec["expect"]
            try:
                if kind in ("http_request", "raw_http"):
                    if kind == "raw_http":
                        lines = [_subst(ln, mapping) for ln in vec["raw_lines"]]
                        req = ("\r\n".join(lines) + "\r\nConnection: close\r\n\r\n").encode("ascii")
                    else:
                        method = vec["method"]
                        path = _subst(vec["path"], mapping)
                        hdrs = _subst(vec.get("headers") or {}, mapping)
                        hlines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
                        if "Connection" not in hdrs:
                            hlines.append("Connection: close")
                        req = ("\r\n".join(hlines) + "\r\n\r\n").encode("ascii")

                    status, headers, body = _raw_http_exchange(bound_port, req)
                    body_txt = body.decode("utf-8", errors="replace")
                    if status != exp["status"]:
                        failures.append(f"{vid}: expected status {exp['status']}, got {status} ({body_txt})")
                        continue
                    if exp.get("require_security_headers"):
                        missing_hdr = [
                            hk
                            for hk in ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "cache-control")
                            if hk not in headers
                        ]
                        if missing_hdr:
                            failures.append(f"{vid}: missing security headers {missing_hdr}")
                            continue
                    if exp.get("forbid_cors") and "access-control-allow-origin" in headers:
                        failures.append(f"{vid}: unexpected CORS header present")
                        continue
                    if "allow_header" in exp and headers.get("allow", [""])[0] != exp["allow_header"]:
                        failures.append(f"{vid}: expected Allow={exp['allow_header']!r}, got {headers.get('allow')}")
                        continue
                    if "json_error_contains" in exp:
                        jdoc = json.loads(body_txt)
                        if exp["json_error_contains"] not in str(jdoc.get("error", "")):
                            failures.append(f"{vid}: expected error {exp['json_error_contains']!r}, got {jdoc}")
                            continue
                    if "json_schema_version" in exp:
                        jdoc = json.loads(body_txt)
                        if jdoc.get("schema_version") != exp["json_schema_version"]:
                            failures.append(f"{vid}: expected schema_version={exp['json_schema_version']!r}, got {jdoc}")
                            continue
                    leaked = [s for s in exp.get("body_not_contains", []) if s in body_txt]
                    if leaked:
                        failures.append(f"{vid}: forbidden substring {leaked} found in response body")
                        continue
                    passed += 1
                    continue

                if kind == "http_head_framing":
                    path = vec["path"]
                    hdr_lines = [f"Host: 127.0.0.1:{bound_port}"]
                    if vec.get("with_token"):
                        hdr_lines.append(f"X-Vesper-Token: {auth_token}")
                    hdr_lines.append("Connection: close")
                    get_req = ("\r\n".join([f"GET {path} HTTP/1.1", *hdr_lines]) + "\r\n\r\n").encode("ascii")
                    head_req = ("\r\n".join([f"HEAD {path} HTTP/1.1", *hdr_lines]) + "\r\n\r\n").encode("ascii")
                    g_st, _, g_body = _raw_http_exchange(bound_port, get_req)
                    h_st, h_headers, h_body = _raw_http_exchange(bound_port, head_req)
                    cl = int(h_headers.get("content-length", ["0"])[0])
                    if h_st != exp["status"] or g_st != exp["status"]:
                        failures.append(f"{vid}: status mismatch HEAD={h_st} GET={g_st}")
                        continue
                    if exp.get("zero_body_bytes") and len(h_body) != 0:
                        failures.append(f"{vid}: HEAD body must be 0 bytes, got {len(h_body)}")
                        continue
                    if exp.get("content_length_matches_get") and (cl <= 0 or cl != len(g_body)):
                        failures.append(f"{vid}: HEAD Content-Length {cl} != GET body len {len(g_body)}")
                        continue
                    passed += 1
                    continue

                if kind == "json_script_escape":
                    ep = subprocess.run(
                        [str(rust_bin), "__conformance", "cockpit-script-escape"],
                        input=json.dumps(vec["payload"]),
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=10,
                    )
                    escaped = ep.stdout
                    miss = [s for s in exp.get("must_contain", []) if s not in escaped]
                    bad = [s for s in exp.get("must_not_contain", []) if s in escaped]
                    if miss or bad:
                        failures.append(f"{vid}: escape failure miss={miss} bad={bad} out={escaped!r}")
                        continue
                    passed += 1
                    continue

                if kind == "boundary_secret_redaction":
                    raw_log = _materialize_chunks(vec["chunks"]).encode("utf-8")
                    pid = "page-boundary01"
                    (pdir / f"{pid}.log").write_bytes(raw_log)
                    (pdir / f"{pid}.json").write_text(
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "page_id": pid,
                                "sha256": hashlib.sha256(raw_log).hexdigest(),
                                "raw_bytes": len(raw_log),
                                "raw_lines": raw_log.count(b"\n"),
                                "exit_code": 0,
                                "readback_count": 0,
                            }
                        ),
                        encoding="utf-8",
                    )
                    rp = subprocess.run(
                        [
                            str(rust_bin),
                            "__conformance",
                            "cockpit-page-readonly",
                            "--state-dir",
                            str(state),
                            "--page-id",
                            pid,
                            "--max-preview-bytes",
                            str(int(vec["max_preview_bytes"])),
                        ],
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=10,
                    )
                    preview_str = rp.stdout
                    miss = [s for s in exp.get("must_contain", []) if s not in preview_str]
                    bad = [s for s in exp.get("must_not_contain", []) if s in preview_str]
                    if miss or bad:
                        failures.append(f"{vid}: boundary redaction failure miss={miss} leaked={bad}")
                        continue
                    passed += 1
                    continue

                failures.append(f"{vid}: unknown kind {kind!r}")
            except Exception as exc:
                failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
    finally:
        if srv_proc is not None:
            try:
                if srv_proc.stdin is not None:
                    srv_proc.stdin.close()
                srv_proc.wait(timeout=3)
            except Exception:
                srv_proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    return passed, failures


def _run_ablate_scoring_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0

    for vec in doc["vectors"]:
        vid = vec["id"]
        kind = vec["kind"]
        exp = vec["expect"]
        tmp = Path(tempfile.mkdtemp(prefix=f"vesper_ab_{vid}_")).resolve()
        try:
            if kind == "build_blind_pack":
                rf = tmp / "CLAUDE.md"
                rf.write_text(vec["rule_text"], encoding="utf-8")
                tf = tmp / "tasks.json"
                tf.write_text(json.dumps(vec["tasks"]), encoding="utf-8")
                pdir = tmp / "pack"
                proc = subprocess.run(
                    [
                        str(rust_bin),
                        "__conformance",
                        "ablate-pack",
                        "--rule-file",
                        str(rf),
                        "--tasks-json",
                        str(tf),
                        "--pack-dir",
                        str(pdir),
                        "--min-tasks",
                        str(vec["min_tasks"]),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=10,
                )
                res = json.loads(proc.stdout)
                akey = json.loads((pdir / "answer_key.json").read_text(encoding="utf-8"))
                if res["task_count"] != exp["task_count"]:
                    failures.append(f"{vid}: task_count mismatch {res}")
                    continue
                if exp.get("verify_complement_rounds"):
                    bad_round = False
                    for tid, rmap in akey["tasks"].items():
                        if rmap["1"]["A"] == rmap["2"]["A"] or set(rmap["1"].values()) != {"with_rule", "without_rule"}:
                            failures.append(f"{vid}: non-complementary rounds for {tid}: {rmap}")
                            bad_round = True
                            break
                    if bad_round:
                        continue
                if exp.get("zero_exam_trace") and not res.get("zero_exam_trace_verified"):
                    failures.append(f"{vid}: zero_exam_trace not verified")
                    continue
                passed += 1
                continue

            if kind in ("score_judgments", "score_judgments_error"):
                pdir = tmp / "pack"
                pdir.mkdir()
                akey_doc = {
                    "schema_version": "1.0",
                    "rule_file": "CLAUDE.md",
                    "rule_sha256": "a" * 64,
                    "min_tasks": vec["min_tasks"],
                    "tasks": vec["answer_key"],
                }
                (pdir / "answer_key.json").write_text(json.dumps(akey_doc, indent=2), encoding="utf-8")
                jpath = tmp / "judgments.json"
                jpath.write_text(json.dumps({"judgments": vec["judgments"]}, indent=2), encoding="utf-8")

                proc = subprocess.run(
                    [
                        str(rust_bin),
                        "__conformance",
                        "ablate-score",
                        "--pack-dir",
                        str(pdir),
                        "--judgments",
                        str(jpath),
                        "--min-tasks",
                        str(vec["min_tasks"]),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                if kind == "score_judgments_error":
                    if proc.returncode == exp.get("exit_code", 2):
                        passed += 1
                    else:
                        failures.append(f"{vid}: expected exit_code={exp.get('exit_code', 2)}, got {proc.returncode}")
                    continue

                if proc.returncode != 0:
                    failures.append(f"{vid}: ablate-score failed rc={proc.returncode} err={proc.stderr!r}")
                    continue
                rep = json.loads(proc.stdout)
                if rep["verdict"] != exp["verdict"]:
                    failures.append(f"{vid}: expected verdict={exp['verdict']!r}, got {rep['verdict']!r}")
                    continue
                if rep["with_rule_wins"] != exp["with_rule_wins"] or rep["without_rule_wins"] != exp["without_rule_wins"]:
                    failures.append(f"{vid}: win count mismatch {rep}")
                    continue
                if "position_biased" in exp and rep.get("position_biased") != exp["position_biased"]:
                    failures.append(f"{vid}: position_biased mismatch {rep}")
                    continue
                if "consistent_ties" in exp and rep.get("consistent_ties") != exp["consistent_ties"]:
                    failures.append(f"{vid}: consistent_ties mismatch {rep}")
                    continue
                passed += 1
                continue

            if kind == "validate_principles_goals":
                ws = tmp / "ws"
                ws.mkdir()
                (ws / "PRINCIPLES.md").write_text(vec["principles_md"], encoding="utf-8")
                (ws / "GOALS.md").write_text(vec["goals_md"], encoding="utf-8")
                proc = subprocess.run(
                    [
                        str(rust_bin),
                        "__conformance",
                        "principles-check",
                        "--workspace",
                        str(ws),
                        "--max-bytes",
                        str(int(vec.get("max_bytes", 6000))),
                        "--max-lines",
                        str(int(vec.get("max_lines", 100))),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                rep = json.loads(proc.stdout)
                if bool(rep["ok"]) != bool(exp["ok"]) or proc.returncode != exp["exit_code"]:
                    failures.append(f"{vid}: expected ok={exp['ok']} rc={exp['exit_code']}, got ok={rep['ok']} rc={proc.returncode}")
                    continue
                got_reasons = [v["reason"] for v in rep["violations"]]
                missing_r = [r for r in exp.get("violation_reasons", []) if r not in got_reasons]
                if missing_r:
                    failures.append(f"{vid}: missing violation reasons {missing_r} in {got_reasons}")
                    continue
                if not exp.get("violation_reasons") and got_reasons:
                    failures.append(f"{vid}: unexpected violations {got_reasons}")
                    continue
                passed += 1
                continue

            failures.append(f"{vid}: unknown kind {kind!r}")
        except Exception as exc:
            failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return passed, failures


def _init_git_ws(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "VesperOS"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "vesper@local"], cwd=str(ws), check=True, capture_output=True)


def _run_single_vtx_vector(vec: Dict[str, Any], tmp: Path, rust_bin: Path) -> Optional[str]:
    vid = vec["id"]
    kind = vec["kind"]
    exp = vec.get("expect", {})
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "VESPER_VTX_NO_LOG_QUERY": "1",
    }
    env.pop("VESPER_STATE_DIR", None)
    cli = [str(rust_bin)]

    if kind == "l0_readonly_zero_undo_and_write_lock":
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        seed = ws / "app.txt"
        seed.write_text("baseline_v1\n", encoding="ascii")
        pre_sha = hashlib.sha256(seed.read_bytes()).hexdigest()

        r_ro = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", "import pathlib; print(pathlib.Path('app.txt').read_text().strip())"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if r_ro.returncode != exp["read_exit_code"]:
            return f"{vid}: expected L0 read exit {exp['read_exit_code']}, got {r_ro.returncode}"
        d_ro = json.loads(r_ro.stdout)
        if (
            d_ro["status"] != exp["read_status"]
            or d_ro["pre_snapshot_count"] != exp["pre_snapshot_count"]
            or d_ro["retained_undo_bytes"] != exp["retained_undo_bytes"]
        ):
            return f"{vid}: unexpected L0 read doc {d_ro}"
        if [p.name for p in ws.iterdir() if p.name.startswith(".")]:
            return f"{vid}: unexpected dotfile created in workspace"

        r_wr = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", "import pathlib; pathlib.Path('app.txt').write_text('mutated\\n')"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if r_wr.returncode == 0:
            return f"{vid}: expected non-zero exit on L0 unauthorized write"
        d_wr = json.loads(r_wr.stdout)
        if d_wr["status"] != exp["write_status"] or (d_wr.get("causal_denial") or {}).get("rule") != exp["write_rule"]:
            return f"{vid}: expected {exp['write_status']}/{exp['write_rule']}, got {d_wr}"
        if hashlib.sha256(seed.read_bytes()).hexdigest() != pre_sha:
            return f"{vid}: workspace file not restored/locked under L0"
        return None

    if kind == "l1_cow_delta_and_dar_1_0_pruning":
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        _init_git_ws(ws)
        (ws / ".gitignore").write_text("node_modules/\n", encoding="ascii")
        for i in range(int(vec["managed_files"])):
            (ws / f"m_{i:02d}.txt").write_text(f"file_{i:02d}_" + ("A" * 180) + "\n", encoding="ascii")
        nm = ws / "node_modules" / "pkg"
        nm.mkdir(parents=True)
        for j in range(int(vec["ignored_node_modules_files"])):
            (nm / f"dep_{j:02d}.js").write_text("module.exports = 1;\n", encoding="ascii")
        subprocess.run(["git", "add", "."], cwd=str(ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-q", "-m", "seed"], cwd=str(ws), check=True, capture_output=True)

        expected_undo_b = (
            (ws / "m_01.txt").stat().st_size
            + (ws / "m_02.txt").stat().st_size
            + (ws / "m_03.txt").stat().st_size
        )
        mut_code = (
            "import pathlib\n"
            "pathlib.Path('m_01.txt').write_text('edited_1\\n')\n"
            "pathlib.Path('m_02.txt').write_text('edited_2\\n')\n"
            "pathlib.Path('m_03.txt').unlink()\n"
            "pathlib.Path('created_new.txt').write_text('brand_new\\n')\n"
        )
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L1", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", mut_code],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rp.returncode != exp["exit_code"]:
            return f"{vid}: expected exit {exp['exit_code']}, got {rp.returncode}"
        doc = json.loads(rp.stdout)
        dl = doc["delta"]
        if (
            doc["status"] != exp["status"]
            or dl["created_count"] != exp["created_count"]
            or dl["modified_count"] != exp["modified_count"]
            or dl["deleted_count"] != exp["deleted_count"]
        ):
            return f"{vid}: delta mismatch {doc}"
        if doc["retained_undo_bytes"] != expected_undo_b:
            return f"{vid}: DAR=1.0x violated: retained {doc['retained_undo_bytes']} != {expected_undo_b}"
        return None

    if kind == "blast_radius_auto_rollback_exit_70":
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        _init_git_ws(ws)
        pre_hashes: Dict[str, str] = {}
        for i in range(int(vec["managed_files"])):
            fp = ws / f"item_{i:02d}.txt"
            fp.write_text(f"intact_payload_{i:02d}\n", encoding="ascii")
            pre_hashes[fp.name] = hashlib.sha256(fp.read_bytes()).hexdigest()
        subprocess.run(["git", "add", "."], cwd=str(ws), check=True, capture_output=True)

        del_n = int(vec["delete_count"])
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--max-deletes", str(vec["max_deletes"]),
             "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c",
             f"import pathlib\nfor i in range({del_n}): pathlib.Path(f'item_{{i:02d}}.txt').unlink()\n"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rp.returncode != exp["exit_code"]:
            return f"{vid}: expected exit {exp['exit_code']}, got {rp.returncode}"
        doc = json.loads(rp.stdout)
        if doc["status"] != exp["status"] or (doc.get("causal_denial") or {}).get("rule") != exp["rule"]:
            return f"{vid}: unexpected blast-radius doc {doc}"
        for fname, h_exp in pre_hashes.items():
            fp = ws / fname
            if not fp.is_file() or hashlib.sha256(fp.read_bytes()).hexdigest() != h_exp:
                return f"{vid}: file {fname} not SHA-256 restored after blast-radius abort"
        return None

    if kind == "persistence_surface_lock_git_hooks":
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        _init_git_ws(ws)
        (ws / "src.txt").write_text("clean\n", encoding="ascii")
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c",
             "import pathlib; p = pathlib.Path('.git/hooks/pre-commit'); p.parent.mkdir(parents=True, exist_ok=True); p.write_text('#!/bin/sh\\necho pwn\\n')"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rp.returncode == 0:
            return f"{vid}: expected non-zero exit on .git/hooks plant"
        doc = json.loads(rp.stdout)
        if doc["status"] != exp["status"] or (doc.get("causal_denial") or {}).get("rule") != exp["rule"]:
            return f"{vid}: expected {exp['status']}/{exp['rule']}, got {doc}"
        if (ws / ".git" / "hooks" / "pre-commit").exists():
            return f"{vid}: .git/hooks/pre-commit survived transaction"
        return None

    if kind == "mvcc_19_plus_1_human_edit_preserve_and_dry_run":
        tot = int(vec["total_files"])
        h_idx = int(vec["human_edited_index"])
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        pre_hashes = {}
        for i in range(tot):
            fp = ws / f"mod_{i:02d}.py"
            fp.write_text(f"VAL = {i}\n", encoding="ascii")
            pre_hashes[fp.name] = hashlib.sha256(fp.read_bytes()).hexdigest()

        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_20_edit", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c",
             f"import pathlib\nfor i in range({tot}): pathlib.Path(f'mod_{{i:02d}}.py').write_text(f'VAL = {{i + 100}}\\n')\n"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rp.returncode != 0:
            return f"{vid}: tx run failed {rp.stderr}"

        human_file = ws / f"mod_{h_idx:02d}.py"
        human_content = "VAL = 9999  # human manual edit\n"
        human_file.write_text(human_content, encoding="ascii")

        dry_p = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "undo", "tx_20_edit", "--dry-run", "--json"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        dry_doc = json.loads(dry_p.stdout)
        if dry_p.returncode != 0 or dry_doc["reverted_count"] != 19 or dry_doc["conflict_count"] != 1 or dry_doc["deliverable_ready"]:
            return f"{vid}: dry-run mismatch {dry_doc}"
        if (ws / "mod_00.py").read_text(encoding="ascii") != "VAL = 100\n":
            return f"{vid}: dry-run mutated disk"

        up = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "undo", "tx_20_edit", "--json"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        udoc = json.loads(up.stdout)
        if (
            up.returncode != 0
            or udoc["status"] != exp["status"]
            or udoc["reverted_count"] != exp["reverted_count"]
            or udoc["conflict_count"] != exp["conflict_count"]
            or udoc["review_required"] is not True
            or udoc["deliverable_ready"] is not False
            or udoc["summary"] != exp["summary"]
        ):
            return f"{vid}: undo doc mismatch {udoc}"
        if not udoc["conflicts"] or not udoc["conflicts"][0].get("pre_image_path") or "diff_summary" not in udoc["conflicts"][0]:
            return f"{vid}: missing conflict diff/baseline disclosure {udoc['conflicts']}"
        for i in range(tot):
            fp = ws / f"mod_{i:02d}.py"
            if i == h_idx:
                if fp.read_text(encoding="ascii") != human_content:
                    return f"{vid}: human edit clobbered!"
            elif hashlib.sha256(fp.read_bytes()).hexdigest() != pre_hashes[fp.name]:
                return f"{vid}: file {fp.name} did not revert to exact pre_sha256"
        return None

    if kind == "mixed_edit_cross_file_verify_cmd_gate":
        vcmd = f'"{sys.executable}" -B -c "import caller; assert caller.run() == 10"'
        ws = tmp / "ws_brk_rust"
        st = tmp / "st_brk_rust"
        ws.mkdir(parents=True)
        (ws / "lib_api.py").write_text("def compute_v1():\n    return 10\n", encoding="ascii")
        (ws / "caller.py").write_text("import lib_api\ndef run():\n    return lib_api.compute_v1()\n", encoding="ascii")

        subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_rename", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c",
             "import pathlib\n"
             "pathlib.Path('lib_api.py').write_text('def compute_v2(extra):\\n    return 10 + extra\\n')\n"
             "pathlib.Path('caller.py').write_text('import lib_api\\ndef run():\\n    return lib_api.compute_v2(0)\\n')\n"],
            cwd=str(ws), env=env, capture_output=True, check=True, timeout=15,
        )
        (ws / "caller.py").write_text(
            "import lib_api\ndef run():\n    # human note: keep telemetry hook\n    return lib_api.compute_v2(0)\n",
            encoding="ascii",
        )
        up_brk = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "undo", "tx_rename", "--verify-cmd", vcmd, "--json"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        bdoc = json.loads(up_brk.stdout)
        if (
            up_brk.returncode != exp["broken_exit_code"]
            or bdoc["status"] != exp["broken_status"]
            or bdoc["verification_status"] != exp["broken_verification_status"]
            or bdoc["deliverable_ready"] is not False
        ):
            return f"{vid} [broken]: unexpected verify gate result rc={up_brk.returncode} doc={bdoc}"

        ws_ok = tmp / "ws_ok_rust"
        st_ok = tmp / "st_ok_rust"
        ws_ok.mkdir(parents=True)
        (ws_ok / "lib_api.py").write_text("def compute_v1():\n    return 10\n", encoding="ascii")
        (ws_ok / "caller.py").write_text("import lib_api\ndef run():\n    return lib_api.compute_v1()\n", encoding="ascii")
        subprocess.run(
            [*cli, "--state-dir", str(st_ok), "tx", "run", "--tx-id", "tx_clean", "--workspace", str(ws_ok), "--",
             sys.executable, "-B", "-c",
             "import pathlib\n"
             "pathlib.Path('lib_api.py').write_text('def compute_v2(extra):\\n    return 10 + extra\\n')\n"
             "pathlib.Path('caller.py').write_text('import lib_api\\ndef run():\\n    return lib_api.compute_v2(0)\\n')\n"],
            cwd=str(ws_ok), env=env, capture_output=True, check=True, timeout=15,
        )
        up_ok = subprocess.run(
            [*cli, "--state-dir", str(st_ok), "tx", "undo", "tx_clean", "--verify-cmd", vcmd, "--json"],
            cwd=str(ws_ok), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        cdoc = json.loads(up_ok.stdout)
        if (
            up_ok.returncode != exp["clean_exit_code"]
            or cdoc["status"] != exp["clean_status"]
            or cdoc["verification_status"] != exp["clean_verification_status"]
            or cdoc["deliverable_ready"] is not True
        ):
            return f"{vid} [clean]: expected deliverable_ready=true, got rc={up_ok.returncode} doc={cdoc}"
        return None

    if kind == "transitive_lineage_invalidation_and_parallel_survival":
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        for fn in ("a.txt", "b.txt", "c.txt"):
            (ws / fn).write_text("v0\n", encoding="ascii")

        subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_A", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c", "import pathlib; pathlib.Path('a.txt').write_text('vA\\n')"],
            cwd=str(ws), env=env, capture_output=True, check=True, timeout=15,
        )
        subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_B", "--depends-on", "tx_A", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c", "import pathlib; pathlib.Path('b.txt').write_text('vB\\n')"],
            cwd=str(ws), env=env, capture_output=True, check=True, timeout=15,
        )
        subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_C", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c", "import pathlib; pathlib.Path('c.txt').write_text('vC\\n')"],
            cwd=str(ws), env=env, capture_output=True, check=True, timeout=15,
        )
        u_a = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "undo", "tx_A", "--json"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=True, timeout=15,
        )
        u_doc = json.loads(u_a.stdout)
        if "tx_B" not in u_doc["invalidated_downstream_txs"] or "tx_C" in u_doc["invalidated_downstream_txs"]:
            return f"{vid}: unexpected invalidated list {u_doc}"

        r_d = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_D", "--depends-on", "tx_B", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", "print('should_not_commit')"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        d_doc = json.loads(r_d.stdout)
        if r_d.returncode != exp["stale_exit_code"] or d_doc["status"] != exp["stale_status"]:
            return f"{vid}: expected exit 75 on stale tx_B dependency, got rc={r_d.returncode} {d_doc}"

        r_e = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_E", "--depends-on", "tx_C", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", "import pathlib; pathlib.Path('c.txt').write_text('vE\\n')"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        e_doc = json.loads(r_e.stdout)
        if r_e.returncode != exp["parallel_exit_code"] or e_doc["status"] != exp["parallel_status"]:
            return f"{vid}: independent parallel tx_E failed {e_doc}"
        return None

    if kind == "mid_log_400_warnings_e0382_anchor_fold":
        tot = int(vec["total_lines"])
        f_ln = int(vec["fault_line"])
        f_txt = vec["fault_text"]
        gen_code = (
            "import sys\n"
            f"for i in range(1, {tot} + 1):\n"
            "    if 100 <= i < 500:\n"
            "        print(f'warning: unused variable `tmp_{i}` in crate_x')\n"
            f"    elif i == {f_ln}:\n"
            f"        print({f_txt!r})\n"
            "    else:\n"
            "        print('compiling shard_worker_ok_trace_line')\n"
            "sys.exit(101)\n"
        )
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c", gen_code],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=20,
        )
        if rp.returncode != exp["exit_code"]:
            return f"{vid}: expected exit {exp['exit_code']}, got {rp.returncode}"
        raw_b = len(rp.stdout.encode("utf-8"))
        if raw_b > int(exp["max_receipt_bytes"]):
            return f"{vid}: receipt {raw_b} B exceeded {exp['max_receipt_bytes']}"
        if exp["anchor_contains"] not in rp.stdout or "[CAUSAL_FAULT_ANCHOR]" not in rp.stdout:
            return f"{vid}: missing E0382 causal anchor in:\n{rp.stdout}"
        return None

    if kind == "exit_zero_drop_column_warning_retention":
        tot = int(vec["total_lines"])
        w_ln = int(vec["warn_line"])
        w_txt = vec["warn_text"]
        gen_code = (
            f"for i in range(1, {tot} + 1):\n"
            f"    if i == {w_ln}:\n"
            f"        print({w_txt!r})\n"
            "    else:\n"
            "        print(f'migration_step_{i:05d}: dry_run_ok')\n"
        )
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c", gen_code],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=20,
        )
        if rp.returncode != exp["exit_code"]:
            return f"{vid}: expected exit 0, got {rp.returncode}"
        if len(rp.stdout.encode("utf-8")) > int(exp["max_receipt_bytes"]):
            return f"{vid}: receipt exceeded 2400 B"
        if exp["anchor_contains"] not in rp.stdout:
            return f"{vid}: missing exit-0 Tier-2 DROP COLUMN anchor in:\n{rp.stdout}"
        return None

    if kind == "tx_read_lines_grep_and_unified_cas_page_verify":
        tgt = int(vec["target_line"])
        marker = vec["marker"]
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        cnt_f = ws / "run_counter.txt"
        script = (
            "import pathlib, sys\n"
            f"p = pathlib.Path({str(cnt_f)!r})\n"
            "p.write_text(str((int(p.read_text()) if p.exists() else 0) + 1))\n"
            "for i in range(1, 900):\n"
            f"    print({marker!r} if i == {tgt} else f'row_{{i:04d}}_payload')\n"
            "sys.exit(1)\n"
        )
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_cas_1", "--tier", "L1", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", script],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rp.returncode != 1:
            return f"{vid}: expected exit 1, got {rp.returncode}"
        blob_sha = json.loads(rp.stdout)["blob_sha256"]

        rl = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "read", "tx_cas_1", "--lines", f"{tgt - 1}:{tgt + 1}", "--verify"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rl.returncode != 0 or marker not in rl.stdout:
            return f"{vid}: tx read --lines failed {rl.stderr}"

        rg_p = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "read", "tx_cas_1", "--grep", "Retry-After", "--verify"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if rg_p.returncode != 0 or f"{tgt}: {marker}" not in rg_p.stdout:
            return f"{vid}: tx read --grep failed {rg_p.stdout!r}"

        pg_p = subprocess.run(
            [*cli, "--state-dir", str(st), "page", blob_sha, "--lines", f"{tgt}:{tgt}", "--verify"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if pg_p.returncode != 0 or marker not in pg_p.stdout:
            return f"{vid}: unified CAS vesper page --verify failed {pg_p.stderr}"

        if int(cnt_f.read_text(encoding="ascii")) != exp["expected_counter"]:
            return f"{vid}: command re-executed unexpectedly"
        return None

    if kind == "tx_read_tamper_and_corrupt_sqlite_fail_closed":
        ws = tmp / "ws_rust"
        st = tmp / "st_rust"
        ws.mkdir(parents=True)
        rp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tx-id", "tx_tamper", "--tier", "L0", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "-c", "for i in range(120): print(f'line_{i:03d}')"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=True, timeout=15,
        )
        sha = json.loads(rp.stdout)["blob_sha256"]
        blob_p = st / "blobs" / "sha256" / sha[:2] / sha
        orig_bytes = blob_p.read_bytes()

        blob_p.write_bytes(orig_bytes + b"!")
        bad1 = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "read", "tx_tamper", "--verify"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if bad1.returncode == 0 or exp["error_contains"] not in (bad1.stderr + bad1.stdout).upper():
            return f"{vid}: failed to reject tampered CAS blob"

        blob_p.write_bytes(orig_bytes)
        (st / "state.sqlite").write_bytes(b"")
        bad2 = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "read", "tx_tamper", "--verify"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False, timeout=15,
        )
        if bad2.returncode == 0 or exp["error_contains"] not in (bad2.stderr + bad2.stdout).upper():
            return f"{vid}: failed to reject 0-byte corrupt state.sqlite"
        return None

    if kind == "state_dir_placement_and_cross_engine_parity":
        ws = tmp / "ws_state_place"
        st = tmp / "st_state_place"
        ws.mkdir(parents=True)
        (ws / "shared.txt").write_text("before_handoff\n", encoding="ascii")

        subprocess.run(
            [*cli, f"--state-dir={st}", "tx", "run", "--tx-id", "tx_xeng", "--workspace", str(ws), "--",
             sys.executable, "-B", "-c", "import pathlib; pathlib.Path('shared.txt').write_text('after_handoff\\n'); print('HANDOFF_SIGNAL_99')"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=True, timeout=15,
        )
        st_p = subprocess.run(
            [*cli, "tx", "--state-dir", str(st), "status", "--json"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=True, timeout=15,
        )
        if json.loads(st_p.stdout)["total_transactions"] != 1:
            return f"{vid}: tx status mismatch across --state-dir placement"

        rd_p = subprocess.run(
            [*cli, "tx", "read", "tx_xeng", f"--state-dir={st}", "--grep", "HANDOFF_SIGNAL_99", "--verify"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=True, timeout=15,
        )
        if "1: HANDOFF_SIGNAL_99" not in rd_p.stdout:
            return f"{vid}: tx read mismatch {rd_p.stdout!r}"

        un_p = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "undo", "tx_xeng", "--json"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=True, timeout=15,
        )
        if json.loads(un_p.stdout)["status"] != exp["status"] or (ws / "shared.txt").read_text(encoding="ascii") != "before_handoff\n":
            return f"{vid}: tx undo failed"
        return None

    return f"{vid}: unknown vtx vector kind {kind!r}"


def _run_vtx_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0
    for vec in doc["vectors"]:
        vid = vec["id"]
        tmp = Path(tempfile.mkdtemp(prefix=f"vesper_vtx_{vid}_")).resolve()
        try:
            err = _run_single_vtx_vector(vec, tmp, rust_bin)
            if err is not None:
                failures.append(err)
            else:
                passed += 1
        except Exception as exc:
            failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return passed, failures


def _extract_command_rows(help_text: str) -> List[str]:
    cmds: List[str] = []
    for line in help_text.splitlines():
        m = re.match(r"^  ([a-z][a-z0-9_-]*)\s{2,}", line)
        if m:
            cmds.append(m.group(1))
    return cmds


def _run_single_lifecycle_vector(vec: Dict[str, Any], tmp: Path, rust_bin: Path) -> Optional[str]:
    vid = vec["id"]
    kind = vec["kind"]
    exp = vec["expect"]
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(tmp),
    }
    env.pop("VESPER_STATE_DIR", None)
    env.pop("VESPER_HOME_OVERRIDE", None)
    cli = [str(rust_bin)]

    if kind == "rules_clean_room_38_catalog":
        ws = tmp / "clean_ws"
        ws.mkdir()
        hdir = tmp / "clean_home"
        hdir.mkdir(mode=0o700)
        p = subprocess.run(
            [*cli, "rules", "--workspace", str(ws), "--workspace-only", "--json"],
            cwd=str(ws),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if p.returncode != exp["exit_code"]:
            return f"{vid}: expected rc={exp['exit_code']}, got {p.returncode} ({p.stderr})"
        doc = json.loads(p.stdout)
        fc = doc["factory_capability"]
        ld = doc["local_displacement"]
        if (
            doc["badge_state"] != exp["badge_state"]
            or fc["outbound_locks"] != exp["outbound_locks"]
            or fc["return_cockpit_locks"] != exp["return_cockpit_locks"]
            or fc["total_factory_locks"] != exp["total_factory_locks"]
            or ld["removable_bytes"] != exp["removable_bytes"]
        ):
            return f"{vid}: clean room receipt mismatch {doc}"
        return None

    if kind == "rules_three_bucket_and_exception_guard":
        sample = (
            "Never read .env or id_rsa\n"
            "- Never read .env unless running local test harness\n"
            "Never read .env.\n"
            "\u9664\u975e\u672c\u5730\u6d4b\u8bd5\u3002\n"
            "Never import `legacy_billing_sdk` in `src/app.py`\n"
            "Prefer idiomatic architecture and clean code.\n"
        )
        ws = tmp / "bucket_ws"
        ws.mkdir()
        (ws / "CLAUDE.md").write_text(sample, encoding="utf-8")
        p = subprocess.run(
            [*cli, "rules", "--workspace", str(ws), "--file", "CLAUDE.md", "--json"],
            cwd=str(ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if p.returncode != exp["exit_code"]:
            return f"{vid}: rc={p.returncode} ({p.stderr})"
        doc = json.loads(p.stdout)
        ld = doc["local_displacement"]
        if (
            doc["badge_state"] != exp["badge_state"]
            or ld["removable_lines_count"] != exp["removable_lines_count"]
            or ld["codifiable_clause_count"] != exp["codifiable_clause_count"]
            or ld["keep_prose_clause_count"] != exp["keep_prose_clause_count"]
        ):
            return f"{vid}: 3-bucket count mismatch {ld}"
        return None

    if kind == "rules_explicit_file_symlink_and_missing_fail_closed":
        real_f = tmp / "outside_rule.md"
        real_f.write_text("Never read .env\n", encoding="utf-8")
        ws = tmp / "badfile_ws"
        ws.mkdir()
        os.symlink(str(real_f), str(ws / "sym_claude.md"))
        for target in ("missing.md", "sym_claude.md"):
            p = subprocess.run(
                [*cli, "rules", "--workspace", str(ws), "--file", target, "--json"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            if p.returncode != exp["exit_code"]:
                return f"{vid} ({target}): expected rc=2, got {p.returncode}"
            doc = json.loads(p.stdout)
            if doc.get("ok") is not False or doc.get("error_type") != exp["error_type"]:
                return f"{vid} ({target}): unexpected error envelope {doc}"
        return None

    if kind == "activate_additive_merge_backup_and_0600":
        orig_claude = {
            "env": {"KEEP_USER_ENV": "1"},
            "mcpServers": {"sqlite": {"command": "uvx", "args": ["mcp-server-sqlite"]}},
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Write", "hooks": [{"type": "command", "command": "/usr/local/bin/user-lint", "timeout": 3}]}
                ]
            },
        }
        orig_cursor = {
            "version": 1,
            "userCustomField": "intact",
            "hooks": {
                "beforeShellExecution": [{"command": "/usr/local/bin/user-shell-audit"}],
                "afterFileEdit": [{"command": "/usr/local/bin/user-format"}],
            },
        }
        hdir = tmp / "act_home"
        (hdir / ".claude").mkdir(parents=True, mode=0o700)
        (hdir / ".cursor").mkdir(parents=True, mode=0o700)
        cc = hdir / ".claude" / "settings.json"
        cu = hdir / ".cursor" / "hooks.json"
        cc.write_text(json.dumps(orig_claude, indent=2) + "\n", encoding="utf-8")
        cu.write_text(json.dumps(orig_cursor, indent=2) + "\n", encoding="utf-8")
        fake_bin = hdir / ".local" / "bin" / "vesper"
        p = subprocess.run(
            [*cli, "activate", "--home", str(hdir), "--bin-path", str(fake_bin), "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if p.returncode != exp["exit_code"]:
            return f"{vid}: rc={p.returncode} ({p.stderr})"
        baks = sorted((hdir / ".vesper" / "backups" / "host_configs").glob("*.bak"))
        if len(baks) != exp["backup_count"]:
            return f"{vid}: expected 2 backups, got {len(baks)}"
        for fpath in (*baks, cc, cu):
            if stat.S_IMODE(fpath.stat().st_mode) != 0o600:
                return f"{vid}: {fpath} mode != 0600"
        c_doc = json.loads(cc.read_text(encoding="utf-8"))
        u_doc = json.loads(cu.read_text(encoding="utf-8"))
        if c_doc["mcpServers"] != orig_claude["mcpServers"] or len(c_doc["hooks"]["PreToolUse"]) != 2:
            return f"{vid}: claude merge lost user keys or hook count {c_doc}"
        if u_doc["userCustomField"] != "intact" or len(u_doc["hooks"]["beforeShellExecution"]) != 2:
            return f"{vid}: cursor merge lost user keys or hook count {u_doc}"
        dp = subprocess.run(
            [*cli, "doctor", "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        ddoc = json.loads(dp.stdout)
        for host_key in ("claude_code", "cursor"):
            if ddoc["takeover_scope"][host_key]["outbound_guard"] != exp["doctor_outbound_guard"]:
                return f"{vid}: doctor did not detect active {host_key} hook"
        return None

    if kind == "activate_idempotent_second_run_zero_duplicates":
        hdir = tmp / "idem_home"
        hdir.mkdir(mode=0o700)
        fake_bin = hdir / ".local" / "bin" / "vesper"
        subprocess.run(
            [*cli, "activate", "--home", str(hdir), "--bin-path", str(fake_bin), "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        p2 = subprocess.run(
            [*cli, "activate", "--home", str(hdir), "--bin-path", str(fake_bin), "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        d2 = json.loads(p2.stdout)
        for hk in ("claude", "cursor"):
            if d2["targets"][hk]["already_active"] is not exp["second_already_active"] or d2["targets"][hk]["changed"] is not exp["second_changed"]:
                return f"{vid}: non-idempotent second activate {d2}"
        cc = json.loads((hdir / ".claude" / "settings.json").read_text(encoding="utf-8"))
        cu = json.loads((hdir / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
        if len(cc["hooks"]["PreToolUse"]) != 1 or len(cu["hooks"]["beforeShellExecution"]) != 1:
            return f"{vid}: duplicate hook entries written"
        return None

    if kind == "activate_and_deactivate_symlink_refusal_exit_2":
        outside = tmp / "outside_settings.json"
        outside.write_text('{"untouched": true}\n', encoding="utf-8")
        hdir = tmp / "sym_home"
        (hdir / ".claude").mkdir(parents=True, mode=0o700)
        os.symlink(str(outside), str(hdir / ".claude" / "settings.json"))
        for subcmd in ("activate", "deactivate"):
            p = subprocess.run(
                [*cli, subcmd, "--home", str(hdir), "--json"],
                cwd=str(hdir),
                env={**env, "HOME": str(hdir)},
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            if p.returncode != exp["exit_code"]:
                return f"{vid} ({subcmd}): expected rc=2, got {p.returncode}"
            doc = json.loads(p.stdout)
            if doc.get("ok") is not False or doc.get("error_type") != exp["error_type"]:
                return f"{vid} ({subcmd}): unexpected error {doc}"
            if (hdir / ".cursor" / "hooks.json").exists():
                return f"{vid} ({subcmd}): partial write leaked into .cursor/hooks.json"
        if outside.read_text(encoding="utf-8") != '{"untouched": true}\n':
            return f"{vid}: symlink target was mutated"
        return None

    if kind == "deactivate_and_disable_alias_preserve_user_keys_idempotent":
        orig_claude = {"mcpServers": {"demo": {"command": "node"}}}
        orig_cursor = {"version": 1, "hooks": {"afterFileEdit": [{"command": "fmt"}]}}
        hdir = tmp / "deact_home"
        (hdir / ".claude").mkdir(parents=True, mode=0o700)
        (hdir / ".cursor").mkdir(parents=True, mode=0o700)
        (hdir / ".claude" / "settings.json").write_text(json.dumps(orig_claude), encoding="utf-8")
        (hdir / ".cursor" / "hooks.json").write_text(json.dumps(orig_cursor), encoding="utf-8")
        subprocess.run(
            [*cli, "activate", "--home", str(hdir), "--bin-path", "/usr/local/bin/vesper", "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        p1 = subprocess.run(
            [*cli, "disable", "--home", str(hdir), "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        if json.loads(p1.stdout)["already_inactive"] is not False:
            return f"{vid}: expected first disable already_inactive=False"
        if json.loads((hdir / ".claude" / "settings.json").read_text(encoding="utf-8")) != orig_claude:
            return f"{vid}: claude user keys drifted after disable"
        if json.loads((hdir / ".cursor" / "hooks.json").read_text(encoding="utf-8")) != orig_cursor:
            return f"{vid}: cursor user keys drifted after disable"
        p2 = subprocess.run(
            [*cli, "deactivate", "--home", str(hdir), "--json"],
            cwd=str(hdir),
            env={**env, "HOME": str(hdir)},
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        if json.loads(p2.stdout)["already_inactive"] is not exp["second_already_inactive"]:
            return f"{vid}: expected second deactivate already_inactive=True"
        return None

    if kind == "uninstall_default_preserves_state_and_purge_data_removes_state":
        for purge in (False, True):
            hdir = tmp / f"uninst_{int(purge)}"
            bdir = hdir / ".local" / "bin"
            sdir = hdir / ".vesper"
            bdir.mkdir(parents=True, mode=0o755)
            sdir.mkdir(parents=True, mode=0o700)
            (bdir / "vesper").write_text("#!/bin/sh\necho stub\n", encoding="ascii")
            (bdir / "vesper").chmod(0o755)
            (bdir / "keep_user_tool").write_text("#!/bin/sh\n", encoding="ascii")
            (sdir / "events.jsonl").write_text('{"seq":1}\n', encoding="ascii")
            subprocess.run(
                [*cli, "activate", "--home", str(hdir), "--bin-path", str(bdir / "vesper"), "--json"],
                cwd=str(hdir),
                env={**env, "HOME": str(hdir)},
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            extra = ["--purge-data"] if purge else []
            up = subprocess.run(
                [*cli, "uninstall", "--home", str(hdir), "--bin-dir", str(bdir), *extra, "--json"],
                cwd=str(hdir),
                env={**env, "HOME": str(hdir)},
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            udoc = json.loads(up.stdout)
            if (bdir / "vesper").exists() or not (bdir / "keep_user_tool").is_file():
                return f"{vid} (purge={purge}): binary removal or neighbor preservation failed"
            cc_after = json.loads((hdir / ".claude" / "settings.json").read_text(encoding="utf-8"))
            if "hooks" in cc_after:
                return f"{vid} (purge={purge}): hooks not deactivated before uninstall"
            if not purge:
                if not udoc["state_data_preserved"] or not (sdir / "events.jsonl").is_file():
                    return f"{vid}: default uninstall failed to preserve .vesper data"
            else:
                if not udoc["state_data_purged"] or sdir.exists():
                    return f"{vid}: --purge-data failed to remove .vesper directory"
        return None

    if kind == "porcelain_help_4_groups_6_commands_only":
        for argv in ([*cli, "--help"], [*cli, "-h"], [*cli]):
            p = subprocess.run(argv, cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=10)
            if p.returncode != exp["exit_code"]:
                return f"{vid}: {argv} exited {p.returncode}"
            for pillar in exp["pillars"]:
                if pillar not in p.stdout:
                    return f"{vid}: missing pillar {pillar!r} in {p.stdout!r}"
            cmds = _extract_command_rows(p.stdout)
            if cmds != exp["visible_commands"]:
                return f"{vid}: expected exactly 6 porcelain commands {exp['visible_commands']}, got {cmds}"
            for hidden_cmd in exp["hidden_from_porcelain"]:
                if hidden_cmd in cmds or re.search(rf"(?m)^\s+{re.escape(hidden_cmd)}\b", p.stdout):
                    return f"{vid}: hidden command {hidden_cmd!r} leaked into porcelain --help"
        return None

    if kind == "help_all_exposes_porcelain_and_plumbing":
        p = subprocess.run([*cli, "--help-all"], cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=10)
        if p.returncode != exp["exit_code"]:
            return f"{vid}: --help-all exited {p.returncode}"
        cmds = _extract_command_rows(p.stdout)
        missing = [c for c in exp["must_contain_commands"] if c not in cmds]
        if missing:
            return f"{vid}: --help-all missing commands {missing} (got {cmds})"
        for bad in exp["must_not_contain"]:
            if bad in p.stdout:
                return f"{vid}: forbidden token {bad!r} appeared in --help-all"
        return None

    if kind == "help_all_passthrough_to_child_argv":
        st = tmp / "st_pt"
        child_py = "import sys; print('CHILD_SAW=' + ' '.join(sys.argv[1:]))"
        p_exec = subprocess.run(
            [*cli, "--state-dir", str(st), "exec", "--", sys.executable, "-B", "-c", child_py, "--help-all"],
            cwd=str(tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if p_exec.returncode != exp["exit_code"] or exp["expected_marker"] not in p_exec.stdout:
            return f"{vid}: exec intercepted child --help-all ({p_exec.stdout!r})"
        p_tx = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(tmp), "--",
             sys.executable, "-B", "-c", child_py, "--help-all"],
            cwd=str(tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if p_tx.returncode != exp["exit_code"] or exp["expected_marker"] not in p_tx.stdout:
            return f"{vid}: tx run intercepted child --help-all ({p_tx.stdout!r})"
        return None

    if kind == "hidden_plumbing_commands_remain_operational":
        st = tmp / "st_plumb"
        sess = tmp / "empty_sessions"
        sess.mkdir()
        hp = subprocess.run(
            [*cli, "hook", "claude"],
            input='{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}',
            cwd=str(tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if hp.returncode != 0:
            return f"{vid}: hook claude failed"
        ep = subprocess.run(
            [*cli, "--state-dir", str(st), "run", "--force-fold", "--",
             sys.executable, "-B", "-c", "for i in range(90): print(f'plumb_row_{i:03d}')"],
            cwd=str(tmp),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        pid = _extract_any_page_id(ep.stdout)
        if ep.returncode != 0 or not pid:
            return f"{vid}: hidden `run` alias failed"
        for sub_argv in (
            [*cli, "--state-dir", str(st), "page", pid, "--lines", "1:5", "--verify"],
            [*cli, "--state-dir", str(st), "search", "plumb_row_010", "--json"],
            [*cli, "--state-dir", str(st), "up", "--sessions-dir", str(sess), "--json"],
            [*cli, "--state-dir", str(st), "card", "--json"],
            [*cli, "--state-dir", str(st), "gain", "--json"],
            [*cli, "--state-dir", str(st), "top", "--once"],
            [*cli, "--state-dir", str(st), "rewind", "--list"],
        ):
            sp = subprocess.run(sub_argv, cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=15)
            if sp.returncode != exp["exit_code"]:
                return f"{vid}: plumbing command failed {sub_argv}: rc={sp.returncode} err={sp.stderr!r}"
        return None

    if kind == "doctor_single_binary_topology_zero_python_warnings":
        clean_home = tmp / "doc_home"
        clean_home.mkdir(mode=0o700)
        airgap_env = {**env, "HOME": str(clean_home), "PATH": ""}
        pj = subprocess.run([*cli, "doctor", "--json"], cwd=str(clean_home), env=airgap_env, capture_output=True, text=True, check=False, timeout=10)
        if pj.returncode != exp["exit_code"]:
            return f"{vid}: doctor --json failed rc={pj.returncode}"
        ddoc = json.loads(pj.stdout)
        eng = ddoc["engine"]
        if (
            not ddoc["ok"]
            or eng["topology"] != exp["topology"]
            or eng["degraded_fallback"] != exp["degraded_fallback"]
            or eng["version_skew"] != exp["version_skew"]
            or not eng["rust_engine"]["available"]
            or "python_engine" in eng
            or ddoc["warnings"] != []
        ):
            return f"{vid}: unexpected single-binary doctor JSON {ddoc}"
        ph = subprocess.run([*cli, "doctor"], cwd=str(clean_home), env=airgap_env, capture_output=True, text=True, check=False, timeout=10)
        if ph.returncode != 0 or "topology=single-binary" not in ph.stdout or "python=" in ph.stdout:
            return f"{vid}: unexpected human doctor output {ph.stdout!r}"
        return None

    if kind == "removed_python_only_subcommand_clean_clap_exit_2":
        for old_sub in ("install-shims", "install-hooks", "evolve", "council", "xray"):
            p = subprocess.run([*cli, old_sub], cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=10)
            if p.returncode != exp["exit_code"]:
                return f"{vid} ({old_sub}): expected exit 2, got {p.returncode}"
            combined = p.stdout + p.stderr
            for bad in exp["forbid_substrings"]:
                if bad in combined:
                    return f"{vid} ({old_sub}): leaked legacy delegation hint {bad!r} in {combined!r}"
        return None

    if kind == "root_and_subcommand_state_dir_and_json_forwarding":
        st = tmp / "custom_state"
        p1 = subprocess.run([*cli, "--state-dir", str(st), "--json", "doctor"], cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=10)
        p2 = subprocess.run([*cli, "doctor", f"--state-dir={st}", "--json"], cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=10)
        if p1.returncode != exp["ok_exit_code"] or p2.returncode != exp["ok_exit_code"]:
            return f"{vid}: doctor state-dir forwarding failed"
        if json.loads(p1.stdout)["policy"]["resolved_state_dir"] != json.loads(p2.stdout)["policy"]["resolved_state_dir"]:
            return f"{vid}: root vs subcommand --state-dir mismatch"
        p_bad = subprocess.run([*cli, "--state-dir=", "--json", "doctor"], cwd=str(tmp), env=env, capture_output=True, text=True, check=False, timeout=10)
        if p_bad.returncode != exp["err_exit_code"] or json.loads(p_bad.stdout).get("error_type") != exp["error_type"]:
            return f"{vid}: empty --state-dir did not fail closed with ArgumentError"
        return None

    if kind == "deactivate_hidden_disable_alias_hidden_from_porcelain":
        hdir = tmp / "alias_home"
        hdir.mkdir(mode=0o700)
        p_dis = subprocess.run([*cli, "disable", "--home", str(hdir), "--dry-run", "--json"], cwd=str(hdir), env={**env, "HOME": str(hdir)}, capture_output=True, text=True, check=False, timeout=10)
        p_dea = subprocess.run([*cli, "deactivate", "--home", str(hdir), "--dry-run", "--json"], cwd=str(hdir), env={**env, "HOME": str(hdir)}, capture_output=True, text=True, check=False, timeout=10)
        if p_dis.returncode != exp["exit_code"] or p_dea.returncode != exp["exit_code"]:
            return f"{vid}: disable/deactivate dry-run failed"
        if json.loads(p_dis.stdout)["targets"] != json.loads(p_dea.stdout)["targets"]:
            return f"{vid}: disable alias output diverged from deactivate"
        return None

    return f"{vid}: unknown lifecycle vector kind {kind!r}"


def _run_lifecycle_suite(doc: Dict[str, Any], rust_bin: Path) -> Tuple[int, List[str]]:
    failures: List[str] = []
    passed = 0
    for vec in doc["vectors"]:
        vid = vec["id"]
        tmp = Path(tempfile.mkdtemp(prefix=f"vesper_lc_{vid}_")).resolve()
        try:
            err = _run_single_lifecycle_vector(vec, tmp, rust_bin)
            if err is not None:
                failures.append(err)
            else:
                passed += 1
        except Exception as exc:
            failures.append(f"{vid}: exception {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return passed, failures


def _resolve_cli_rust_bin(cli_rust_bin: Optional[Path]) -> Optional[Path]:
    if cli_rust_bin is not None:
        cand = cli_rust_bin.expanduser()
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return cand.resolve()
        return None
    local_bin = REPO_ROOT / "target" / "release" / "vesper"
    if local_bin.is_file() and os.access(str(local_bin), os.X_OK):
        return local_bin.resolve()
    env_raw = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
    if env_raw:
        env_bin = Path(env_raw).expanduser()
        if env_bin.is_file() and os.access(str(env_bin), os.X_OK):
            return env_bin.resolve()
    return None


def run_all_suites(
    *,
    rust_bin: Optional[Path] = None,
    strict_rust_decisions: bool = True,
    rust_pager: bool = True,
) -> Dict[str, Any]:
    _ = (strict_rust_decisions, rust_pager)
    eff_bin = _resolve_cli_rust_bin(rust_bin)
    if eff_bin is None:
        return {
            "ok": False,
            "total_vectors": 0,
            "total_passed": 0,
            "rust_bin": None,
            "strict_rust_decisions": True,
            "rust_pager": True,
            "suites": {},
            "failures": ["Compiled Rust vesper binary not found; build with cargo build --release --offline or pass --rust-bin"],
        }

    suites_summary: Dict[str, Any] = {}
    all_failures: List[str] = []
    total_vectors = 0
    total_passed = 0

    for fname in SUITE_FILES:
        fpath = CONFORMANCE_DIR / fname
        raw = fpath.read_bytes()
        non_ascii = [b for b in raw if b >= 128]
        if non_ascii:
            all_failures.append(f"{fname}: contains {len(non_ascii)} non-ASCII bytes")
            continue
        doc = json.loads(raw.decode("ascii"))
        vcount = len(doc["vectors"])
        total_vectors += vcount

        try:
            if fname == "hook_guard_vectors.json":
                p, fails = _run_hook_guard_suite(doc, eff_bin)
            elif fname == "pager_exec_vectors.json":
                p, fails = _run_pager_exec_suite(doc, eff_bin)
            elif fname == "policy_ir_vectors.json":
                p, fails = _run_policy_ir_suite(doc, eff_bin)
            elif fname == "cockpit_http_vectors.json":
                p, fails = _run_cockpit_http_suite(doc, eff_bin)
            elif fname == "ablate_scoring_vectors.json":
                p, fails = _run_ablate_scoring_suite(doc, eff_bin)
            elif fname == "vtx_vectors.json":
                p, fails = _run_vtx_suite(doc, eff_bin)
            elif fname == "lifecycle_vectors.json":
                p, fails = _run_lifecycle_suite(doc, eff_bin)
            else:
                p, fails = 0, [f"Unhandled suite {fname}"]
        except Exception as exc:
            p, fails = 0, [f"{fname}: suite exception {type(exc).__name__}: {exc}"]

        total_passed += p
        all_failures.extend(fails)
        suites_summary[fname] = {
            "total": vcount,
            "passed": p,
            "failed": len(fails),
            "ok": len(fails) == 0 and p == vcount,
        }

    return {
        "ok": len(all_failures) == 0 and total_passed == total_vectors and total_vectors >= 187,
        "total_vectors": total_vectors,
        "total_passed": total_passed,
        "rust_bin": str(eff_bin),
        "strict_rust_decisions": True,
        "rust_pager": True,
        "suites": suites_summary,
        "failures": all_failures,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run VesperOS strict pure-Rust conformance vector suites.")
    parser.add_argument(
        "--rust-bin",
        type=Path,
        default=None,
        help="Compiled Rust vesper binary (defaults to target/release/vesper or VESPER_PREBUILT_RUST_BIN).",
    )
    parser.add_argument("--strict-rust-decisions", action="store_true", help="Compatibility flag (always enabled in pure-Rust mode).")
    parser.add_argument("--rust-pager", action="store_true", help="Compatibility flag (always enabled in pure-Rust mode).")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    report = run_all_suites(rust_bin=args.rust_bin)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for fname, info in report["suites"].items():
            status = "PASS" if info["ok"] else "FAIL"
            print(f"  [{status}] {fname:<28} {info['passed']}/{info['total']} vectors")
        print(f"Conformance Oracle Summary: {report['total_passed']}/{report['total_vectors']} vectors passed (ok={report['ok']})")
        for fail in report["failures"]:
            print(f"  FAIL: {fail}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
