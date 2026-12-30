#!/usr/bin/env python3
"""VesperOS Constructive Self-Healing Arbiter (`03_guards/heal_arbiter.py`).

Motto: "An issue without a reproducible failure and a verifiable patch is not an issue."

Executes a deterministic 4-gate pipeline inside a disposable isolated `git worktree`:
  Gate 1 (Base Must Fail)      : `repro_cmd` on `base_ref` MUST exit non-zero, else DROPPED.
  Gate 2 (Patch Must Pass)     : `git apply --check` + `git apply` + `verify_cmd` == 0, else REJECTED.
  Gate 3 (Regression Must Pass): `regression_cmd` == 0, else REJECTED.
  Gate 4 (Revert Must Re-Fail) : `git apply -R` + `repro_cmd` MUST exit non-zero again, else REJECTED.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import time
from types import ModuleType
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union


def _load_kernel_adapters() -> ModuleType:
    alias = "vesper_kernel_adapters"
    if alias in sys.modules:
        return sys.modules[alias]
    adapter_path = Path(__file__).resolve().parents[1] / "02_kernel" / "adapters.py"
    spec = importlib.util.spec_from_file_location(alias, str(adapter_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load kernel adapters from {adapter_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


_adapters = _load_kernel_adapters()
BubblewrapSandboxRunner = _adapters.BubblewrapSandboxRunner
GitVcsUndoAdapter = _adapters.GitVcsUndoAdapter
MacOsSandboxExecRunner = _adapters.MacOsSandboxExecRunner
SandboxRunnerAdapter = _adapters.SandboxRunnerAdapter
SrtSandboxRunnerAdapter = _adapters.SrtSandboxRunnerAdapter
VcsUndoAdapter = _adapters.VcsUndoAdapter
default_sandbox_runner = _adapters.default_sandbox_runner

VALID_SANDBOX_FALLBACK_POLICIES: frozenset[str] = frozenset({"auto", "fail-closed", "allow-unsafe"})
VALID_RUNNER_NAMES: frozenset[str] = frozenset({"auto", "seatbelt", "bwrap", "srt"})


def _validate_immutable_paths(
    raw: Any,
    *,
    strict_list: bool = False,
    field_name: str = "immutable_paths",
) -> Tuple[str, ...]:
    """Validate immutable path / glob pattern entries strictly."""
    if raw is None and not strict_list:
        return ()
    if strict_list:
        if not isinstance(raw, list):
            raise ValueError(f"Field {field_name!r} must be a list of non-empty strings")
    else:
        if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
            raise ValueError(f"Field {field_name!r} must be a sequence of non-empty strings")

    cleaned: List[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or "\x00" in item or not item.strip():
            raise ValueError(
                f"Field {field_name!r} entries must be non-empty strings without null bytes"
            )
        norm = item.strip()
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return tuple(cleaned)


def _normalize_repo_posix(raw_path: str) -> str:
    fwd = raw_path.strip().replace("\\", "/")
    while fwd.startswith("./"):
        fwd = fwd[2:]
    fwd = fwd.lstrip("/")
    if not fwd:
        return ""
    return posixpath.normpath(fwd)


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob supporting `**`, `*`, `?`, and `[...]` identically on Python 3.9–3.12."""
    i = 0
    n = len(pattern)
    parts: List[str] = ["^"]
    while i < n:
        ch = pattern[i]
        if ch == "/" and i + 3 == n and pattern[i:] == "/**":
            parts.append("(?:/.*)?")
            i = n
        elif ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                j = i + 2
                while j < n and pattern[j] == "*":
                    j += 1
                if j < n and pattern[j] == "/":
                    parts.append("(?:.*/)?")
                    i = j + 1
                else:
                    parts.append(".*")
                    i = j
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(re.escape(ch))
                i += 1
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                elif body.startswith("^"):
                    body = "\\" + body
                parts.append("[" + body + "]")
                i = j + 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def match_immutable_path(
    rel_posix_path: str,
    pattern: str,
    *,
    case_insensitive: Optional[bool] = None,
    literal_only: bool = False,
) -> bool:
    """Return True if `rel_posix_path` matches an immutable exact path, dir prefix, or glob pattern."""
    norm_path = _normalize_repo_posix(rel_posix_path)
    if not norm_path:
        return False

    raw_pat = pattern.strip().replace("\\", "/")
    while raw_pat.startswith("./"):
        raw_pat = raw_pat[2:]
    raw_pat = raw_pat.lstrip("/")
    trailing_slash = raw_pat.endswith("/")
    pat_core = raw_pat.rstrip("/")
    if not pat_core:
        return False

    if case_insensitive is None:
        case_insensitive = sys.platform in ("darwin", "win32")

    cand = norm_path.casefold() if case_insensitive else norm_path
    pat_cmp = pat_core.casefold() if case_insensitive else pat_core
    pat_norm = posixpath.normpath(pat_cmp)

    # Always honor exact literal path match first (protects filenames containing `[`, `]`, `*`, or `?`).
    if cand == pat_norm:
        return True
    if literal_only:
        return False

    has_glob = any(ch in pat_cmp for ch in ("*", "?", "["))
    if not has_glob:
        return cand.startswith(pat_norm + "/")

    if trailing_slash and cand.startswith(pat_norm + "/"):
        return True

    if trailing_slash:
        pat_cmp = pat_cmp + "/**"
    return _glob_to_regex(pat_cmp).match(cand) is not None


def _parse_numstat_z(raw_bytes: bytes) -> List[str]:
    """Parse `git apply --numstat -z` output, capturing both old and new paths on renames/copies."""
    tokens = raw_bytes.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    paths: List[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        rec = tokens[i].decode("utf-8", errors="replace")
        parts = rec.split("\t", 2)
        if len(parts) == 3:
            path_part = parts[2]
            if path_part:
                paths.append(path_part)
                i += 1
            else:
                if i + 1 < n:
                    paths.append(tokens[i + 1].decode("utf-8", errors="replace"))
                if i + 2 < n:
                    paths.append(tokens[i + 2].decode("utf-8", errors="replace"))
                i += 3
        else:
            i += 1
    return paths


def _parse_porcelain_z(raw_bytes: bytes) -> List[str]:
    """Parse `git status --porcelain=v1 -z -uall`, capturing both new and old paths on renames/copies."""
    tokens = raw_bytes.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    paths: List[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        entry = tokens[i].decode("utf-8", errors="replace")
        if len(entry) >= 4:
            xy = entry[:2]
            first_path = entry[3:]
            if first_path:
                paths.append(first_path)
            if ("R" in xy or "C" in xy) and i + 1 < n:
                second_path = tokens[i + 1].decode("utf-8", errors="replace")
                if second_path:
                    paths.append(second_path)
                i += 2
                continue
        i += 1
    return paths


def _parse_diff_name_status_z(raw_bytes: bytes) -> List[str]:
    """Parse `git diff --name-status -z HEAD`, capturing both old and new paths on renames/copies."""
    tokens = raw_bytes.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    paths: List[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        status = tokens[i].decode("utf-8", errors="replace")
        if status.startswith(("R", "C")):
            if i + 1 < n:
                paths.append(tokens[i + 1].decode("utf-8", errors="replace"))
            if i + 2 < n:
                paths.append(tokens[i + 2].decode("utf-8", errors="replace"))
            i += 3
        else:
            if i + 1 < n:
                paths.append(tokens[i + 1].decode("utf-8", errors="replace"))
            i += 2
    return paths


def _collect_pre_apply_paths(wt_dir: Path, patch_path: Path) -> List[str]:
    proc = subprocess.run(
        ["git", "apply", "--numstat", "-z", str(patch_path.resolve())],
        cwd=str(wt_dir),
        capture_output=True,
        timeout=30.0,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return _parse_numstat_z(proc.stdout)


def _collect_post_apply_paths(wt_dir: Path) -> List[str]:
    collected: List[str] = []
    st_proc = subprocess.run(
        ["git", "status", "--porcelain=v1", "-z", "-uall"],
        cwd=str(wt_dir),
        capture_output=True,
        timeout=30.0,
        check=False,
    )
    if st_proc.returncode == 0:
        collected.extend(_parse_porcelain_z(st_proc.stdout))

    diff_proc = subprocess.run(
        ["git", "diff", "--name-status", "-z", "HEAD"],
        cwd=str(wt_dir),
        capture_output=True,
        timeout=30.0,
        check=False,
    )
    if diff_proc.returncode == 0:
        collected.extend(_parse_diff_name_status_z(diff_proc.stdout))
    return collected


def _find_immutable_violations(
    touched_paths: Sequence[str],
    immutable_patterns: Sequence[str],
    immutable_file_paths: Sequence[str],
) -> List[str]:
    violations: List[str] = []
    seen: set[str] = set()
    for raw_p in touched_paths:
        norm = _normalize_repo_posix(raw_p)
        if not norm or norm in seen:
            continue
        if any(match_immutable_path(norm, path, literal_only=True) for path in immutable_file_paths) or any(
            match_immutable_path(norm, pattern) for pattern in immutable_patterns
        ):
            seen.add(norm)
            violations.append(norm)
    return sorted(violations)


def resolve_sandbox_runner(runner_name: str = "auto") -> SandboxRunnerAdapter:
    """Resolve a named sandbox runner (`auto | seatbelt | bwrap | srt`)."""
    if runner_name == "auto":
        return default_sandbox_runner()
    if runner_name == "seatbelt":
        return MacOsSandboxExecRunner()
    if runner_name == "bwrap":
        return BubblewrapSandboxRunner()
    if runner_name == "srt":
        return SrtSandboxRunnerAdapter()
    raise ValueError(
        f"Invalid runner {runner_name!r}; expected one of {sorted(VALID_RUNNER_NAMES)}"
    )


@dataclasses.dataclass(frozen=True)
class Finding:
    """Structured constructive self-healing finding contract."""

    id: str
    claim: str
    repro_cmd: str
    patch_diff_path: str
    verify_cmd: str
    regression_cmd: str
    timeout_sec: float
    immutable_paths: Tuple[str, ...] = ()

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, object],
        base_dir: Optional[Path] = None,
    ) -> "Finding":
        if not isinstance(payload, Mapping):
            raise ValueError("Finding payload must be a JSON object")

        required_str_fields = (
            "id",
            "claim",
            "repro_cmd",
            "patch_diff_path",
            "verify_cmd",
            "regression_cmd",
        )
        extracted: Dict[str, str] = {}
        for key in required_str_fields:
            val = payload.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Missing or empty string field: {key!r}")
            extracted[key] = val.strip()

        raw_timeout = payload.get("timeout_sec")
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise ValueError("Field 'timeout_sec' must be a positive number")
        timeout_sec = float(raw_timeout)
        if timeout_sec <= 0:
            raise ValueError("Field 'timeout_sec' must be > 0")

        immutable_paths: Tuple[str, ...] = ()
        if "immutable_paths" in payload:
            immutable_paths = _validate_immutable_paths(
                payload["immutable_paths"],
                strict_list=True,
                field_name="immutable_paths",
            )

        patch_path = Path(extracted["patch_diff_path"])
        if not patch_path.is_absolute() and base_dir is not None:
            patch_path = (Path(base_dir).resolve() / patch_path).resolve()

        return cls(
            id=extracted["id"],
            claim=extracted["claim"],
            repro_cmd=extracted["repro_cmd"],
            patch_diff_path=str(patch_path),
            verify_cmd=extracted["verify_cmd"],
            regression_cmd=extracted["regression_cmd"],
            timeout_sec=timeout_sec,
            immutable_paths=immutable_paths,
        )


@dataclasses.dataclass(frozen=True)
class GateEvidence:
    """Execution telemetry and exit evidence for a single gate."""

    gate: str
    passed: bool
    exit_code: int
    duration_sec: float
    timed_out: bool = False
    detail: str = ""
    stdout_tail: str = ""
    stderr_tail: str = ""

    def to_dict(self) -> dict:
        return {
            "gate": self.gate,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "duration_sec": self.duration_sec,
            "timed_out": self.timed_out,
            "detail": self.detail,
            "stdout_tail": self.stdout_tail,
            "stderr_tail": self.stderr_tail,
        }


@dataclasses.dataclass(frozen=True)
class ArbiterDecision:
    """Final deterministic verdict emitted by HealArbiter."""

    finding_id: str
    verdict: str  # "ADOPTED" | "DROPPED" | "REJECTED"
    reason: str
    patch_sha256: Optional[str]
    base_revision: Optional[str]
    sandbox_no_net: bool
    total_duration_sec: float
    gates: Dict[str, dict]
    diagnostics: Optional[Dict[str, Any]] = None

    def to_dict(self) -> dict:
        out: Dict[str, Any] = {
            "finding_id": self.finding_id,
            "verdict": self.verdict,
            "reason": self.reason,
            "patch_sha256": self.patch_sha256,
            "base_revision": self.base_revision,
            "sandbox_no_net": self.sandbox_no_net,
            "total_duration_sec": self.total_duration_sec,
            "gates": self.gates,
        }
        if self.diagnostics is not None:
            out["diagnostics"] = self.diagnostics
        return out


def _tail(text: str, max_chars: int = 500) -> str:
    stripped = text.strip()
    if len(stripped) <= max_chars:
        return stripped
    return stripped[-max_chars:]


def _runner_supports_no_network(runner: SandboxRunnerAdapter) -> bool:
    probe = getattr(runner, "is_no_network_supported", None)
    if callable(probe):
        return bool(probe())
    avail = getattr(runner, "is_available", None)
    if callable(avail):
        return bool(avail())
    return False


class HealArbiter:
    """Deterministic 4-gate constructive self-healing arbiter."""

    def __init__(
        self,
        repo_dir: Union[str, Path],
        sandbox_no_net: Optional[bool] = None,
        vcs_adapter: Optional[VcsUndoAdapter] = None,
        runner_adapter: Optional[SandboxRunnerAdapter] = None,
        sandbox_fallback_policy: str = "auto",
        unattended: Optional[bool] = None,
        immutable_paths: Optional[Sequence[str]] = None,
        immutable_file_paths: Optional[Sequence[str]] = None,
    ) -> None:
        if not isinstance(sandbox_fallback_policy, str) or sandbox_fallback_policy not in VALID_SANDBOX_FALLBACK_POLICIES:
            raise ValueError(
                f"Invalid sandbox_fallback_policy {sandbox_fallback_policy!r}; "
                f"expected one of {sorted(VALID_SANDBOX_FALLBACK_POLICIES)}"
            )
        self.immutable_paths: Tuple[str, ...] = _validate_immutable_paths(
            immutable_paths,
            strict_list=False,
            field_name="immutable_paths",
        )
        self.immutable_file_paths = _validate_immutable_paths(
            immutable_file_paths,
            field_name="immutable_file_paths",
        )
        self.repo_dir = Path(repo_dir).resolve()
        self.sandbox_fallback_policy = sandbox_fallback_policy
        self.unattended = (
            bool(unattended)
            if unattended is not None
            else (os.environ.get("VESPER_RUN_MODE", "").strip().lower() == "unattended")
        )
        self.runner: SandboxRunnerAdapter = runner_adapter or default_sandbox_runner()
        supported = _runner_supports_no_network(self.runner)
        if sandbox_no_net is None:
            if supported:
                self.sandbox_no_net = True
            elif sandbox_fallback_policy == "fail-closed" or (
                sandbox_fallback_policy == "auto" and self.unattended
            ):
                runner_name = type(self.runner).__name__
                reason = (
                    "sandbox_fallback_policy='fail-closed'"
                    if sandbox_fallback_policy == "fail-closed"
                    else "unattended mode with sandbox_fallback_policy='auto'"
                )
                raise RuntimeError(
                    f"HealArbiter fail-closed ({reason}): {runner_name} live sandbox probe failed "
                    "in this environment (e.g. nested sandbox-exec rc=71 or missing Linux bwrap/userns). "
                    "Install/enable a working OS sandbox, or explicitly opt in to unsandboxed execution "
                    "with --sandbox-fallback allow-unsafe or --allow-network."
                )
            else:
                self.sandbox_no_net = False
        elif sandbox_no_net is True:
            if not supported:
                raise RuntimeError(
                    "sandbox_no_net=True was explicitly requested, but the configured runner "
                    "does not support network sandboxing in this environment (fail-closed)."
                )
            self.sandbox_no_net = True
        else:
            self.sandbox_no_net = False
        self.vcs: VcsUndoAdapter = vcs_adapter or GitVcsUndoAdapter(runner=self.runner)

    def evaluate(
        self,
        finding_input: Union[Finding, Mapping[str, object]],
        base_ref: str = "HEAD",
        finding_base_dir: Optional[Path] = None,
    ) -> ArbiterDecision:
        started = time.monotonic()
        gates: Dict[str, dict] = {}

        eff_finding_base = Path(finding_base_dir).expanduser().resolve() if finding_base_dir is not None else self.repo_dir
        raw_patch_diff_path: Optional[str] = None
        if isinstance(finding_input, Finding):
            finding = finding_input
            raw_patch_diff_path = finding.patch_diff_path
        else:
            try:
                raw_id = (
                    str(finding_input.get("id", "unknown"))
                    if isinstance(finding_input, Mapping)
                    else "unknown"
                )
                if isinstance(finding_input, Mapping) and isinstance(finding_input.get("patch_diff_path"), str):
                    raw_patch_diff_path = finding_input["patch_diff_path"].strip()
                finding = Finding.from_dict(
                    finding_input,
                    base_dir=eff_finding_base,
                )
            except ValueError as exc:
                return ArbiterDecision(
                    finding_id=raw_id,
                    verdict="REJECTED",
                    reason=f"invalid_finding_schema: {exc}",
                    patch_sha256=None,
                    base_revision=self.vcs.current_revision(self.repo_dir),
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

        patch_path = Path(finding.patch_diff_path)
        if not patch_path.is_absolute():
            patch_path = (self.repo_dir / patch_path).resolve()

        if not patch_path.is_file():
            raw_rel = raw_patch_diff_path or finding.patch_diff_path
            raw_p = Path(raw_rel)
            if raw_p.is_absolute():
                from_finding_dir = raw_p.resolve()
                from_repo_dir = raw_p.resolve()
            else:
                from_finding_dir = (eff_finding_base / raw_p).resolve()
                from_repo_dir = (self.repo_dir / raw_p).resolve()
            exists_finding = from_finding_dir.is_file()
            exists_repo = from_repo_dir.is_file()
            hint = (
                f"Patch diff not found via finding_base_dir: {str(from_finding_dir)!r} (exists={exists_finding}); "
                f"via repo_dir: {str(from_repo_dir)!r} (exists={exists_repo}). "
                "Remember: finding.patch_diff_path resolves relative to the finding file's directory (finding_base_dir), not repo_dir."
            )
            diagnostics = {
                "raw_patch_diff_path": raw_rel,
                "finding_base_dir": str(eff_finding_base),
                "repo_dir": str(self.repo_dir),
                "resolved_from_finding_dir": str(from_finding_dir),
                "exists_from_finding_dir": exists_finding,
                "resolved_from_repo_dir": str(from_repo_dir),
                "exists_from_repo_dir": exists_repo,
                "hint": hint,
            }
            return ArbiterDecision(
                finding_id=finding.id,
                verdict="DROPPED",
                reason="missing_or_empty_patch",
                patch_sha256=None,
                base_revision=self.vcs.current_revision(self.repo_dir),
                sandbox_no_net=self.sandbox_no_net,
                total_duration_sec=round(time.monotonic() - started, 6),
                gates=gates,
                diagnostics=diagnostics,
            )

        patch_bytes = patch_path.read_bytes()
        if not patch_bytes.strip():
            return ArbiterDecision(
                finding_id=finding.id,
                verdict="DROPPED",
                reason="missing_or_empty_patch",
                patch_sha256=None,
                base_revision=self.vcs.current_revision(self.repo_dir),
                sandbox_no_net=self.sandbox_no_net,
                total_duration_sec=round(time.monotonic() - started, 6),
                gates=gates,
            )

        patch_sha256 = hashlib.sha256(patch_bytes).hexdigest()
        base_revision = self.vcs.current_revision(self.repo_dir)

        workspace = self.vcs.create_isolated_workspace(
            self.repo_dir,
            base_ref=base_ref,
            prefix=f"vesper-heal-{finding.id}",
        )
        try:
            wt_dir = workspace.workspace_dir

            # -----------------------------------------------------------------
            # Gate 1: Base Must Fail (`repro_cmd` MUST return non-zero)
            # -----------------------------------------------------------------
            r1 = self.runner.run(
                finding.repro_cmd,
                cwd=wt_dir,
                timeout_sec=finding.timeout_sec,
                no_network=self.sandbox_no_net,
            )
            if r1.returncode == 0:
                gates["gate1_repro_red"] = GateEvidence(
                    gate="gate1_repro_red",
                    passed=False,
                    exit_code=0,
                    duration_sec=r1.duration_sec,
                    timed_out=False,
                    detail="repro_cmd exited 0 on unpatched base_ref",
                    stdout_tail=_tail(r1.stdout),
                    stderr_tail=_tail(r1.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="DROPPED",
                    reason="repro_did_not_fail",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            if r1.timed_out:
                gates["gate1_repro_red"] = GateEvidence(
                    gate="gate1_repro_red",
                    passed=False,
                    exit_code=r1.returncode,
                    duration_sec=r1.duration_sec,
                    timed_out=True,
                    detail="repro_cmd timed out on base_ref",
                    stdout_tail=_tail(r1.stdout),
                    stderr_tail=_tail(r1.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="gate1_repro_timeout",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            gates["gate1_repro_red"] = GateEvidence(
                gate="gate1_repro_red",
                passed=True,
                exit_code=r1.returncode,
                duration_sec=r1.duration_sec,
                timed_out=False,
                detail="defect deterministically reproduced on base_ref",
                stdout_tail=_tail(r1.stdout),
                stderr_tail=_tail(r1.stderr),
            ).to_dict()

            # -----------------------------------------------------------------
            # Gate 2: Patch Must Apply Cleanly, Respect immutable_paths, & Pass `verify_cmd`
            # -----------------------------------------------------------------
            g2_started = time.monotonic()
            effective_immutable: Tuple[str, ...] = tuple(
                dict.fromkeys((*self.immutable_paths, *finding.immutable_paths))
            )

            chk = self.vcs.check_patch(wt_dir, patch_path, reverse=False)
            if chk.returncode != 0:
                gates["gate2_patch_verify_green"] = GateEvidence(
                    gate="gate2_patch_verify_green",
                    passed=False,
                    exit_code=chk.returncode,
                    duration_sec=round(time.monotonic() - g2_started, 6),
                    detail="git apply --check failed",
                    stdout_tail=_tail(chk.stdout),
                    stderr_tail=_tail(chk.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="patch_check_failed",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            pre_touched: List[str] = []
            if effective_immutable or self.immutable_file_paths:
                pre_touched = _collect_pre_apply_paths(wt_dir, patch_path)
                pre_violations = _find_immutable_violations(
                    pre_touched, effective_immutable, self.immutable_file_paths
                )
                if pre_violations:
                    gates["gate2_patch_verify_green"] = GateEvidence(
                        gate="gate2_patch_verify_green",
                        passed=False,
                        exit_code=1,
                        duration_sec=round(time.monotonic() - g2_started, 6),
                        timed_out=False,
                        detail=f"patch touches immutable path(s): {', '.join(pre_violations)}",
                    ).to_dict()
                    return ArbiterDecision(
                        finding_id=finding.id,
                        verdict="REJECTED",
                        reason="PATCH_TOUCHES_IMMUTABLE",
                        patch_sha256=patch_sha256,
                        base_revision=base_revision,
                        sandbox_no_net=self.sandbox_no_net,
                        total_duration_sec=round(time.monotonic() - started, 6),
                        gates=gates,
                    )

            app = self.vcs.apply_patch(wt_dir, patch_path, reverse=False)
            if app.returncode != 0:
                gates["gate2_patch_verify_green"] = GateEvidence(
                    gate="gate2_patch_verify_green",
                    passed=False,
                    exit_code=app.returncode,
                    duration_sec=round(time.monotonic() - g2_started, 6),
                    detail="git apply failed",
                    stdout_tail=_tail(app.stdout),
                    stderr_tail=_tail(app.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="patch_apply_failed",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            if effective_immutable or self.immutable_file_paths:
                post_touched = _collect_post_apply_paths(wt_dir)
                post_violations = _find_immutable_violations(
                    [*pre_touched, *post_touched], effective_immutable, self.immutable_file_paths
                )
                if post_violations:
                    gates["gate2_patch_verify_green"] = GateEvidence(
                        gate="gate2_patch_verify_green",
                        passed=False,
                        exit_code=1,
                        duration_sec=round(time.monotonic() - g2_started, 6),
                        timed_out=False,
                        detail=f"patch touches immutable path(s): {', '.join(post_violations)}",
                    ).to_dict()
                    return ArbiterDecision(
                        finding_id=finding.id,
                        verdict="REJECTED",
                        reason="PATCH_TOUCHES_IMMUTABLE",
                        patch_sha256=patch_sha256,
                        base_revision=base_revision,
                        sandbox_no_net=self.sandbox_no_net,
                        total_duration_sec=round(time.monotonic() - started, 6),
                        gates=gates,
                    )

            r2 = self.runner.run(
                finding.verify_cmd,
                cwd=wt_dir,
                timeout_sec=finding.timeout_sec,
                no_network=self.sandbox_no_net,
            )
            g2_elapsed = round(time.monotonic() - g2_started, 6)
            if r2.returncode != 0 or r2.timed_out:
                gates["gate2_patch_verify_green"] = GateEvidence(
                    gate="gate2_patch_verify_green",
                    passed=False,
                    exit_code=r2.returncode,
                    duration_sec=g2_elapsed,
                    timed_out=r2.timed_out,
                    detail="verify_cmd failed after applying patch",
                    stdout_tail=_tail(r2.stdout),
                    stderr_tail=_tail(r2.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="verify_cmd_failed",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            gates["gate2_patch_verify_green"] = GateEvidence(
                gate="gate2_patch_verify_green",
                passed=True,
                exit_code=0,
                duration_sec=g2_elapsed,
                timed_out=False,
                detail="patch applied cleanly and verify_cmd exited 0",
                stdout_tail=_tail(r2.stdout),
                stderr_tail=_tail(r2.stderr),
            ).to_dict()

            # -----------------------------------------------------------------
            # Gate 3: Full Regression Suite Must Stay Green (`regression_cmd`)
            # -----------------------------------------------------------------
            r3 = self.runner.run(
                finding.regression_cmd,
                cwd=wt_dir,
                timeout_sec=finding.timeout_sec,
                no_network=self.sandbox_no_net,
            )
            if r3.returncode != 0 or r3.timed_out:
                gates["gate3_regression_green"] = GateEvidence(
                    gate="gate3_regression_green",
                    passed=False,
                    exit_code=r3.returncode,
                    duration_sec=r3.duration_sec,
                    timed_out=r3.timed_out,
                    detail="regression_cmd failed after patch",
                    stdout_tail=_tail(r3.stdout),
                    stderr_tail=_tail(r3.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="regression_cmd_failed",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            gates["gate3_regression_green"] = GateEvidence(
                gate="gate3_regression_green",
                passed=True,
                exit_code=0,
                duration_sec=r3.duration_sec,
                timed_out=False,
                detail="regression_cmd exited 0",
                stdout_tail=_tail(r3.stdout),
                stderr_tail=_tail(r3.stderr),
            ).to_dict()

            # -----------------------------------------------------------------
            # Gate 4: Reverse-Revert Must Re-Trigger Failure (`git apply -R`)
            # -----------------------------------------------------------------
            g4_started = time.monotonic()
            rev = self.vcs.apply_patch(wt_dir, patch_path, reverse=True)
            if rev.returncode != 0:
                gates["gate4_revert_retrigger_red"] = GateEvidence(
                    gate="gate4_revert_retrigger_red",
                    passed=False,
                    exit_code=rev.returncode,
                    duration_sec=round(time.monotonic() - g4_started, 6),
                    detail="git apply -R failed",
                    stdout_tail=_tail(rev.stdout),
                    stderr_tail=_tail(rev.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="patch_revert_failed",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            r4 = self.runner.run(
                finding.repro_cmd,
                cwd=wt_dir,
                timeout_sec=finding.timeout_sec,
                no_network=self.sandbox_no_net,
            )
            g4_elapsed = round(time.monotonic() - g4_started, 6)
            if r4.returncode == 0:
                gates["gate4_revert_retrigger_red"] = GateEvidence(
                    gate="gate4_revert_retrigger_red",
                    passed=False,
                    exit_code=0,
                    duration_sec=g4_elapsed,
                    timed_out=False,
                    detail="repro_cmd unexpectedly exited 0 after patch revert (fake-green or side-effect cheat)",
                    stdout_tail=_tail(r4.stdout),
                    stderr_tail=_tail(r4.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="revert_did_not_retrigger",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            if r4.timed_out:
                gates["gate4_revert_retrigger_red"] = GateEvidence(
                    gate="gate4_revert_retrigger_red",
                    passed=False,
                    exit_code=r4.returncode,
                    duration_sec=g4_elapsed,
                    timed_out=True,
                    detail="repro_cmd timed out after patch revert",
                    stdout_tail=_tail(r4.stdout),
                    stderr_tail=_tail(r4.stderr),
                ).to_dict()
                return ArbiterDecision(
                    finding_id=finding.id,
                    verdict="REJECTED",
                    reason="gate4_repro_timeout",
                    patch_sha256=patch_sha256,
                    base_revision=base_revision,
                    sandbox_no_net=self.sandbox_no_net,
                    total_duration_sec=round(time.monotonic() - started, 6),
                    gates=gates,
                )

            gates["gate4_revert_retrigger_red"] = GateEvidence(
                gate="gate4_revert_retrigger_red",
                passed=True,
                exit_code=r4.returncode,
                duration_sec=g4_elapsed,
                timed_out=False,
                detail="defect deterministically re-triggered after git apply -R",
                stdout_tail=_tail(r4.stdout),
                stderr_tail=_tail(r4.stderr),
            ).to_dict()

            return ArbiterDecision(
                finding_id=finding.id,
                verdict="ADOPTED",
                reason="all_four_gates_passed",
                patch_sha256=patch_sha256,
                base_revision=base_revision,
                sandbox_no_net=self.sandbox_no_net,
                total_duration_sec=round(time.monotonic() - started, 6),
                gates=gates,
            )
        finally:
            self.vcs.cleanup_isolated_workspace(self.repo_dir, workspace)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="VesperOS 4-Gate Constructive Self-Healing Arbiter."
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="Target git repository directory.",
    )
    parser.add_argument(
        "--finding",
        type=Path,
        required=True,
        help="Path to structured finding.json.",
    )
    parser.add_argument(
        "--base-ref",
        type=str,
        default="HEAD",
        help="Git base reference for isolated worktree evaluation.",
    )
    net_group = parser.add_mutually_exclusive_group()
    net_group.add_argument(
        "--sandbox-no-net",
        action="store_true",
        default=False,
        help="Force network-denied sandbox execution (fail-closed if unsupported on host).",
    )
    net_group.add_argument(
        "--allow-network",
        action="store_true",
        default=False,
        help="Explicitly exempt command execution from default network-denied sandboxing.",
    )
    parser.add_argument(
        "--sandbox-fallback",
        choices=("auto", "fail-closed", "allow-unsafe"),
        default="auto",
        help="Behavior when live sandbox probe fails (auto fails closed in unattended mode).",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "interactive", "unattended"),
        default="auto",
        help="Execution supervision mode (defaults to VESPER_RUN_MODE env var or interactive).",
    )
    parser.add_argument(
        "--runner",
        choices=("auto", "seatbelt", "bwrap", "srt"),
        default="auto",
        help="Sandbox runner implementation (auto selects seatbelt on macOS, bwrap on Linux).",
    )
    parser.add_argument(
        "--immutable-path",
        action="append",
        default=[],
        dest="immutable_paths",
        help="Repeatable repo-relative path or glob pattern that patches must not modify, delete, rename, or create.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit full JSON verdict evidence.",
    )

    args = parser.parse_args(argv)
    if not args.finding.is_file():
        print(f"error: finding JSON not found: {args.finding}", file=sys.stderr)
        return 2

    try:
        payload = json.loads(args.finding.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"error: invalid finding JSON: {exc}", file=sys.stderr)
        return 2

    effective_no_net: Optional[bool]
    if args.sandbox_no_net:
        effective_no_net = True
    elif args.allow_network:
        effective_no_net = False
    else:
        effective_no_net = None

    unattended_opt: Optional[bool]
    if args.mode == "unattended":
        unattended_opt = True
    elif args.mode == "interactive":
        unattended_opt = False
    else:
        unattended_opt = None

    try:
        runner = resolve_sandbox_runner(args.runner)
        arbiter = HealArbiter(
            repo_dir=args.repo,
            sandbox_no_net=effective_no_net,
            runner_adapter=runner,
            sandbox_fallback_policy=args.sandbox_fallback,
            unattended=unattended_opt,
            immutable_paths=args.immutable_paths,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    decision = arbiter.evaluate(
        payload,
        base_ref=args.base_ref,
        finding_base_dir=args.finding.resolve().parent,
    )

    if args.as_json:
        print(json.dumps(decision.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(
            f"{decision.finding_id}: {decision.verdict} ({decision.reason}) "
            f"sha256={decision.patch_sha256 or 'none'}"
        )

    return 0 if decision.verdict == "ADOPTED" else 1


if __name__ == "__main__":
    sys.exit(main())
