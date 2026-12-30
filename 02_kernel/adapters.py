"""VesperOS pluggable kernel adapters for VCS isolation/undo and OS process sandboxing.

Pure-stdlib implementations backed by native `git`, macOS `sandbox-exec` (with cached live
Seatbelt probing and sensitive-path write denial), Linux `bubblewrap` (`bwrap` with cached
live probing, `--unshare-net`, read-only root + writable workspace/temp, and credential
read-only overlays), `SrtSandboxRunnerAdapter` for `anthropics/sandbox-runtime` (`srt`),
and container cgroup/host memory-aware worker budget helpers. `JjVcsUndoAdapter` remains
an experimental reserved slot not wired into production execution.
"""

from __future__ import annotations

import abc
import dataclasses
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Mapping, Optional, Sequence, Union
import uuid


_SAFE_GIT_REV_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._/-]{0,127}$")
_CGROUP_UNLIMITED_SENTINEL = 1 << 60
_MEMINFO_TOTAL_RE = re.compile(r"^MemTotal:\s+(\d+)\s+kB\s*$", re.MULTILINE)
_SENSITIVE_HOME_REL_PATHS: tuple[str, ...] = (".ssh", ".aws", ".gnupg", ".kube", ".netrc")


def _is_within_any_root(target: Path, roots: Sequence[Path]) -> bool:
    for root in roots:
        try:
            target.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def read_container_memory_limit_bytes(
    cgroup_v2_path: Union[str, Path] = "/sys/fs/cgroup/memory.max",
    cgroup_v1_path: Union[str, Path] = "/sys/fs/cgroup/memory/memory.limit_in_bytes",
) -> Optional[int]:
    """Read Linux container memory limit in bytes from cgroup v2 (`memory.max`) or v1 fallback.

    Handles cgroup v2 `"max"` and ignores cgroup v1 unlimited sentinels (`>= 1 << 60`).
    Returns `None` when no finite container memory limit is detected.
    """
    try:
        raw_v2 = Path(cgroup_v2_path).read_text(encoding="utf-8").strip()
        if raw_v2 and raw_v2.lower() != "max":
            val_v2 = int(raw_v2)
            if 0 < val_v2 < _CGROUP_UNLIMITED_SENTINEL:
                return val_v2
    except (OSError, ValueError):
        pass

    try:
        raw_v1 = Path(cgroup_v1_path).read_text(encoding="utf-8").strip()
        if raw_v1:
            val_v1 = int(raw_v1)
            if 0 < val_v1 < _CGROUP_UNLIMITED_SENTINEL:
                return val_v1
    except (OSError, ValueError):
        pass

    return None


def read_host_memory_bytes(meminfo_path: Union[str, Path] = "/proc/meminfo") -> Optional[int]:
    """Best-effort pure-stdlib read of host physical memory in bytes."""
    try:
        raw = Path(meminfo_path).read_text(encoding="utf-8")
        m = _MEMINFO_TOTAL_RE.search(raw)
        if m:
            total = int(m.group(1)) * 1024
            if total > 0:
                return total
    except (OSError, ValueError):
        pass

    if hasattr(os, "sysconf"):
        try:
            page_size = int(os.sysconf("SC_PAGE_SIZE"))
            phys_pages = int(os.sysconf("SC_PHYS_PAGES"))
            if page_size > 0 and phys_pages > 0:
                return page_size * phys_pages
        except (OSError, ValueError, AttributeError):
            pass

    return None


def recommended_max_workers(
    default: int = 5,
    per_worker_mb: int = 512,
    *,
    cgroup_v2_path: Union[str, Path] = "/sys/fs/cgroup/memory.max",
    cgroup_v1_path: Union[str, Path] = "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    host_memory_bytes: Optional[int] = None,
) -> int:
    """Clamp worker parallelism safely to container cgroup / host memory budget (always >= 1)."""
    safe_default = max(1, int(default))
    safe_per_worker_mb = max(1, int(per_worker_mb))

    cgroup_limit = read_container_memory_limit_bytes(
        cgroup_v2_path=cgroup_v2_path,
        cgroup_v1_path=cgroup_v1_path,
    )
    host_mem = host_memory_bytes if host_memory_bytes is not None else read_host_memory_bytes()

    effective_bytes: Optional[int] = None
    if cgroup_limit is not None and cgroup_limit > 0 and host_mem is not None and host_mem > 0:
        effective_bytes = min(cgroup_limit, host_mem)
    elif cgroup_limit is not None and cgroup_limit > 0:
        effective_bytes = cgroup_limit
    elif host_mem is not None and host_mem > 0:
        effective_bytes = host_mem

    if effective_bytes is None:
        return safe_default

    per_worker_bytes = safe_per_worker_mb * 1024 * 1024
    budget_workers = effective_bytes // per_worker_bytes
    return max(1, min(safe_default, int(budget_workers)))


def _escape_seatbelt_string(value: str) -> str:
    """Escape backslashes and double quotes for safe Seatbelt Scheme string literals."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _run_subprocess_with_killpg(
    exec_argv: Sequence[str],
    *,
    cwd: Path,
    timeout_sec: float,
    env: Optional[Mapping[str, str]] = None,
) -> CommandResult:
    """Execute a subprocess in its own process group and SIGKILL the entire group on timeout."""
    run_env = dict(os.environ)
    if env:
        run_env.update({str(k): str(v) for k, v in env.items()})
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"

    started = time.monotonic()
    proc = subprocess.Popen(
        list(exec_argv),
        cwd=str(cwd),
        env=run_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        elapsed = time.monotonic() - started
        return CommandResult(
            returncode=int(proc.returncode),
            stdout=stdout,
            stderr=stderr,
            duration_sec=round(elapsed, 6),
            timed_out=False,
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        elapsed = time.monotonic() - started
        return CommandResult(
            returncode=124,
            stdout=stdout or "",
            stderr=(stderr or "") + f"\n[VesperOS] Command timed out after {timeout_sec}s",
            duration_sec=round(elapsed, 6),
            timed_out=True,
        )


@dataclasses.dataclass(frozen=True)
class CommandResult:
    """Deterministic result record for an executed subprocess."""

    returncode: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False


@dataclasses.dataclass(frozen=True)
class IsolatedWorkspace:
    """Handle representing a disposable isolated VCS worktree."""

    repo_dir: Path
    workspace_dir: Path
    branch_name: str
    base_ref: str
    temp_parent: Path


class SandboxRunnerAdapter(abc.ABC):
    """Abstract process execution adapter with optional network isolation."""

    @abc.abstractmethod
    def run(
        self,
        cmd: Union[str, Sequence[str]],
        cwd: Path,
        timeout_sec: float = 30.0,
        no_network: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ) -> CommandResult:
        """Execute `cmd` inside `cwd` with optional network denial."""


class MacOsSandboxExecRunner(SandboxRunnerAdapter):
    """Default pure-stdlib runner using macOS `/usr/bin/sandbox-exec` when `no_network=True`.

    Performs a one-time cached live probe (`sandbox-exec -p <profile> /usr/bin/true`) so nested
    sandboxes where `sandbox_apply` fails (`rc=71`) are detected truthfully instead of causing
    false-positive availability reports.
    """

    SANDBOX_BIN = Path("/usr/bin/sandbox-exec")
    NO_NET_PROFILE = "(version 1)(allow default)(deny network*)"

    def __init__(self) -> None:
        self._no_net_supported_cache: Optional[bool] = None

    def effective_profile(self) -> str:
        """Return hardened Seatbelt profile denying network and sensitive home credential writes."""
        home_escaped = _escape_seatbelt_string(str(Path.home().resolve()))
        return (
            f"{self.NO_NET_PROFILE}"
            f'(deny file-write*'
            f' (subpath "{home_escaped}/.ssh")'
            f' (subpath "{home_escaped}/.aws")'
            f' (subpath "{home_escaped}/.gnupg")'
            f' (subpath "{home_escaped}/.kube")'
            f' (literal "{home_escaped}/.netrc")'
            f")"
        )

    def is_no_network_supported(self) -> bool:
        """Return True iff macOS sandbox-exec exists AND a live probe exits 0 (cached per instance)."""
        if self._no_net_supported_cache is not None:
            return self._no_net_supported_cache

        if sys.platform != "darwin" or not self.SANDBOX_BIN.is_file():
            self._no_net_supported_cache = False
            return False

        try:
            proc = subprocess.run(
                [str(self.SANDBOX_BIN), "-p", self.effective_profile(), "/usr/bin/true"],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            self._no_net_supported_cache = proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            self._no_net_supported_cache = False

        return self._no_net_supported_cache

    def is_available(self) -> bool:
        """Alias for `is_no_network_supported()`."""
        return self.is_no_network_supported()

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        cwd: Path,
        timeout_sec: float = 30.0,
        no_network: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ) -> CommandResult:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be > 0")

        if isinstance(cmd, str):
            base_argv = ["/bin/sh", "-c", cmd]
        else:
            base_argv = [str(part) for part in cmd]
            if not base_argv:
                raise ValueError("cmd sequence must not be empty")

        if no_network:
            if not self.is_no_network_supported():
                raise RuntimeError(
                    "Network sandbox requested (no_network=True), "
                    "but macOS /usr/bin/sandbox-exec is unavailable or blocked in this environment."
                )
            exec_argv = [
                str(self.SANDBOX_BIN),
                "-p",
                self.effective_profile(),
                *base_argv,
            ]
        else:
            exec_argv = base_argv

        return _run_subprocess_with_killpg(
            exec_argv,
            cwd=cwd,
            timeout_sec=timeout_sec,
            env=env,
        )


class BubblewrapSandboxRunner(SandboxRunnerAdapter):
    """Linux pure-stdlib sandbox adapter wrapping `bubblewrap` (`bwrap`).

    Performs a cached live probe (`bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc
    --die-with-parent -- /bin/sh -c true`) so unprivileged containers, disabled user namespaces,
    or AppArmor denials are detected truthfully instead of relying on `shutil.which("bwrap")` alone.
    """

    def __init__(self, bwrap_binary: str = "bwrap") -> None:
        self.bwrap_binary = bwrap_binary
        self._no_net_supported_cache: Optional[bool] = None

    def _resolve_binary(self) -> Optional[str]:
        if not self.bwrap_binary:
            return None
        if os.sep in self.bwrap_binary or (os.altsep and os.altsep in self.bwrap_binary):
            p = Path(self.bwrap_binary)
            if p.is_file() and os.access(str(p), os.X_OK):
                return str(p.resolve())
            return None
        return shutil.which(self.bwrap_binary)

    def is_no_network_supported(self) -> bool:
        """Return True iff running on Linux, `bwrap` exists, AND a live probe exits 0 (cached)."""
        if self._no_net_supported_cache is not None:
            return self._no_net_supported_cache

        if not sys.platform.startswith("linux"):
            self._no_net_supported_cache = False
            return False

        bwrap_bin = self._resolve_binary()
        if bwrap_bin is None:
            self._no_net_supported_cache = False
            return False

        try:
            proc = subprocess.run(
                [
                    bwrap_bin,
                    "--unshare-net",
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--die-with-parent",
                    "--",
                    "/bin/sh",
                    "-c",
                    "true",
                ],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            self._no_net_supported_cache = proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            self._no_net_supported_cache = False

        return self._no_net_supported_cache

    def is_available(self) -> bool:
        """Alias for `is_no_network_supported()`."""
        return self.is_no_network_supported()

    def build_bwrap_argv(
        self,
        bwrap_bin: str,
        base_argv: Sequence[str],
        cwd: Path,
        env: Optional[Mapping[str, str]] = None,
    ) -> list[str]:
        """Construct deterministic `bwrap` argv with read-only root, writable cwd/tmp, and credential overlays."""
        cwd_resolved = Path(cwd).resolve()
        argv: list[str] = [
            bwrap_bin,
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--die-with-parent",
        ]

        writable_roots: list[Path] = []
        seen_binds: set[str] = set()

        def _add_writable_bind(path_obj: Path) -> None:
            resolved = path_obj.resolve()
            if str(resolved) == "/":
                return
            key = str(resolved)
            if key in seen_binds:
                return
            seen_binds.add(key)
            argv.extend(["--bind", key, key])
            writable_roots.append(resolved)

        # Writable temporary directories (so tests/tools writing temp files work under `--ro-bind / /`)
        tmp_candidates: list[str] = ["/tmp"]
        env_tmpdir = (env.get("TMPDIR") if env else None) or os.environ.get("TMPDIR")
        if env_tmpdir:
            tmp_candidates.append(str(env_tmpdir))
        for raw_tmp in tmp_candidates:
            p_tmp = Path(raw_tmp)
            if p_tmp.is_dir():
                _add_writable_bind(p_tmp)

        # Writable workspace directory
        _add_writable_bind(cwd_resolved)

        # Overlay sensitive credential paths read-only AFTER all writable binds if they exist
        # and fall inside any writable bind so writes remain strictly denied.
        home_resolved = Path.home().resolve()
        for rel_cred in _SENSITIVE_HOME_REL_PATHS:
            cred_path = home_resolved / rel_cred
            if cred_path.exists():
                cred_resolved = cred_path.resolve()
                if _is_within_any_root(cred_resolved, writable_roots) or _is_within_any_root(
                    cred_path, writable_roots
                ):
                    target_str = str(cred_resolved)
                    argv.extend(["--ro-bind", target_str, target_str])

        argv.append("--")
        argv.extend(base_argv)
        return argv

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        cwd: Path,
        timeout_sec: float = 30.0,
        no_network: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ) -> CommandResult:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be > 0")

        if isinstance(cmd, str):
            base_argv = ["/bin/sh", "-c", cmd]
        else:
            base_argv = [str(part) for part in cmd]
            if not base_argv:
                raise ValueError("cmd sequence must not be empty")

        if no_network:
            if not self.is_no_network_supported():
                raise RuntimeError(
                    "Network sandbox requested (no_network=True), "
                    "but Linux bubblewrap (bwrap) is unavailable or blocked in this environment "
                    "(verify bwrap installation, unprivileged user namespaces, or AppArmor policy)."
                )
            bwrap_bin = self._resolve_binary()
            if bwrap_bin is None:
                raise RuntimeError("Linux bubblewrap (bwrap) binary disappeared after probe.")
            exec_argv = self.build_bwrap_argv(bwrap_bin, base_argv, Path(cwd), env=env)
        else:
            exec_argv = base_argv

        return _run_subprocess_with_killpg(
            exec_argv,
            cwd=Path(cwd),
            timeout_sec=timeout_sec,
            env=env,
        )


def default_sandbox_runner() -> SandboxRunnerAdapter:
    """Return the platform-native sandbox runner (`MacOsSandboxExecRunner` on macOS, `BubblewrapSandboxRunner` on Linux)."""
    if sys.platform == "darwin":
        return MacOsSandboxExecRunner()
    if sys.platform.startswith("linux"):
        return BubblewrapSandboxRunner()
    return MacOsSandboxExecRunner()


class SrtSandboxRunnerAdapter(SandboxRunnerAdapter):
    """Concrete process sandbox adapter backed by `anthropics/sandbox-runtime` (`srt`).

    When `srt` is installed, wraps execution through `srt` with optional `--settings` and
    `--no-network` flags plus process-group SIGKILL timeout enforcement. When `srt` is absent,
    delegates to `fallback_runner` if supplied, otherwise fails closed with `RuntimeError`.
    """

    def __init__(
        self,
        srt_binary: str = "srt",
        fallback_runner: Optional[SandboxRunnerAdapter] = None,
        settings_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self.srt_binary = srt_binary
        self.fallback_runner = fallback_runner
        self.settings_path = Path(settings_path).expanduser().resolve() if settings_path is not None else None

    def _resolve_binary(self) -> Optional[str]:
        if not self.srt_binary:
            return None
        if os.sep in self.srt_binary or (os.altsep and os.altsep in self.srt_binary):
            p = Path(self.srt_binary)
            if p.is_file() and os.access(str(p), os.X_OK):
                return str(p.resolve())
            return None
        return shutil.which(self.srt_binary)

    def is_available(self) -> bool:
        return self._resolve_binary() is not None

    def is_no_network_supported(self) -> bool:
        if self.is_available():
            return True
        if self.fallback_runner is not None:
            probe = getattr(self.fallback_runner, "is_no_network_supported", None)
            if callable(probe):
                return bool(probe())
            avail = getattr(self.fallback_runner, "is_available", None)
            if callable(avail):
                return bool(avail())
        return False

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        cwd: Path,
        timeout_sec: float = 30.0,
        no_network: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ) -> CommandResult:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be > 0")

        if isinstance(cmd, str):
            base_argv = ["/bin/sh", "-c", cmd]
        else:
            base_argv = [str(part) for part in cmd]
            if not base_argv:
                raise ValueError("cmd sequence must not be empty")

        resolved_srt = self._resolve_binary()
        if resolved_srt is None:
            if self.fallback_runner is not None:
                return self.fallback_runner.run(
                    cmd,
                    cwd=cwd,
                    timeout_sec=timeout_sec,
                    no_network=no_network,
                    env=env,
                )
            raise RuntimeError(
                f"SrtSandboxRunnerAdapter fail-closed: binary {self.srt_binary!r} not found "
                "and no fallback_runner configured."
            )

        exec_argv: list[str] = [resolved_srt]
        if self.settings_path is not None:
            exec_argv.extend(["--settings", str(self.settings_path)])
        if no_network:
            exec_argv.append("--no-network")
        exec_argv.append("--")
        exec_argv.extend(base_argv)

        return _run_subprocess_with_killpg(
            exec_argv,
            cwd=cwd,
            timeout_sec=timeout_sec,
            env=env,
        )


class VcsUndoAdapter(abc.ABC):
    """Abstract VCS workspace isolation and checkpoint adapter."""

    @abc.abstractmethod
    def current_revision(self, repo_dir: Path) -> Optional[str]:
        """Return the current commit/change identifier, or None if unavailable."""

    @abc.abstractmethod
    def create_isolated_workspace(
        self,
        repo_dir: Path,
        base_ref: str = "HEAD",
        prefix: str = "vesper-arbiter",
    ) -> IsolatedWorkspace:
        """Create a disposable isolated worktree at `base_ref`."""

    @abc.abstractmethod
    def cleanup_isolated_workspace(
        self,
        repo_dir: Path,
        workspace: IsolatedWorkspace,
    ) -> None:
        """Force-remove the disposable worktree and temporary branch with zero residue."""

    @abc.abstractmethod
    def check_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        """Dry-run check whether `patch_path` applies cleanly."""

    @abc.abstractmethod
    def apply_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        """Apply (or reverse-apply when `reverse=True`) `patch_path` in `workspace_dir`."""

    @abc.abstractmethod
    def record_checkpoint(self, repo_dir: Path, label: str) -> Optional[str]:
        """Record a lightweight VCS checkpoint token prior to mutation."""

    @abc.abstractmethod
    def verify_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
        """Read-only check that `checkpoint_id` references a valid VCS commit object."""

    @abc.abstractmethod
    def restore_checkpoint(
        self,
        repo_dir: Path,
        checkpoint_id: str,
        *,
        paths: Optional[Sequence[str]] = None,
        force: bool = False,
    ) -> bool:
        """Restore working tree state from `checkpoint_id` (scoped to `paths` or requiring `force=True`)."""


class GitVcsUndoAdapter(VcsUndoAdapter):
    """Default pure-stdlib VCS adapter backed by native `git` worktrees."""

    def __init__(self, runner: Optional[SandboxRunnerAdapter] = None) -> None:
        self._runner = runner or default_sandbox_runner()

    def _git(self, cwd: Path, args: Sequence[str], timeout_sec: float = 30.0) -> CommandResult:
        return self._runner.run(["git", *args], cwd=cwd, timeout_sec=timeout_sec, no_network=False)

    @staticmethod
    def _parse_checkpoint_rev(checkpoint_id: str) -> Optional[str]:
        if not isinstance(checkpoint_id, str) or not checkpoint_id.startswith("git:"):
            return None
        parts = checkpoint_id.split(":", 2)
        if len(parts) < 2:
            return None
        rev = parts[1].strip()
        if not rev or not _SAFE_GIT_REV_RE.match(rev):
            return None
        return rev

    @staticmethod
    def _validate_restore_paths(paths: Sequence[str]) -> Optional[list[str]]:
        if isinstance(paths, (str, bytes)):
            return None
        cleaned: list[str] = []
        for raw in paths:
            if not isinstance(raw, str):
                return None
            item = raw.strip()
            if not item or "\x00" in item or item.startswith("-"):
                return None
            p_native = Path(item)
            p_posix = PurePosixPath(item.replace("\\", "/"))
            if p_native.is_absolute() or p_posix.is_absolute():
                return None
            if ".." in p_native.parts or ".." in p_posix.parts:
                return None
            cleaned.append(p_posix.as_posix())
        return cleaned if cleaned else None

    def current_revision(self, repo_dir: Path) -> Optional[str]:
        res = self._git(repo_dir, ["rev-parse", "--verify", "HEAD"])
        if res.returncode != 0:
            return None
        return res.stdout.strip() or None

    def create_isolated_workspace(
        self,
        repo_dir: Path,
        base_ref: str = "HEAD",
        prefix: str = "vesper-arbiter",
    ) -> IsolatedWorkspace:
        repo_resolved = Path(repo_dir).resolve()
        safe_prefix = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in prefix).strip("-") or "vesper"
        token = uuid.uuid4().hex[:10]
        branch_name = f"{safe_prefix}-{token}"
        temp_parent = Path(tempfile.mkdtemp(prefix=f"{safe_prefix}-{token}-")).resolve()
        workspace_dir = temp_parent / "worktree"

        workspace = IsolatedWorkspace(
            repo_dir=repo_resolved,
            workspace_dir=workspace_dir,
            branch_name=branch_name,
            base_ref=base_ref,
            temp_parent=temp_parent,
        )
        try:
            res = self._git(
                repo_resolved,
                ["worktree", "add", "-b", branch_name, str(workspace_dir), base_ref],
            )
        except OSError:
            shutil.rmtree(temp_parent, ignore_errors=True)
            raise
        if res.returncode != 0:
            self.cleanup_isolated_workspace(repo_resolved, workspace)
            raise RuntimeError(
                f"Failed to create isolated git worktree at {base_ref}: {res.stderr.strip()}"
            )

        return workspace

    def cleanup_isolated_workspace(
        self,
        repo_dir: Path,
        workspace: IsolatedWorkspace,
    ) -> None:
        repo_resolved = Path(repo_dir).resolve()
        try:
            self._git(
                repo_resolved,
                ["worktree", "remove", "--force", str(workspace.workspace_dir)],
            )
        finally:
            shutil.rmtree(workspace.temp_parent, ignore_errors=True)
            self._git(repo_resolved, ["worktree", "prune"])
            self._git(repo_resolved, ["branch", "-D", workspace.branch_name])

    def check_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        args = ["apply", "--check"]
        if reverse:
            args.append("-R")
        args.append(str(Path(patch_path).resolve()))
        return self._git(Path(workspace_dir).resolve(), args)

    def apply_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        args = ["apply"]
        if reverse:
            args.append("-R")
        args.append(str(Path(patch_path).resolve()))
        return self._git(Path(workspace_dir).resolve(), args)

    def record_checkpoint(self, repo_dir: Path, label: str) -> Optional[str]:
        rev = self.current_revision(Path(repo_dir).resolve())
        if rev is None:
            return None
        return f"git:{rev}:{label}"

    def verify_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
        """Strictly verify commit existence via `git cat-file -e` without mutating the working tree."""
        rev = self._parse_checkpoint_rev(checkpoint_id)
        if rev is None:
            return False
        res = self._git(Path(repo_dir).resolve(), ["cat-file", "-e", f"{rev}^{{commit}}"])
        return res.returncode == 0

    def restore_checkpoint(
        self,
        repo_dir: Path,
        checkpoint_id: str,
        *,
        paths: Optional[Sequence[str]] = None,
        force: bool = False,
    ) -> bool:
        """Perform real working-tree restore from `checkpoint_id`.

        - With non-empty validated `paths`: executes `git checkout <rev> -- <paths>`.
        - Without `paths`: executes `git reset --hard <rev>` ONLY when `force=True`;
          otherwise fails closed and returns `False`.
        """
        repo_resolved = Path(repo_dir).resolve()
        if not self.verify_checkpoint(repo_resolved, checkpoint_id):
            return False
        rev = self._parse_checkpoint_rev(checkpoint_id)
        if rev is None:
            return False

        if paths is not None:
            safe_paths = self._validate_restore_paths(paths)
            if safe_paths is None:
                return False
            res = self._git(repo_resolved, ["checkout", rev, "--", *safe_paths])
            return res.returncode == 0

        if force is True:
            res = self._git(repo_resolved, ["reset", "--hard", rev])
            return res.returncode == 0

        return False


class JjVcsUndoAdapter(VcsUndoAdapter):
    """Experimental reserved interface slot for `jj-vcs/jj` (Jujutsu) — NOT wired into production."""

    def __init__(self, jj_binary: str = "jj") -> None:
        self.jj_binary = jj_binary

    def is_available(self) -> bool:
        return shutil.which(self.jj_binary) is not None

    def current_revision(self, repo_dir: Path) -> Optional[str]:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def create_isolated_workspace(
        self,
        repo_dir: Path,
        base_ref: str = "HEAD",
        prefix: str = "vesper-arbiter",
    ) -> IsolatedWorkspace:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def cleanup_isolated_workspace(self, repo_dir: Path, workspace: IsolatedWorkspace) -> None:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def check_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def apply_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def record_checkpoint(self, repo_dir: Path, label: str) -> Optional[str]:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def verify_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")

    def restore_checkpoint(
        self,
        repo_dir: Path,
        checkpoint_id: str,
        *,
        paths: Optional[Sequence[str]] = None,
        force: bool = False,
    ) -> bool:
        raise NotImplementedError("JjVcsUndoAdapter is an experimental reserved slot (not wired into production).")
