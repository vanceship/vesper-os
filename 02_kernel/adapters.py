"""VesperOS pluggable kernel adapters for VCS isolation/undo and OS process sandboxing.

Phase 1 provides pure-stdlib default implementations backed by native `git` and
macOS `sandbox-exec`, while freezing abstract interfaces for seamless Phase 3
drop-in replacement with `jj-vcs/jj` and `anthropics/sandbox-runtime` (`srt`).
"""

from __future__ import annotations

import abc
import dataclasses
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Mapping, Optional, Sequence, Union
import uuid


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
    """Default pure-stdlib runner using macOS `/usr/bin/sandbox-exec` when `no_network=True`."""

    SANDBOX_BIN = Path("/usr/bin/sandbox-exec")
    NO_NET_PROFILE = "(version 1)(allow default)(deny network*)"

    def is_no_network_supported(self) -> bool:
        return sys.platform == "darwin" and self.SANDBOX_BIN.is_file()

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
                    "but macOS /usr/bin/sandbox-exec is unavailable on this host."
                )
            exec_argv = [
                str(self.SANDBOX_BIN),
                "-p",
                self.NO_NET_PROFILE,
                *base_argv,
            ]
        else:
            exec_argv = base_argv

        run_env = dict(os.environ)
        if env:
            run_env.update({str(k): str(v) for k, v in env.items()})
        run_env["PYTHONDONTWRITEBYTECODE"] = "1"

        started = time.monotonic()
        proc = subprocess.Popen(
            exec_argv,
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


class SrtSandboxRunnerAdapter(SandboxRunnerAdapter):
    """Reserved adapter slot for `anthropics/sandbox-runtime` (`srt`) in Phase 3."""

    def __init__(self, srt_binary: str = "srt") -> None:
        self.srt_binary = srt_binary

    def is_available(self) -> bool:
        return shutil.which(self.srt_binary) is not None

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        cwd: Path,
        timeout_sec: float = 30.0,
        no_network: bool = False,
        env: Optional[Mapping[str, str]] = None,
    ) -> CommandResult:
        raise NotImplementedError(
            "SrtSandboxRunnerAdapter is reserved for Phase 3 integration with anthropics/sandbox-runtime."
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
    def restore_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
        """Restore or verify a previously recorded VCS checkpoint token."""


class GitVcsUndoAdapter(VcsUndoAdapter):
    """Default pure-stdlib VCS adapter backed by native `git` worktrees."""

    def __init__(self, runner: Optional[SandboxRunnerAdapter] = None) -> None:
        self._runner = runner or MacOsSandboxExecRunner()

    def _git(self, cwd: Path, args: Sequence[str], timeout_sec: float = 30.0) -> CommandResult:
        return self._runner.run(["git", *args], cwd=cwd, timeout_sec=timeout_sec, no_network=False)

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

    def restore_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
        if not checkpoint_id.startswith("git:"):
            return False
        parts = checkpoint_id.split(":", 2)
        if len(parts) < 2 or not parts[1]:
            return False
        res = self._git(Path(repo_dir).resolve(), ["cat-file", "-e", f"{parts[1]}^{{commit}}"])
        return res.returncode == 0


class JjVcsUndoAdapter(VcsUndoAdapter):
    """Reserved adapter slot for `jj-vcs/jj` (Jujutsu) operation-log undo in Phase 3."""

    def __init__(self, jj_binary: str = "jj") -> None:
        self.jj_binary = jj_binary

    def is_available(self) -> bool:
        return shutil.which(self.jj_binary) is not None

    def current_revision(self, repo_dir: Path) -> Optional[str]:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")

    def create_isolated_workspace(
        self,
        repo_dir: Path,
        base_ref: str = "HEAD",
        prefix: str = "vesper-arbiter",
    ) -> IsolatedWorkspace:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")

    def cleanup_isolated_workspace(self, repo_dir: Path, workspace: IsolatedWorkspace) -> None:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")

    def check_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")

    def apply_patch(
        self,
        workspace_dir: Path,
        patch_path: Path,
        reverse: bool = False,
    ) -> CommandResult:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")

    def record_checkpoint(self, repo_dir: Path, label: str) -> Optional[str]:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")

    def restore_checkpoint(self, repo_dir: Path, checkpoint_id: str) -> bool:
        raise NotImplementedError("JjVcsUndoAdapter is reserved for Phase 3 jj-vcs/jj integration.")
