#!/usr/bin/env python3
"""VesperOS APFS CoW '2-Write 2-Oracle' Tournament Arena (`05_engines/tournament_arena.py`).

Pure-stdlib offline machine judge evaluating N candidate implementations against
M adversarial oracle test suites plus a persistent JSONL Immunity Bank:
  - APFS CoW Sandbox: Uses macOS `/bin/cp -cR` clonefile fast path when source and
    sandbox parent share the same filesystem device (`st_dev`), refusing symlinks
    (`os.lstat`) and falling back cleanly to symlink-safe `shutil.copytree` on Linux
    or cross-volume targets; verifies cleanup and zero source mutation.
  - Non-vacuous deterministic scoring: requires 100% pass across ALL oracle suites
    (each running >= 1 test) AND ALL immunity seeds; ranks passing candidates by
    `(total_runtime_ms, diff_bytes, candidate_id)`.
  - Automatically appends newly discovered failing oracle traces into `immunity_bank.jsonl`
    (deduplicated by SHA-256).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

SCHEMA_VERSION = "1.4.0"
CP_BIN = Path("/bin/cp")
DEFAULT_TIMEOUT_SEC = 15.0
DEFAULT_MAX_OUTPUT_BYTES = 65536

_UNITTEST_RAN_RE = re.compile(r"\bRan\s+(\d+)\s+test(?:s)?\s+in\b")
_TESTS_RUN_RE = re.compile(r"\btests_run\s*[:=]\s*(\d+)\b", re.IGNORECASE)
_UNITTEST_SKIPPED_RE = re.compile(r"\bskipped=(\d+)\b")


class TournamentArenaError(Exception):
    """Base error for TournamentArena."""


class SymlinkRefusedError(TournamentArenaError):
    """Raised when a symlink is detected in source, oracle, or immunity bank paths."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _assert_tree_has_no_symlinks(root: Path) -> None:
    """Recursively inspect `root` with `lstat`/`scandir(follow_symlinks=False)` and refuse any symlink."""
    try:
        lst = os.lstat(root)
    except OSError as exc:
        raise TournamentArenaError(f"Path does not exist or is unreadable: {root} ({exc})") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise SymlinkRefusedError(f"Refusing symlink root: {root}")
    if not stat.S_ISDIR(lst.st_mode):
        raise TournamentArenaError(f"Expected directory: {root}")

    stack: List[Path] = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            for entry in it:
                if entry.is_symlink():
                    raise SymlinkRefusedError(f"Refusing symlink inside directory tree: {entry.path}")
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))


def _snapshot_tree_fingerprint(root: Path) -> Dict[str, Tuple[int, str]]:
    """Compute a deterministic `{rel_posix: (size, sha256)}` manifest for a directory tree."""
    _assert_tree_has_no_symlinks(root)
    manifest: Dict[str, Tuple[int, str]] = {}
    base = root.resolve()
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            fpath = Path(dirpath) / fname
            lst = os.lstat(fpath)
            if stat.S_ISLNK(lst.st_mode):
                raise SymlinkRefusedError(f"Refusing symlink during fingerprint: {fpath}")
            if not stat.S_ISREG(lst.st_mode):
                continue
            rel = fpath.relative_to(base).as_posix()
            data = fpath.read_bytes()
            manifest[rel] = (len(data), _sha256_bytes(data))
    return manifest


def _compute_diff_bytes(candidate_dir: Path, base_dir: Optional[Path] = None) -> int:
    """Compute deterministic byte diff size against `base_dir` (or total candidate size if None)."""
    cand_map = _snapshot_tree_fingerprint(candidate_dir)
    if base_dir is None:
        return sum(sz for sz, _ in cand_map.values())

    base_map = _snapshot_tree_fingerprint(base_dir)
    diff_bytes = 0
    all_keys = sorted(set(cand_map.keys()) | set(base_map.keys()))
    cand_root = candidate_dir.resolve()
    base_root = base_dir.resolve()

    for rel in all_keys:
        c_entry = cand_map.get(rel)
        b_entry = base_map.get(rel)
        if c_entry == b_entry:
            continue
        if c_entry is not None and b_entry is None:
            diff_bytes += c_entry[0]
        elif b_entry is not None and c_entry is None:
            diff_bytes += b_entry[0]
        else:
            c_bytes = (cand_root / rel).read_bytes()
            b_bytes = (base_root / rel).read_bytes()
            # Symmetric byte delta count + changed payload size difference
            common = min(len(c_bytes), len(b_bytes))
            changed = sum(1 for i in range(common) if c_bytes[i] != b_bytes[i])
            diff_bytes += changed + abs(len(c_bytes) - len(b_bytes))
    return diff_bytes


def create_cow_sandbox(
    src_dir: Union[str, Path],
    sandbox_parent: Union[str, Path],
    *,
    sandbox_name: str = "sandbox",
    force_copytree: bool = False,
) -> Tuple[Path, str]:
    """Clone `src_dir` into `sandbox_parent/sandbox_name` via APFS `cp -cR` or symlink-safe `copytree`."""
    src = Path(src_dir).expanduser()
    _assert_tree_has_no_symlinks(src)
    src_resolved = src.resolve()

    parent = Path(sandbox_parent).expanduser()
    if os.path.lexists(parent) and os.path.islink(parent):
        raise SymlinkRefusedError(f"Refusing symlink sandbox_parent: {parent}")
    parent.mkdir(parents=True, exist_ok=True)
    parent_resolved = parent.resolve()

    dst = parent_resolved / sandbox_name
    if dst.exists() or os.path.lexists(dst):
        raise TournamentArenaError(f"Sandbox destination already exists: {dst}")

    src_dev = os.lstat(src_resolved).st_dev
    parent_dev = os.stat(parent_resolved).st_dev

    if (
        not force_copytree
        and sys.platform == "darwin"
        and CP_BIN.is_file()
        and src_dev == parent_dev
    ):
        proc = subprocess.run(
            [str(CP_BIN), "-cR", str(src_resolved), str(dst)],
            capture_output=True,
            shell=False,
            check=False,
        )
        if proc.returncode == 0 and dst.is_dir():
            return dst, "apfs_cow_clonefile"
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)

    shutil.copytree(str(src_resolved), str(dst), symlinks=False)
    return dst, "copytree_fallback"


def cleanup_sandbox(sandbox_dir: Path) -> bool:
    """Delete sandbox directory and confirm complete removal."""
    if sandbox_dir.exists():
        shutil.rmtree(sandbox_dir, ignore_errors=False)
    return not sandbox_dir.exists()


def _drain_stream_bounded(stream: Any, limit: int, out_buf: bytearray, flag: List[bool]) -> None:
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            rem = limit - len(out_buf)
            if rem > 0:
                out_buf.extend(chunk[:rem])
                if len(chunk) > rem:
                    flag[0] = True
            else:
                flag[0] = True
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _run_scrubbed(
    cmd: Sequence[str],
    *,
    cwd: Path,
    tmp_home: Path,
    pythonpath: Path,
    timeout_sec: float,
    max_output_bytes: int,
    stdin_bytes: Optional[bytes] = None,
) -> Tuple[Optional[int], str, str, bool, float]:
    """Run command with `shell=False`, scrubbed env, strict timeout, and bounded capture."""
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "TMPDIR": str(tmp_home),
        "TEMP": str(tmp_home),
        "TMP": str(tmp_home),
        "HOME": str(tmp_home),
        "PYTHONPATH": str(pythonpath),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LC_ALL": "C",
        "LANG": "C",
    }
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd),
        env=env,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=(os.name == "posix"),
    )
    if stdin_bytes is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_bytes)
            proc.stdin.close()
        except OSError:
            pass

    out_buf = bytearray()
    err_buf = bytearray()
    out_trunc = [False]
    err_trunc = [False]

    t_out = threading.Thread(
        target=_drain_stream_bounded,
        args=(proc.stdout, max_output_bytes, out_buf, out_trunc),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream_bounded,
        args=(proc.stderr, max_output_bytes, err_buf, err_trunc),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        # Kill the whole session/process group so no grandchild outlives the oracle run.
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        proc.wait()

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    rc = None if timed_out else proc.returncode
    return (
        rc,
        out_buf.decode("utf-8", errors="replace"),
        err_buf.decode("utf-8", errors="replace"),
        timed_out,
        elapsed_ms,
    )


def _detect_test_count(stdout: str, stderr: str) -> int:
    combined = f"{stdout}\n{stderr}"
    m = _UNITTEST_RAN_RE.search(combined)
    if m:
        return int(m.group(1))
    m2 = _TESTS_RUN_RE.search(combined)
    if m2:
        return int(m2.group(1))
    try:
        parsed = json.loads(stdout.strip())
        if isinstance(parsed, Mapping) and isinstance(parsed.get("tests_run"), int):
            return int(parsed["tests_run"])
    except Exception:
        pass
    return 0


def _parse_unittest_summary(stderr: str) -> Tuple[int, int]:
    """Parse `(tests_run, skipped)` from the LAST unittest runner summary written to stderr.

    Candidate code shares the oracle process and may print spoofed `Ran N tests` banners on
    stdout (or earlier on stderr); only the final runner summary on stderr is trusted.
    """
    matches = list(_UNITTEST_RAN_RE.finditer(stderr))
    if not matches:
        return 0, 0
    last = matches[-1]
    skipped = 0
    for line in stderr[last.end():].splitlines():
        status = line.strip()
        if status.startswith(("OK", "FAILED", "NO TESTS RAN")):
            m_sk = _UNITTEST_SKIPPED_RE.search(status)
            skipped = int(m_sk.group(1)) if m_sk else 0
            break
    return int(last.group(1)), skipped


class ImmunityBank:
    """Persistent JSONL store of deduplicated historical failure replay seeds."""

    def __init__(self, path: Union[str, Path]) -> None:
        raw = Path(path).expanduser()
        if os.path.lexists(raw) and os.path.islink(raw):
            raise SymlinkRefusedError(f"Refusing symlink immunity bank: {raw}")
        self.path = raw.parent.resolve() / raw.name
        self.last_corrupt_lines = 0

    def list_seeds(self) -> List[Dict[str, Any]]:
        if os.path.lexists(self.path) and os.path.islink(self.path):
            raise SymlinkRefusedError(f"Refusing symlink immunity bank: {self.path}")
        self.last_corrupt_lines = 0
        if not self.path.is_file():
            return []
        seeds: List[Dict[str, Any]] = []
        for raw_bytes in self.path.read_bytes().splitlines():
            try:
                line = raw_bytes.decode("utf-8").strip()
            except UnicodeDecodeError:
                self.last_corrupt_lines += 1
                continue
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                self.last_corrupt_lines += 1
                continue
            if isinstance(rec, Mapping):
                seeds.append(dict(rec))
            else:
                self.last_corrupt_lines += 1
        return seeds

    def add_seed(
        self,
        *,
        oracle_id: str,
        summary: str,
        test_code: Optional[str] = None,
        command: Optional[Sequence[str]] = None,
        source_candidate: Optional[str] = None,
        created_at: Optional[float] = None,
    ) -> Tuple[str, bool]:
        """Add a failure replay seed deduplicated by SHA-256. Returns `(seed_id, added_new)`."""
        if os.path.lexists(self.path) and os.path.islink(self.path):
            raise SymlinkRefusedError(f"Refusing symlink immunity bank: {self.path}")
        if test_code is None and not command:
            raise ValueError("Immunity seed requires either test_code or command")

        cmd_list = [str(x) for x in command] if command else None
        canonical_payload = {
            "oracle_id": str(oracle_id).strip(),
            "test_code": test_code or "",
            "command": cmd_list or [],
        }
        seed_sha256 = _sha256_bytes(
            json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        seed_id = f"imm_{seed_sha256[:16]}"

        existing = {
            str(s.get("seed_sha256"))
            for s in self.list_seeds()
            if isinstance(s.get("seed_sha256"), str)
        }
        if seed_sha256 in existing:
            return seed_id, False

        self.path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "seed_id": seed_id,
            "seed_sha256": seed_sha256,
            "oracle_id": str(oracle_id).strip(),
            "source_candidate": source_candidate,
            "summary": str(summary).strip()[:512],
            "test_code": test_code,
            "command": cmd_list,
            "created_at": float(time.time() if created_at is None else created_at),
        }
        encoded = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(self.path), flags, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)
        return seed_id, True


def _extract_replay_code_from_suite(suite_dir: Path) -> Optional[str]:
    """Read the first deterministic `test_*.py` from `suite_dir` to create a self-contained replay seed."""
    py_files = sorted(p for p in suite_dir.glob("test_*.py") if p.is_file() and not p.is_symlink())
    if not py_files:
        return None
    parts: List[str] = []
    for p in py_files:
        parts.append(p.read_text(encoding="utf-8", errors="replace"))
    return "\n\n".join(parts)


class TournamentArena:
    """Offline 2-Implementer vs 2-Adversarial-Oracle + Immunity Bank Machine Judge."""

    def __init__(
        self,
        *,
        sandbox_root: Optional[Union[str, Path]] = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        force_copytree: bool = False,
    ) -> None:
        self.sandbox_root = Path(sandbox_root).expanduser().resolve() if sandbox_root else None
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, (int, float))
            or not math.isfinite(float(timeout_sec))
            or float(timeout_sec) <= 0
        ):
            raise ValueError("timeout_sec must be a finite number > 0")
        if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be an integer > 0")
        self.timeout_sec = float(timeout_sec)
        self.max_output_bytes = int(max_output_bytes)
        self.force_copytree = bool(force_copytree)

    def _choose_sandbox_parent(self, candidate_dir: Path) -> Tuple[Path, bool]:
        """Choose a sandbox parent directory (preferring same volume as `candidate_dir` for APFS CoW)."""
        if self.sandbox_root is not None:
            self.sandbox_root.mkdir(parents=True, exist_ok=True)
            parent = Path(tempfile.mkdtemp(prefix="vesper_arena_", dir=str(self.sandbox_root)))
            return parent, True

        # Prefer sibling temp dir on the exact same volume so macOS APFS `cp -cR` engages automatically.
        cand_parent = candidate_dir.resolve().parent
        try:
            parent = Path(tempfile.mkdtemp(prefix=".vesper_arena_", dir=str(cand_parent)))
            return parent, True
        except OSError:
            parent = Path(tempfile.mkdtemp(prefix="vesper_arena_"))
            return parent, True

    def _eval_oracle_checked(self, candidate_dir: Path, oracle: Mapping[str, Any]) -> Dict[str, Any]:
        parent_tmp, _ = self._choose_sandbox_parent(candidate_dir)
        sandbox_dir: Optional[Path] = None
        sandbox_mode = "unknown"
        result: Dict[str, Any] = {}
        try:
            sandbox_dir, sandbox_mode = create_cow_sandbox(
                candidate_dir,
                parent_tmp,
                sandbox_name="cand",
                force_copytree=self.force_copytree,
            )
            tmp_home = parent_tmp / "home"
            tmp_home.mkdir(parents=True, exist_ok=True)

            oracle_id = str(oracle["oracle_id"])
            suite_dir_raw = oracle.get("suite_dir")
            raw_cmd = oracle.get("command")
            if suite_dir_raw is None and not raw_cmd:
                raise TournamentArenaError(f"Oracle {oracle_id!r} must specify suite_dir or command")

            if suite_dir_raw is not None:
                suite_src = Path(suite_dir_raw).expanduser()
                _assert_tree_has_no_symlinks(suite_src)
                oracle_dst = parent_tmp / "oracle_suite"
                shutil.copytree(str(suite_src.resolve()), str(oracle_dst), symlinks=False)
                cmd = [
                    sys.executable,
                    "-B",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    str(oracle_dst),
                    "-p",
                    "test_*.py",
                    "-v",
                ]
            else:
                if not isinstance(raw_cmd, (list, tuple)) or not all(isinstance(x, str) for x in raw_cmd):
                    raise TournamentArenaError(f"Oracle {oracle_id!r} command must be a list of strings")
                cmd = [str(x) for x in raw_cmd]

            rc, stdout, stderr, timed_out, elapsed_ms = _run_scrubbed(
                cmd,
                cwd=sandbox_dir,
                tmp_home=tmp_home,
                pythonpath=sandbox_dir,
                timeout_sec=self.timeout_sec,
                max_output_bytes=self.max_output_bytes,
            )
            if suite_dir_raw is not None:
                tests_run, skipped = _parse_unittest_summary(stderr)
            else:
                tests_run, skipped = _detect_test_count(stdout, stderr), 0
            if timed_out:
                passed = False
                reason = "ORACLE_TIMEOUT"
            elif tests_run <= 0 and rc in (0, 5):
                passed = False
                reason = "VACUOUS_ORACLE_ZERO_TESTS"
            elif rc != 0:
                passed = False
                reason = f"ORACLE_FAILED_RC_{rc}"
            elif tests_run <= 0:
                passed = False
                reason = "VACUOUS_ORACLE_ZERO_TESTS"
            elif skipped >= tests_run:
                passed = False
                reason = "VACUOUS_ORACLE_ALL_SKIPPED"
            elif skipped > 0:
                passed = False
                reason = "ORACLE_TESTS_SKIPPED"
            else:
                passed = True
                reason = "PASS"

            result = {
                "oracle_id": oracle_id,
                "vendor_family": str(oracle.get("vendor_family", "unknown")),
                "passed": passed,
                "returncode": rc,
                "timed_out": timed_out,
                "tests_run": tests_run,
                "tests_skipped": skipped,
                "runtime_ms": elapsed_ms,
                "sandbox_mode": sandbox_mode,
                "reason": reason,
                "error_preview": (stderr.strip() or stdout.strip())[-300:] if not passed else "",
            }
        finally:
            if sandbox_dir is not None and sandbox_dir.exists():
                cleanup_sandbox(sandbox_dir)
            if parent_tmp.exists():
                shutil.rmtree(parent_tmp, ignore_errors=True)
            result["sandbox_cleaned"] = not parent_tmp.exists()
        return result

    def _eval_immunity_seed(self, candidate_dir: Path, seed: Mapping[str, Any]) -> Dict[str, Any]:
        seed_id = str(seed.get("seed_id", "unknown_seed"))
        test_code = seed.get("test_code")
        raw_cmd = seed.get("command")

        # Non-executable audit seeds (e.g. JIT failure metadata without replay script) are skipped cleanly
        if not test_code and not raw_cmd:
            return {
                "seed_id": seed_id,
                "passed": True,
                "skipped": True,
                "runtime_ms": 0.0,
                "sandbox_mode": "skipped_metadata_seed",
                "sandbox_cleaned": True,
                "reason": "METADATA_ONLY_SEED",
            }

        parent_tmp, _ = self._choose_sandbox_parent(candidate_dir)
        sandbox_dir: Optional[Path] = None
        sandbox_mode = "unknown"
        res: Dict[str, Any] = {}
        try:
            sandbox_dir, sandbox_mode = create_cow_sandbox(
                candidate_dir,
                parent_tmp,
                sandbox_name="cand",
                force_copytree=self.force_copytree,
            )
            tmp_home = parent_tmp / "home"
            tmp_home.mkdir(parents=True, exist_ok=True)

            if isinstance(test_code, str) and test_code.strip():
                seed_dir = parent_tmp / "immunity_suite"
                seed_dir.mkdir(parents=True, exist_ok=True)
                seed_file = seed_dir / "test_immunity_seed.py"
                seed_file.write_text(test_code, encoding="utf-8")
                cmd = [
                    sys.executable,
                    "-B",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    str(seed_dir),
                    "-p",
                    "test_*.py",
                    "-v",
                ]
            else:
                if not isinstance(raw_cmd, (list, tuple)) or not all(isinstance(x, str) for x in raw_cmd):
                    raise TournamentArenaError(f"Immunity seed {seed_id!r} command must be list of strings")
                cmd = [str(x) for x in raw_cmd]

            rc, stdout, stderr, timed_out, elapsed_ms = _run_scrubbed(
                cmd,
                cwd=sandbox_dir,
                tmp_home=tmp_home,
                pythonpath=sandbox_dir,
                timeout_sec=self.timeout_sec,
                max_output_bytes=self.max_output_bytes,
            )
            passed = (not timed_out) and (rc == 0)
            reason = "PASS" if passed else ("IMMUNITY_TIMEOUT" if timed_out else f"IMMUNITY_FAILED_RC_{rc}")
            if passed and isinstance(test_code, str) and test_code.strip():
                seed_run, seed_skipped = _parse_unittest_summary(stderr)
                if seed_run <= 0 or seed_skipped > 0:
                    passed = False
                    reason = "IMMUNITY_VACUOUS_OR_SKIPPED"
            res = {
                "seed_id": seed_id,
                "passed": passed,
                "skipped": False,
                "returncode": rc,
                "timed_out": timed_out,
                "runtime_ms": elapsed_ms,
                "sandbox_mode": sandbox_mode,
                "reason": reason,
                "error_preview": (stderr.strip() or stdout.strip())[-240:] if not passed else "",
            }
        finally:
            if sandbox_dir is not None and sandbox_dir.exists():
                cleanup_sandbox(sandbox_dir)
            if parent_tmp.exists():
                shutil.rmtree(parent_tmp, ignore_errors=True)
            res["sandbox_cleaned"] = not parent_tmp.exists()
        return res

    def run_tournament(
        self,
        *,
        candidates: Sequence[Mapping[str, Any]],
        oracles: Sequence[Mapping[str, Any]],
        immunity_bank_path: Optional[Union[str, Path]] = None,
        base_dir: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """Execute full N-candidate x M-oracle + Immunity Bank tournament and pick deterministic winner."""
        if not candidates or not oracles:
            return {
                "schema_version": SCHEMA_VERSION,
                "status": "NO_WINNER",
                "winner_id": "NO_WINNER",
                "reason_code": "VACUOUS_TOURNAMENT",
                "candidates_matrix": [],
                "oracle_disagreements": [],
                "immunity_added": [],
                "source_integrity_verified": True,
                "sandbox_modes_used": [],
            }

        bank = ImmunityBank(immunity_bank_path) if immunity_bank_path is not None else None
        existing_seeds = bank.list_seeds() if bank is not None else []
        base_path = Path(base_dir).expanduser().resolve() if base_dir is not None else None

        if bank is not None and bank.last_corrupt_lines > 0:
            # Fail closed: an unparseable seed is an unverifiable regression gate.
            return {
                "schema_version": SCHEMA_VERSION,
                "status": "NO_WINNER",
                "winner_id": "NO_WINNER",
                "reason_code": "IMMUNITY_BANK_CORRUPT",
                "immunity_corrupt_lines": bank.last_corrupt_lines,
                "candidates_matrix": [],
                "oracle_disagreements": [],
                "immunity_added": [],
                "source_integrity_verified": True,
                "sandbox_modes_used": [],
            }

        # Pre-snapshot every candidate source directory to prove zero source mutation.
        pre_fingerprints: Dict[str, Dict[str, Tuple[int, str]]] = {}
        for cand in candidates:
            cid = str(cand["candidate_id"])
            cdir = Path(cand["dir_path"]).expanduser()
            pre_fingerprints[cid] = _snapshot_tree_fingerprint(cdir)

        # Also watch oracle suites and diff bases: a candidate (which runs unsandboxed code)
        # must not be able to weaken an oracle for later candidates or skew diff_bytes.
        watched_dirs: Dict[str, Path] = {}
        for oracle in oracles:
            if oracle.get("suite_dir") is not None:
                o_dir = Path(oracle["suite_dir"]).expanduser()
                watched_dirs[f"oracle:{o_dir.resolve()}"] = o_dir
        for b_raw in [base_path, *[c.get("base_dir") for c in candidates]]:
            if b_raw:
                b_dir = Path(b_raw).expanduser()
                watched_dirs[f"base:{b_dir.resolve()}"] = b_dir
        pre_watched = {key: _snapshot_tree_fingerprint(p) for key, p in watched_dirs.items()}

        matrix: List[Dict[str, Any]] = []
        disagreements: List[Dict[str, Any]] = []
        immunity_added: List[str] = []
        sandbox_modes: Set[str] = set()
        passing_rank_rows: List[Tuple[float, int, str]] = []

        for cand in candidates:
            cid = str(cand["candidate_id"])
            cdir = Path(cand["dir_path"]).expanduser().resolve()
            cand_base = Path(cand["base_dir"]).expanduser().resolve() if cand.get("base_dir") else base_path

            oracle_results: List[Dict[str, Any]] = []
            for oracle in oracles:
                ores = self._eval_oracle_checked(cdir, oracle)
                oracle_results.append(ores)
                sandbox_modes.add(str(ores.get("sandbox_mode", "unknown")))

                if not ores["passed"] and bank is not None:
                    suite_dir_raw = oracle.get("suite_dir")
                    replay_code = (
                        _extract_replay_code_from_suite(Path(suite_dir_raw).expanduser().resolve())
                        if suite_dir_raw is not None
                        else None
                    )
                    cmd_for_seed = oracle.get("command")
                    if replay_code or cmd_for_seed:
                        sid, added_new = bank.add_seed(
                            oracle_id=str(oracle["oracle_id"]),
                            summary=f"{cid} failed {oracle['oracle_id']}: {ores['reason']}",
                            test_code=replay_code,
                            command=cmd_for_seed if not replay_code else None,
                            source_candidate=cid,
                        )
                        if added_new:
                            immunity_added.append(sid)

            immunity_results: List[Dict[str, Any]] = []
            for seed in existing_seeds:
                sres = self._eval_immunity_seed(cdir, seed)
                immunity_results.append(sres)
                if not sres.get("skipped"):
                    sandbox_modes.add(str(sres.get("sandbox_mode", "unknown")))

            passing_oracles = [r["oracle_id"] for r in oracle_results if r["passed"]]
            failing_oracles = [r["oracle_id"] for r in oracle_results if not r["passed"]]
            if passing_oracles and failing_oracles:
                disagreements.append(
                    {
                        "candidate_id": cid,
                        "passing_oracles": passing_oracles,
                        "failing_oracles": failing_oracles,
                    }
                )

            all_oracles_passed = len(oracle_results) > 0 and all(r["passed"] for r in oracle_results)
            all_immunity_passed = all(r["passed"] for r in immunity_results)
            eligible = bool(all_oracles_passed and all_immunity_passed)
            total_runtime_ms = round(
                sum(float(r["runtime_ms"]) for r in oracle_results)
                + sum(float(r["runtime_ms"]) for r in immunity_results),
                3,
            )
            diff_bytes = _compute_diff_bytes(cdir, cand_base)

            if eligible:
                passing_rank_rows.append((total_runtime_ms, diff_bytes, cid))

            matrix.append(
                {
                    "candidate_id": cid,
                    "vendor_family": str(cand.get("vendor_family", "unknown")),
                    "eligible": eligible,
                    "all_oracles_passed": all_oracles_passed,
                    "all_immunity_passed": all_immunity_passed,
                    "total_runtime_ms": total_runtime_ms,
                    "diff_bytes": diff_bytes,
                    "oracle_results": oracle_results,
                    "immunity_results": immunity_results,
                }
            )

        # Verify zero mutation on every source directory.
        source_integrity_verified = True
        for cand in candidates:
            cid = str(cand["candidate_id"])
            cdir = Path(cand["dir_path"]).expanduser()
            post_fp = _snapshot_tree_fingerprint(cdir)
            if post_fp != pre_fingerprints[cid]:
                source_integrity_verified = False
        for key, w_dir in watched_dirs.items():
            if _snapshot_tree_fingerprint(w_dir) != pre_watched[key]:
                source_integrity_verified = False

        if not source_integrity_verified:
            return {
                "schema_version": SCHEMA_VERSION,
                "status": "NO_WINNER",
                "winner_id": "NO_WINNER",
                "reason_code": "SOURCE_MUTATION_DETECTED",
                "candidates_matrix": matrix,
                "oracle_disagreements": disagreements,
                "immunity_added": immunity_added,
                "source_integrity_verified": False,
                "sandbox_modes_used": sorted(sandbox_modes),
            }

        if passing_rank_rows:
            passing_rank_rows.sort(key=lambda item: (item[0], item[1], item[2]))
            winner_id = passing_rank_rows[0][2]
            status = "WINNER_SELECTED"
            reason_code = "DETERMINISTIC_WINNER"
        else:
            winner_id = "NO_WINNER"
            status = "NO_WINNER"
            reason_code = "NO_CANDIDATE_PASSED_ALL_GATES"

        return {
            "schema_version": SCHEMA_VERSION,
            "status": status,
            "winner_id": winner_id,
            "reason_code": reason_code,
            "candidates_matrix": matrix,
            "oracle_disagreements": disagreements,
            "immunity_added": immunity_added,
            "source_integrity_verified": True,
            "sandbox_modes_used": sorted(sandbox_modes),
        }


def run_doctor_check(repo_root: Path) -> Dict[str, Any]:
    """Compact self-check invoked by `vesper doctor`."""
    passed: List[str] = []
    failures: List[Dict[str, str]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="vesper_doc_arena_") as tmp:
            root = Path(tmp).resolve()
            c_good = root / "cand_good"
            c_bad = root / "cand_bad"
            o_suite = root / "oracle_1"
            c_good.mkdir()
            c_bad.mkdir()
            o_suite.mkdir()
            (c_good / "solution.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (c_bad / "solution.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
            (o_suite / "test_oracle.py").write_text(
                "import unittest\nimport solution\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(solution.add(2, 3), 5)\n",
                encoding="utf-8",
            )
            bank = root / "immunity.jsonl"
            arena = TournamentArena(timeout_sec=5.0)
            verdict = arena.run_tournament(
                candidates=[
                    {"candidate_id": "good", "vendor_family": "openai", "dir_path": str(c_good)},
                    {"candidate_id": "bad", "vendor_family": "anthropic", "dir_path": str(c_bad)},
                ],
                oracles=[{"oracle_id": "o1", "vendor_family": "google", "suite_dir": str(o_suite)}],
                immunity_bank_path=bank,
            )
            if verdict["winner_id"] == "good" and verdict["source_integrity_verified"]:
                passed.append("arena_winner_and_integrity")
            else:
                failures.append({"case": "arena_winner_and_integrity", "expected": "good", "actual": str(verdict["winner_id"])})
            if len(verdict["immunity_added"]) == 1:
                passed.append("immunity_seed_recorded")
            else:
                failures.append({"case": "immunity_seed_recorded", "expected": "1", "actual": str(len(verdict["immunity_added"]))})
    except Exception as exc:
        failures.append({"case": "arena_runtime", "expected": "ok", "actual": f"{type(exc).__name__}: {exc}"})

    return {
        "ok": len(failures) == 0,
        "total_cases": 2,
        "passed_cases": passed,
        "failures": failures,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VesperOS APFS CoW Tournament Arena CLI.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_run = sub.add_parser("run", help="Run a tournament from a JSON specification file.")
    p_run.add_argument("--spec", type=Path, required=True, help="JSON spec with candidates and oracles.")
    p_run.add_argument("--immunity-bank", type=Path, default=None, help="Optional JSONL immunity bank path.")
    p_run.add_argument("--base-dir", type=Path, default=None, help="Optional base directory for diff_bytes.")
    p_run.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC)

    p_il = sub.add_parser("immunity-list", help="List seeds stored in an Immunity Bank JSONL.")
    p_il.add_argument("--bank", type=Path, required=True)

    p_ia = sub.add_parser("immunity-add", help="Add a failure replay seed to an Immunity Bank JSONL.")
    p_ia.add_argument("--bank", type=Path, required=True)
    p_ia.add_argument("--oracle-id", required=True)
    p_ia.add_argument("--summary", required=True)
    p_ia.add_argument("--test-file", type=Path, default=None)
    p_ia.add_argument("--command-json", default=None, help="Optional JSON array command argv.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.action == "run":
        spec = json.loads(Path(args.spec).expanduser().read_text(encoding="utf-8"))
        arena = TournamentArena(timeout_sec=args.timeout)
        res = arena.run_tournament(
            candidates=spec.get("candidates") or [],
            oracles=spec.get("oracles") or [],
            immunity_bank_path=args.immunity_bank or spec.get("immunity_bank_path"),
            base_dir=args.base_dir or spec.get("base_dir"),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["status"] == "WINNER_SELECTED" else 1

    if args.action == "immunity-list":
        bank = ImmunityBank(args.bank)
        seeds = bank.list_seeds()
        print(json.dumps({"ok": True, "count": len(seeds), "seeds": seeds}, ensure_ascii=False, indent=2))
        return 0

    # immunity-add
    bank = ImmunityBank(args.bank)
    code_text = Path(args.test_file).expanduser().read_text(encoding="utf-8") if args.test_file else None
    cmd_val = json.loads(args.command_json) if args.command_json else None
    sid, added = bank.add_seed(
        oracle_id=args.oracle_id,
        summary=args.summary,
        test_code=code_text,
        command=cmd_val,
    )
    print(json.dumps({"ok": True, "seed_id": sid, "added_new": added}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
