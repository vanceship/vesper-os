#!/usr/bin/env python3
"""VesperOS Multi-Core Pure-Rust Tiered Verification Runner (`scripts/fast_verify.py`).

100% Python 3.9+ stdlib, pure ASCII (`byte < 128`), zero external dependencies,
and zero network stdlib imports.

Tiers:
  --tier 0 : Sub-5s Docs & Static Gate (`doc_parity_lint`, `privacy_lint`,
             pure-English doc/workflow/source/CLI `--help` check, `test_doc_parity_gate`).
  --tier 1 : Multi-Core Pure-Rust Dev & QA Gate (Tier 0 + offline Cargo unit tests &
             release binary build + isolated-TMPDIR multi-core black-box test pool +
             uncontended serial timing tail + strict `conformance/run_oracle.py`, with
             guaranteed `cargo clean` before exit when `target/` was absent).
  --tier 2 : Pre-Release Clean-HOME Tarball Lifecycle Gate (Tier 1 + deterministic
             release tarball packaging via `scripts/package_release.py` + air-gapped
             `scripts/install.sh` SHA-256 verified install, `vesper doctor --json`
             `topology == "single-binary"`, `vesper rules --json`, `vesper gain --json`,
             `0600` pure-ASCII `vesper card --svg`, and `vesper uninstall --purge-data`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True

# Timing-sensitive or whole-tree residue suites run sequentially with zero concurrent CPU load.
SERIAL_TAIL_ORDER: Tuple[str, ...] = (
    "test_rust_customs_up_and_card.py",
    "test_rule_receipt.py",
    "test_cli_contract_and_30k_demo.py",
    "test_vtx_transactions.py",
    "test_single_binary_lifecycle.py",
)
SERIAL_TAIL_SET: frozenset[str] = frozenset(SERIAL_TAIL_ORDER)

_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]")
_ALLOWED_ZH_NAV_RE = re.compile(r"\[\u7b80\u4f53\u4e2d\u6587\]\([^)\n]*\.zh-CN\.md\)")
_RAN_TESTS_RE = re.compile(r"Ran\s+(\d+)\s+tests?\s+in\s+([0-9.]+)s")


@dataclasses.dataclass(frozen=True)
class StepResult:
    """Timing and outcome of an individual verification step or test suite."""

    name: str
    ok: bool
    elapsed_s: float
    details: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "elapsed_s": round(self.elapsed_s, 3),
            "details": dict(self.details),
        }


def _load_script_module(alias: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(alias, str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load module spec from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


def _detect_host_target() -> Optional[str]:
    sys_name = platform.system()
    mach = platform.machine().lower()
    if sys_name == "Darwin" and mach in ("arm64", "aarch64"):
        return "aarch64-apple-darwin"
    if sys_name == "Linux" and mach in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu"
    return None


def _check_pure_english_gate(root: Path, rust_bin: Optional[Path] = None) -> StepResult:
    t0 = time.perf_counter()
    violations: List[Tuple[str, int]] = []

    targets: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in {".git", "__pycache__", ".venv", "venv", "target", "build", "dist", "node_modules"}
            and not d.startswith(".git")
            and not d.startswith(".vesper_")
        )
        for fname in sorted(filenames):
            if fname.startswith("._"):
                continue
            if fname.endswith((".md", ".rs", ".py", ".sh")) or fname in {"Cargo.toml", "deny.toml"}:
                targets.append(Path(dirpath) / fname)

    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        targets.extend(sorted(wf_dir.glob("*.yml")))

    seen_rels: set[str] = set()
    for fpath in targets:
        if fpath.is_symlink() or not fpath.is_file():
            continue
        rel = fpath.resolve().relative_to(root.resolve()).as_posix()
        if rel in seen_rels:
            continue
        seen_rels.add(rel)
        if rel.endswith(".zh-CN.md"):
            continue
        txt = fpath.read_text(encoding="utf-8", errors="replace")
        if rel.endswith(".md"):
            txt = _ALLOWED_ZH_NAV_RE.sub("", txt)
        hits = _CJK_RE.findall(txt)
        if hits:
            violations.append((rel, len(hits)))

    checked_cli_screens = 0
    cand_bin = rust_bin
    if cand_bin is None:
        local_bin = root / "target" / "release" / "vesper"
        if local_bin.is_file() and os.access(str(local_bin), os.X_OK):
            cand_bin = local_bin
    if cand_bin is not None and cand_bin.is_file() and os.access(str(cand_bin), os.X_OK):
        help_argvs: Tuple[Tuple[str, ...], ...] = (
            ("--help",),
            ("--help-all",),
            ("activate", "--help"),
            ("deactivate", "--help"),
            ("uninstall", "--help"),
            ("doctor", "--help"),
            ("tx", "--help"),
            ("rules", "--help"),
        )
        for argv in help_argvs:
            checked_cli_screens += 1
            proc = subprocess.run(
                [str(cand_bin), *argv],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            h_hits = _CJK_RE.findall((proc.stdout or "") + "\n" + (proc.stderr or ""))
            if h_hits:
                violations.append((f"cli_help:{' '.join(argv)}", len(h_hits)))

    elapsed = time.perf_counter() - t0
    return StepResult(
        name="english_only_gate",
        ok=len(violations) == 0,
        elapsed_s=elapsed,
        details={
            "checked_files": len(seen_rels),
            "checked_cli_screens": checked_cli_screens,
            "violations": [{"target": t, "cjk_count": c} for t, c in violations],
        },
    )


def _rel_test_to_dotted(rel_posix: str) -> str:
    if rel_posix.endswith(".py"):
        rel_posix = rel_posix[:-3]
    return rel_posix.replace("/", ".")


def _run_single_unittest_module(
    root: Path,
    python_bin: str,
    rel_posix: str,
    worker_tag: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Execute one unittest module inside its own isolated auto-cleaned TMPDIR."""
    dotted = _rel_test_to_dotted(rel_posix)
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"vfv_{worker_tag}_") as isolated_tmp:
        tmp_str = str(Path(isolated_tmp).resolve())
        env = {
            **os.environ,
            **(extra_env or {}),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(root),
            "TMPDIR": tmp_str,
            "TEMP": tmp_str,
            "TMP": tmp_str,
        }
        proc = subprocess.run(
            [python_bin, "-B", "-m", "unittest", dotted],
            cwd=str(root),
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        tmp_existed_during_run = os.path.isdir(tmp_str)

    elapsed = time.perf_counter() - t0
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m = _RAN_TESTS_RE.search(combined)
    tests_ran = int(m.group(1)) if m else 0
    ok = proc.returncode == 0
    res: Dict[str, Any] = {
        "module": rel_posix,
        "dotted": dotted,
        "ok": ok,
        "returncode": int(proc.returncode),
        "tests_ran": tests_ran,
        "elapsed_s": round(elapsed, 3),
        "isolated_tmp_cleaned": tmp_existed_during_run and not os.path.exists(tmp_str),
    }
    if not ok:
        tail_lines = combined.strip().splitlines()[-35:]
        res["output_tail"] = "\n".join(tail_lines)
    return res


def _partition_test_modules(modules: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Deterministically split relative test paths into parallel pool + ordered serial tail."""
    seen: set[str] = set()
    parallel: List[str] = []
    serial_by_name: Dict[str, List[str]] = {}
    for rel in modules:
        if rel in seen:
            continue
        seen.add(rel)
        fname = Path(rel).name
        if fname in SERIAL_TAIL_SET:
            serial_by_name.setdefault(fname, []).append(rel)
        else:
            parallel.append(rel)

    serial_ordered: List[str] = []
    for fname in SERIAL_TAIL_ORDER:
        serial_ordered.extend(serial_by_name.get(fname, ()))
    return parallel, serial_ordered


def _discover_test_modules(root: Path) -> Tuple[List[str], List[str]]:
    """Partition `tests/test_*.py` into parallel pool + serial timing tail."""
    discovered: List[str] = []
    dpath = root / "tests"
    if dpath.is_dir():
        for p in sorted(dpath.glob("test_*.py")):
            if p.is_file() and not p.is_symlink():
                discovered.append(p.relative_to(root).as_posix())
    return _partition_test_modules(discovered)


_CORE_SPINE_EXACT: frozenset[str] = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "deny.toml",
        "scripts/install.sh",
        "scripts/package_release.py",
        "tests/_loader.py",
    }
)
_CORE_SPINE_PREFIXES: Tuple[str, ...] = (
    "crates/vesper-core/",
    ".github/workflows/",
)
_GENERIC_STEMS: frozenset[str] = frozenset({"__init__", "README", "lib", "main", "mod"})


def _normalize_rel_posix(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _is_doc_or_diagram_only_path(rel: str) -> bool:
    name = Path(rel).name
    return (
        rel.endswith(".md")
        or rel.startswith("docs/")
        or name.startswith("LICENSE")
        or name == ".gitignore"
    )


def _is_core_spine_path(rel: str) -> bool:
    if rel in _CORE_SPINE_EXACT:
        return True
    return any(rel.startswith(prefix) for prefix in _CORE_SPINE_PREFIXES)


def _is_rust_path(rel: str) -> bool:
    return rel.startswith("crates/") or rel in {"Cargo.toml", "Cargo.lock", "deny.toml"}


def _parse_nul_porcelain(raw: bytes) -> List[str]:
    entries = raw.split(b"\x00")
    out: List[str] = []
    idx = 0
    while idx < len(entries):
        item = entries[idx]
        idx += 1
        if len(item) < 4:
            continue
        status_xy = item[:2].decode("utf-8", errors="replace")
        path_str = item[3:].decode("utf-8", errors="replace")
        norm = _normalize_rel_posix(path_str)
        if norm:
            out.append(norm)
        if ("R" in status_xy or "C" in status_xy) and idx < len(entries):
            orig = _normalize_rel_posix(entries[idx].decode("utf-8", errors="replace"))
            idx += 1
            if orig:
                out.append(orig)
    return out


def _parse_nul_names(raw: bytes) -> List[str]:
    out: List[str] = []
    for chunk in raw.split(b"\x00"):
        if not chunk:
            continue
        norm = _normalize_rel_posix(chunk.decode("utf-8", errors="replace"))
        if norm:
            out.append(norm)
    return out


def collect_git_changed_files(
    root: Path,
    *,
    changed: bool = False,
    changed_since: Optional[str] = None,
) -> Tuple[str, List[str]]:
    """Collect changed/untracked repo-relative POSIX paths from git working tree or base ref."""
    st_proc = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "-uall", "-z"],
        capture_output=True,
        check=False,
    )
    if st_proc.returncode != 0:
        err_msg = st_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git status failed in {root}: {err_msg}")
    working_set = set(_parse_nul_porcelain(st_proc.stdout))

    diff_head = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", "-z", "HEAD"],
        capture_output=True,
        check=False,
    )
    if diff_head.returncode == 0:
        working_set.update(_parse_nul_names(diff_head.stdout))

    if changed_since:
        ref = changed_since.strip()
        verify_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", f"{ref}^{{commit}}"],
            capture_output=True,
            check=False,
        )
        if verify_proc.returncode != 0:
            err_msg = verify_proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Invalid --changed-since git ref {ref!r}: {err_msg}")
        diff_ref_head = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "-z", f"{ref}..HEAD"],
            capture_output=True,
            check=False,
        )
        if diff_ref_head.returncode != 0:
            err_msg = diff_ref_head.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git diff {ref}..HEAD failed: {err_msg}")
        combined = set(working_set)
        combined.update(_parse_nul_names(diff_ref_head.stdout))
        diff_ref_wt = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "-z", ref],
            capture_output=True,
            check=False,
        )
        if diff_ref_wt.returncode == 0:
            combined.update(_parse_nul_names(diff_ref_wt.stdout))
        return ref, sorted(combined)

    if not changed:
        return "", []

    if working_set:
        return "HEAD", sorted(working_set)

    prev_verify = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD~1^{commit}"],
        capture_output=True,
        check=False,
    )
    if prev_verify.returncode == 0:
        diff_prev = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "-z", "HEAD~1..HEAD"],
            capture_output=True,
            check=False,
        )
        if diff_prev.returncode == 0:
            return "HEAD~1", sorted(set(_parse_nul_names(diff_prev.stdout)))

    tree_proc = subprocess.run(
        ["git", "-C", str(root), "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "HEAD"],
        capture_output=True,
        check=False,
    )
    if tree_proc.returncode == 0:
        return "HEAD", sorted(set(_parse_nul_names(tree_proc.stdout)))
    return "HEAD", []


def resolve_incremental_plan(
    root: Path,
    changed_files: Sequence[str],
    *,
    base_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Deterministically resolve targeted test modules, Cargo build flag, and Oracle flag."""
    all_parallel, all_serial = _discover_test_modules(root)
    all_modules = all_parallel + all_serial
    all_set = set(all_modules)
    norm_changed = sorted({p for p in (_normalize_rel_posix(c) for c in changed_files) if p})

    if not norm_changed:
        return {
            "enabled": True,
            "base_ref": base_ref,
            "changed_files": [],
            "selected_modules": [],
            "parallel_modules": [],
            "serial_modules": [],
            "skipped_modules_count": len(all_modules),
            "scope_escalated": False,
            "docs_only": True,
            "rust_changed": False,
            "run_cargo": False,
            "run_oracle": False,
        }

    rust_changed = any(_is_rust_path(p) for p in norm_changed)

    # 1. Core Shared Spine Escalation -> full Tier 1 test matrix
    if any(_is_core_spine_path(p) for p in norm_changed):
        return {
            "enabled": True,
            "base_ref": base_ref,
            "changed_files": norm_changed,
            "selected_modules": list(all_modules),
            "parallel_modules": list(all_parallel),
            "serial_modules": list(all_serial),
            "skipped_modules_count": 0,
            "scope_escalated": True,
            "docs_only": False,
            "rust_changed": rust_changed,
            "run_cargo": rust_changed,
            "run_oracle": True,
        }

    # 2. Docs / Diagrams Only fast lane (< 1.5s: Tier 0 + test_doc_parity_gate.py only)
    if all(_is_doc_or_diagram_only_path(p) for p in norm_changed):
        doc_selected = ["tests/test_doc_parity_gate.py"] if "tests/test_doc_parity_gate.py" in all_set else []
        p_mods, s_mods = _partition_test_modules(doc_selected)
        ordered = p_mods + s_mods
        return {
            "enabled": True,
            "base_ref": base_ref,
            "changed_files": norm_changed,
            "selected_modules": ordered,
            "parallel_modules": p_mods,
            "serial_modules": s_mods,
            "skipped_modules_count": len(all_modules) - len(ordered),
            "scope_escalated": False,
            "docs_only": True,
            "rust_changed": False,
            "run_cargo": False,
            "run_oracle": False,
        }

    # 3. Targeted Module Selection
    test_contents: Dict[str, str] = {}
    for mod_rel in all_modules:
        mod_path = root / mod_rel
        if mod_path.is_file():
            test_contents[mod_rel] = mod_path.read_text(encoding="utf-8", errors="replace")

    selected_set: set[str] = set()
    unmatched_code = False

    for rel in norm_changed:
        if _is_doc_or_diagram_only_path(rel):
            if "tests/test_doc_parity_gate.py" in all_set:
                selected_set.add("tests/test_doc_parity_gate.py")
            continue

        if rel in all_set:
            selected_set.add(rel)
            stem = Path(rel).stem
            stem_re = re.compile(rf"\b{re.escape(stem)}\b")
            for mod_rel, content in test_contents.items():
                if rel in content or stem_re.search(content):
                    selected_set.add(mod_rel)
            continue

        if _is_rust_path(rel):
            rust_re = re.compile(
                r"\bcrates/|\bCargo\.toml\b|target/release/vesper|\bvesper-(?:core|guard|ctx|hud)\b|_SHARED_RUST_BIN"
            )
            rust_matches = {mod_rel for mod_rel, content in test_contents.items() if rust_re.search(content)}
            selected_set.update(rust_matches)
            unmatched_code |= not rust_matches
            continue

        stem = Path(rel).stem
        search_stems: List[str] = []
        if stem and stem not in _GENERIC_STEMS and len(stem) >= 3:
            search_stems.append(stem)
        stem_patterns = [re.compile(rf"\b{re.escape(s)}\b") for s in search_stems]

        matched_for_file: set[str] = set()
        for mod_rel, content in test_contents.items():
            if rel in content or any(pat.search(content) for pat in stem_patterns):
                matched_for_file.add(mod_rel)

        selected_set.update(matched_for_file)
        unmatched_code |= not matched_for_file

    scope_escalated = False
    if unmatched_code:
        if "tests/test_single_binary_lifecycle.py" in all_set:
            selected_set.add("tests/test_single_binary_lifecycle.py")
        elif all_modules:
            selected_set.update(all_modules)
            scope_escalated = True

    p_mods, s_mods = _partition_test_modules([m for m in all_modules if m in selected_set])
    ordered_selected = p_mods + s_mods
    run_oracle = bool(
        rust_changed
        or scope_escalated
        or any(p.startswith("conformance/") for p in norm_changed)
    )

    return {
        "enabled": True,
        "base_ref": base_ref,
        "changed_files": norm_changed,
        "selected_modules": ordered_selected,
        "parallel_modules": p_mods,
        "serial_modules": s_mods,
        "skipped_modules_count": len(all_modules) - len(ordered_selected),
        "scope_escalated": scope_escalated,
        "docs_only": False,
        "rust_changed": rust_changed,
        "run_cargo": rust_changed,
        "run_oracle": run_oracle,
    }


def _resolve_prebuilt_rust_bin(rust_bin: Optional[Path]) -> Optional[Path]:
    if rust_bin is not None:
        cand = Path(rust_bin).expanduser()
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return cand.resolve()
        return None
    env_raw = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
    if env_raw:
        cand = Path(env_raw).expanduser()
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return cand.resolve()
    return None


def _compute_rust_tree_fingerprint(root: Path) -> Optional[str]:
    cargo_toml = root / "Cargo.toml"
    crates_dir = root / "crates"
    if not cargo_toml.is_file() or not crates_dir.is_dir():
        return None
    digest = hashlib.sha256()
    tracked: List[Path] = [cargo_toml]
    cargo_lock = root / "Cargo.lock"
    if cargo_lock.is_file():
        tracked.append(cargo_lock)
    for sub in sorted(crates_dir.rglob("*")):
        if sub.is_file() and not sub.is_symlink() and (
            sub.suffix in {".rs", ".json"} or sub.name == "Cargo.toml"
        ):
            tracked.append(sub)
    for fpath in tracked:
        rel = fpath.relative_to(root).as_posix()
        digest.update(rel.encode("ascii", errors="replace") + b"\x00")
        digest.update(fpath.read_bytes() + b"\x00")
    return digest.hexdigest()


def _rust_cache_binary_path(root: Path) -> Optional[Path]:
    override = os.environ.get("VESPER_FAST_VERIFY_CACHE_DIR", "").strip()
    if override.lower() in {"0", "none", "disable", "disabled"}:
        return None
    fp = _compute_rust_tree_fingerprint(root)
    if not fp:
        return None
    if override:
        base_dir = Path(override).expanduser()
    else:
        xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
        base_dir = (Path(xdg).expanduser() if xdg else (Path.home() / ".cache")) / "vesper-fast-verify"
    bin_name = "vesper.exe" if os.name == "nt" else "vesper"
    return base_dir / f"rust-{fp[:20]}" / bin_name


def _store_rust_cache_binary(root: Path, built_bin: Path) -> Optional[Path]:
    if not built_bin.is_file():
        return None
    dest = _rust_cache_binary_path(root)
    if dest is None:
        return None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(str(dest.parent), 0o700)
        tmp_dest = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
        shutil.copy2(built_bin, tmp_dest)
        os.chmod(str(tmp_dest), 0o700)
        os.replace(str(tmp_dest), str(dest))
        return dest.resolve()
    except OSError:
        return None


def _run_python_test_matrix(
    root: Path,
    python_bin: str,
    workers: int,
    label: str,
    selected_partition: Optional[Tuple[List[str], List[str]]] = None,
    extra_env: Optional[Dict[str, str]] = None,
    concurrent_side_task: Optional[Any] = None,
) -> Tuple[StepResult, Optional[StepResult]]:
    t0 = time.perf_counter()
    parallel_mods, serial_mods = (
        selected_partition if selected_partition is not None else _discover_test_modules(root)
    )
    eff_workers = max(1, workers)
    side_result: Optional[StepResult] = None

    parallel_results: List[Dict[str, Any]] = []
    t_par0 = time.perf_counter()
    if parallel_mods or concurrent_side_task is not None:
        max_pool = min(eff_workers, len(parallel_mods)) + (1 if concurrent_side_task is not None else 0)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, max_pool)) as pool:
            side_fut = pool.submit(concurrent_side_task) if concurrent_side_task is not None else None
            fut_map = {
                pool.submit(_run_single_unittest_module, root, python_bin, rel, f"p{idx}", extra_env): rel
                for idx, rel in enumerate(parallel_mods)
            }
            by_rel: Dict[str, Dict[str, Any]] = {}
            for fut in concurrent.futures.as_completed(fut_map):
                rel = fut_map[fut]
                by_rel[rel] = fut.result()
            parallel_results = [by_rel[r] for r in parallel_mods]
            if side_fut is not None:
                side_result = side_fut.result()
    parallel_wall_s = time.perf_counter() - t_par0

    if (parallel_mods or side_result is not None) and serial_mods:
        time.sleep(0.05)

    t_ser0 = time.perf_counter()
    serial_results: List[Dict[str, Any]] = []
    for idx, rel in enumerate(serial_mods):
        serial_results.append(_run_single_unittest_module(root, python_bin, rel, f"s{idx}", extra_env))
    serial_wall_s = time.perf_counter() - t_ser0

    all_results = parallel_results + serial_results
    failures = [r for r in all_results if not r["ok"]]
    total_tests = sum(int(r.get("tests_ran", 0)) for r in all_results)
    all_cleaned = all(bool(r.get("isolated_tmp_cleaned", False)) for r in all_results)
    elapsed = time.perf_counter() - t0

    matrix_step = StepResult(
        name=label,
        ok=len(failures) == 0 and all_cleaned,
        elapsed_s=elapsed,
        details={
            "python": python_bin,
            "workers": eff_workers,
            "parallel_modules": len(parallel_mods),
            "serial_tail_modules": len(serial_mods),
            "parallel_wall_s": round(parallel_wall_s, 3),
            "serial_tail_wall_s": round(serial_wall_s, 3),
            "total_tests_ran": total_tests,
            "all_isolated_tmp_cleaned": all_cleaned,
            "failed_modules": [
                {"module": f["module"], "returncode": f["returncode"], "output_tail": f.get("output_tail", "")}
                for f in failures
            ],
        },
    )
    return matrix_step, side_result


def _find_offline_cargo(root: Path) -> Optional[Path]:
    if not (root / "Cargo.toml").is_file():
        return None
    home_cargo = Path.home() / ".cargo" / "bin" / "cargo"
    if home_cargo.is_file() and os.access(str(home_cargo), os.X_OK):
        cargo_bin = home_cargo
    else:
        which_cargo = shutil.which("cargo")
        if not which_cargo:
            return None
        cargo_bin = Path(which_cargo)
    cache_dir = Path.home() / ".cargo" / "registry" / "cache"
    if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
        return None
    return cargo_bin


def _cleanup_cargo_target(root: Path, cargo_bin: Optional[Path]) -> None:
    target_dir = root / "target"
    if not target_dir.exists():
        return
    if cargo_bin is not None:
        subprocess.run(
            [str(cargo_bin), "clean"],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
    if target_dir.is_dir():
        try:
            target_dir.rmdir()
        except OSError:
            shutil.rmtree(target_dir, ignore_errors=True)


def _run_cargo_prebuild_and_test(root: Path, cargo_bin: Path) -> StepResult:
    t0 = time.perf_counter()
    t_test0 = time.perf_counter()
    test_proc = subprocess.run(
        [str(cargo_bin), "test", "--offline"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    test_s = time.perf_counter() - t_test0
    if test_proc.returncode != 0:
        return StepResult(
            name="rust_offline_test_and_build",
            ok=False,
            elapsed_s=time.perf_counter() - t0,
            details={
                "stage": "cargo_test",
                "returncode": test_proc.returncode,
                "output_tail": "\n".join((test_proc.stdout + "\n" + test_proc.stderr).splitlines()[-30:]),
            },
        )

    t_build0 = time.perf_counter()
    build_proc = subprocess.run(
        [str(cargo_bin), "build", "--release", "--offline", "--bin", "vesper"],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    build_s = time.perf_counter() - t_build0
    rust_bin = root / "target" / "release" / "vesper"
    ok = build_proc.returncode == 0 and rust_bin.is_file()
    details: Dict[str, Any] = {
        "cargo_test_s": round(test_s, 3),
        "cargo_release_build_s": round(build_s, 3),
        "rust_binary_ready": rust_bin.is_file(),
    }
    if not ok:
        details["returncode"] = build_proc.returncode
        details["output_tail"] = "\n".join((build_proc.stdout + "\n" + build_proc.stderr).splitlines()[-30:])
    return StepResult(
        name="rust_offline_test_and_build",
        ok=ok,
        elapsed_s=time.perf_counter() - t0,
        details=details,
    )


def _run_conformance_oracle(
    root: Path,
    python_bin: str,
    use_rust_bin: bool,
    rust_bin_override: Optional[Path] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> StepResult:
    t0 = time.perf_counter()
    oracle_py = root / "conformance" / "run_oracle.py"
    if not oracle_py.is_file():
        return StepResult(
            name="conformance_oracle",
            ok=True,
            elapsed_s=time.perf_counter() - t0,
            details={"skipped": True, "reason": "conformance/run_oracle.py not present"},
        )

    cmd = [python_bin, "-B", str(oracle_py), "--json"]
    local_rust_bin = root / "target" / "release" / "vesper"
    candidate_rust_bin = (
        rust_bin_override
        if (rust_bin_override is not None and rust_bin_override.is_file())
        else (local_rust_bin if local_rust_bin.is_file() else None)
    )
    strict_rust = bool(use_rust_bin and candidate_rust_bin is not None)
    if strict_rust and candidate_rust_bin is not None:
        cmd.extend(["--rust-bin", str(candidate_rust_bin), "--strict-rust-decisions", "--rust-pager"])

    with tempfile.TemporaryDirectory(prefix="vfv_oracle_") as tmp_dir:
        env = {
            **os.environ,
            **(extra_env or {}),
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": tmp_dir,
            "TEMP": tmp_dir,
            "TMP": tmp_dir,
        }
        if not strict_rust:
            env.pop("VESPER_PREBUILT_RUST_BIN", None)
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    elapsed = time.perf_counter() - t0
    parsed: Dict[str, Any] = {}
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        parsed = {}
    ok = proc.returncode == 0 and bool(parsed.get("ok", proc.returncode == 0))
    details: Dict[str, Any] = {
        "strict_rust_differential": strict_rust,
        "total_passed": parsed.get("total_passed"),
        "total_vectors": parsed.get("total_vectors"),
    }
    if not ok:
        details["returncode"] = proc.returncode
        details["failures"] = parsed.get("failures", [])[:10]
        details["stderr_tail"] = "\n".join((proc.stderr or "").splitlines()[-20:])
    return StepResult(
        name="conformance_oracle",
        ok=ok,
        elapsed_s=elapsed,
        details=details,
    )


def _run_tarball_install_smoke(
    root: Path,
    python_bin: str,
    expected_version: str,
    rust_bin: Optional[Path],
) -> StepResult:
    """Package release tarball, air-gap install via `install.sh`, smoke-test pure-Rust CLI, and uninstall."""
    t0 = time.perf_counter()
    pkg_py = root / "scripts" / "package_release.py"
    install_sh = root / "scripts" / "install.sh"
    if not pkg_py.is_file() or not install_sh.is_file():
        return StepResult(
            name="tarball_install_smoke",
            ok=False,
            elapsed_s=time.perf_counter() - t0,
            details={"error": "Missing scripts/package_release.py or scripts/install.sh"},
        )
    cand_bin = rust_bin if (rust_bin is not None and rust_bin.is_file()) else (root / "target" / "release" / "vesper")
    if not cand_bin.is_file():
        return StepResult(
            name="tarball_install_smoke",
            ok=False,
            elapsed_s=time.perf_counter() - t0,
            details={"error": f"Compiled Rust binary not found at {cand_bin}"},
        )
    target = _detect_host_target()
    if target is None:
        return StepResult(
            name="tarball_install_smoke",
            ok=True,
            elapsed_s=time.perf_counter() - t0,
            details={"skipped": True, "reason": "Unsupported host target triple for tarball smoke"},
        )

    with tempfile.TemporaryDirectory(prefix="vfv_tarball_") as tmp:
        tmp_root = Path(tmp).resolve()
        dist_dir = tmp_root / "dist"
        clean_home = tmp_root / "clean_home"
        clean_home.mkdir(mode=0o700)
        state_dir = clean_home / ".vesper"

        pkg_proc = subprocess.run(
            [
                python_bin,
                "-B",
                str(pkg_py),
                "--binary",
                str(cand_bin),
                "--target",
                target,
                "--version",
                expected_version,
                "--out-dir",
                str(dist_dir),
                "--json",
            ],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        if pkg_proc.returncode != 0:
            return StepResult(
                name="tarball_install_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "package_release", "stderr": pkg_proc.stderr[-600:]},
            )
        pkg_doc = json.loads(pkg_proc.stdout)
        tarball_path = Path(pkg_doc["tarball"])
        checksums_path = Path(pkg_doc["checksums_file"])

        clean_env = {
            "HOME": str(clean_home),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "VESPER_DOCTOR_PROBE_HOME": str(clean_home),
            "VESPER_UP_HOOK_PROBE_HOME": str(clean_home),
            "VESPER_STATE_DIR": str(state_dir),
            "TMPDIR": str(tmp_root),
        }
        inst_proc = subprocess.run(
            [
                "/bin/sh",
                str(dist_dir / "install.sh"),
                "--version",
                f"v{expected_version}",
                "--tarball",
                str(tarball_path),
                "--checksums",
                str(checksums_path),
                "--home",
                str(clean_home),
                "--activate",
            ],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if inst_proc.returncode != 0:
            return StepResult(
                name="tarball_install_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "install_sh", "stderr": inst_proc.stderr[-600:], "stdout": inst_proc.stdout[-600:]},
            )

        vesper_exe = clean_home / ".local" / "bin" / "vesper"
        ver_proc = subprocess.run(
            [str(vesper_exe), "--version"],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        ver_out = ver_proc.stdout.strip()
        if ver_proc.returncode != 0 or ver_out != f"vesper {expected_version}":
            return StepResult(
                name="tarball_install_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "version", "got": ver_out, "expected": f"vesper {expected_version}"},
            )

        doc_proc = subprocess.run(
            [str(vesper_exe), "doctor", "--json"],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            doc_json = json.loads(doc_proc.stdout)
        except ValueError:
            doc_json = {}
        topology = doc_json.get("engine", {}).get("topology")
        if (
            doc_proc.returncode != 0
            or not doc_json.get("ok")
            or doc_json.get("version") != expected_version
            or topology != "single-binary"
            or "python_engine" in doc_json.get("engine", {})
        ):
            return StepResult(
                name="tarball_install_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={
                    "stage": "doctor",
                    "returncode": doc_proc.returncode,
                    "version": doc_json.get("version"),
                    "topology": topology,
                    "engine": doc_json.get("engine"),
                },
            )

        rules_proc = subprocess.run(
            [str(vesper_exe), "rules", "--json"],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            rules_doc = json.loads(rules_proc.stdout)
        except ValueError:
            rules_doc = {}
        total_locks = rules_doc.get("factory_capability", {}).get("total_factory_locks")
        if rules_proc.returncode != 0 or total_locks != 38:
            return StepResult(
                name="tarball_install_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "rules", "returncode": rules_proc.returncode, "total_locks": total_locks},
            )

        gain_proc = subprocess.run(
            [str(vesper_exe), "gain", "--json"],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        svg_path = tmp_root / "card.svg"
        card_proc = subprocess.run(
            [str(vesper_exe), "card", "--svg", str(svg_path)],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            gain_doc = json.loads(gain_proc.stdout)
            svg_bytes = svg_path.read_bytes()
            svg_mode = stat.S_IMODE(svg_path.stat().st_mode)
            svg_tag = ET.fromstring(svg_bytes).tag
        except Exception as exc:
            return StepResult(
                name="tarball_install_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "card_svg", "error": str(exc)},
            )

        uninst_proc = subprocess.run(
            [str(vesper_exe), "uninstall", "--home", str(clean_home), "--purge-data", "--json"],
            cwd=str(tmp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )

        smoke_ok = (
            gain_proc.returncode == 0
            and card_proc.returncode == 0
            and gain_doc.get("has_events") is False
            and set(gain_doc.get("savings", {}).values()) == {0}
            and svg_mode == 0o600
            and svg_bytes.isascii()
            and svg_tag == "{http://www.w3.org/2000/svg}svg"
            and uninst_proc.returncode == 0
            and not vesper_exe.exists()
            and not state_dir.exists()
        )
        return StepResult(
            name="tarball_install_smoke",
            ok=smoke_ok,
            elapsed_s=time.perf_counter() - t0,
            details={
                "tarball": tarball_path.name,
                "tarball_sha256": pkg_doc.get("tarball_sha256"),
                "version": ver_out,
                "topology": topology,
                "builtin_runtime_locks": total_locks,
                "svg_mode": oct(svg_mode),
                "svg_ascii": svg_bytes.isascii(),
                "uninstalled_cleanly": not vesper_exe.exists() and not state_dir.exists(),
            },
        )


def run_tier0(
    root: Path,
    python_bin: str,
    *,
    standalone: bool = True,
    rust_bin: Optional[Path] = None,
) -> Tuple[List[StepResult], str, int]:
    """Execute Tier 0 (< 5s Docs & Static Gate) and return `(steps, version, porcelain_commands_count)`."""
    steps: List[StepResult] = []
    version = ""
    porcelain_count = 6

    # 1. doc_parity_lint
    t0 = time.perf_counter()
    doc_lint_py = root / "scripts" / "doc_parity_lint.py"
    if doc_lint_py.is_file():
        doc_mod = _load_script_module("vesper_fast_verify_doc_parity", doc_lint_py)
        d_rep = doc_mod.scan_doc_parity(root)
        version = d_rep.version
        porcelain_count = d_rep.porcelain_commands_count
        steps.append(
            StepResult(
                name="doc_parity_lint",
                ok=d_rep.ok,
                elapsed_s=time.perf_counter() - t0,
                details={
                    "version": d_rep.version,
                    "porcelain_commands_count": d_rep.porcelain_commands_count,
                    "violation_count": len(d_rep.violations),
                    "violations": [v.to_dict() for v in d_rep.violations[:20]],
                },
            )
        )
    else:
        steps.append(
            StepResult(
                name="doc_parity_lint",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"error": "Missing scripts/doc_parity_lint.py"},
            )
        )

    # 2. privacy_lint
    t1 = time.perf_counter()
    priv_lint_py = root / "scripts" / "privacy_lint.py"
    if priv_lint_py.is_file():
        priv_mod = _load_script_module("vesper_fast_verify_privacy", priv_lint_py)
        p_rep = priv_mod.scan_repository(root)
        steps.append(
            StepResult(
                name="privacy_lint",
                ok=p_rep.ok,
                elapsed_s=time.perf_counter() - t1,
                details={
                    "scanned_files": p_rep.scanned_files,
                    "violation_count": len(p_rep.violations),
                    "violations": [v.to_dict() for v in p_rep.violations[:20]],
                },
            )
        )
    else:
        steps.append(
            StepResult(
                name="privacy_lint",
                ok=False,
                elapsed_s=time.perf_counter() - t1,
                details={"error": "Missing scripts/privacy_lint.py"},
            )
        )

    # 3. pure-English doc/workflow/source/CLI check
    steps.append(_check_pure_english_gate(root, rust_bin=rust_bin))

    # Higher tiers run this module in the matrix.
    gate_test = root / "tests" / "test_doc_parity_gate.py"
    if standalone and gate_test.is_file():
        t2 = time.perf_counter()
        mod_res = _run_single_unittest_module(root, python_bin, "tests/test_doc_parity_gate.py", "t0")
        steps.append(
            StepResult(
                name="test_doc_parity_gate",
                ok=bool(mod_res["ok"]),
                elapsed_s=time.perf_counter() - t2,
                details=mod_res,
            )
        )

    return steps, version, porcelain_count


def run_verification(
    root: Path,
    tier: int = 1,
    workers: int = 0,
    no_rust: bool = False,
    secondary_python: Optional[str] = None,
    changed: bool = False,
    changed_since: Optional[str] = None,
    rust_bin: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run Tier 0, Tier 1, or Tier 2 verification and return a structured report."""
    del secondary_python  # Retained for CLI backward compatibility; pure-Rust engine has zero Python runtime.
    t_total0 = time.perf_counter()
    root_resolved = Path(root).resolve()
    primary_py = sys.executable
    eff_workers = workers if workers > 0 else min(os.cpu_count() or 4, 8)
    incremental_active = bool(changed or changed_since)

    explicit_prebuilt = None if no_rust else _resolve_prebuilt_rust_bin(rust_bin)
    steps, version, _porcelain_cnt = run_tier0(
        root_resolved,
        primary_py,
        standalone=tier == 0,
        rust_bin=explicit_prebuilt,
    )
    tier0_elapsed = time.perf_counter() - t_total0
    tier1_elapsed: Optional[float] = None
    tier2_elapsed: Optional[float] = None

    inc_plan: Optional[Dict[str, Any]] = None
    if incremental_active:
        try:
            base_ref, git_changed = collect_git_changed_files(
                root_resolved,
                changed=bool(changed),
                changed_since=changed_since,
            )
            inc_plan = resolve_incremental_plan(root_resolved, git_changed, base_ref=base_ref)
        except Exception as exc:
            steps.append(
                StepResult(
                    name="incremental_plan",
                    ok=False,
                    elapsed_s=0.0,
                    details={"error": str(exc)},
                )
            )

    incremental_meta: Dict[str, Any] = (
        {
            "enabled": True,
            "base_ref": inc_plan["base_ref"],
            "changed_files": inc_plan["changed_files"],
            "selected_modules": inc_plan["selected_modules"],
            "skipped_modules_count": inc_plan["skipped_modules_count"],
            "scope_escalated": inc_plan["scope_escalated"],
        }
        if inc_plan is not None
        else {
            "enabled": False,
            "base_ref": None,
            "changed_files": [],
            "selected_modules": [],
            "skipped_modules_count": 0,
            "scope_escalated": False,
        }
    )

    if tier >= 1 and all(s.ok for s in steps):
        rust_changed = bool(inc_plan and inc_plan.get("rust_changed"))
        effective_rust_bin: Optional[Path] = None
        if not no_rust:
            if explicit_prebuilt is not None and (rust_bin is not None or not rust_changed):
                effective_rust_bin = explicit_prebuilt
            elif inc_plan is not None:
                changed_rust_paths = {p for p in inc_plan["changed_files"] if _is_rust_path(p)}
                if changed_rust_paths <= {"Cargo.toml", "Cargo.lock"}:
                    cached_cand = _rust_cache_binary_path(root_resolved)
                    if cached_cand is not None and cached_cand.is_file() and os.access(str(cached_cand), os.X_OK):
                        effective_rust_bin = cached_cand.resolve()

        should_run_cargo = False
        if not no_rust:
            if inc_plan is not None:
                should_run_cargo = bool(inc_plan["run_cargo"]) and effective_rust_bin is None
            elif effective_rust_bin is None:
                should_run_cargo = True

        cargo_bin = _find_offline_cargo(root_resolved) if should_run_cargo else None
        had_preexisting_target = (root_resolved / "target").exists()
        try:
            if cargo_bin is not None:
                rust_step = _run_cargo_prebuild_and_test(root_resolved, cargo_bin)
                steps.append(rust_step)
                if rust_step.ok:
                    built_bin = root_resolved / "target" / "release" / "vesper"
                    cached_saved = _store_rust_cache_binary(root_resolved, built_bin)
                    effective_rust_bin = cached_saved if cached_saved is not None else built_bin.resolve()

            child_extra_env: Dict[str, str] = {}
            if effective_rust_bin is not None and effective_rust_bin.is_file():
                child_extra_env["VESPER_PREBUILT_RUST_BIN"] = str(effective_rust_bin)

            selected_partition: Optional[Tuple[List[str], List[str]]] = (
                (inc_plan["parallel_modules"], inc_plan["serial_modules"]) if inc_plan is not None else None
            )
            should_run_matrix = inc_plan is None or len(inc_plan["selected_modules"]) > 0
            should_run_oracle = inc_plan is None or bool(inc_plan["run_oracle"])

            if all(s.ok for s in steps):
                use_oracle_rust = (not no_rust) and (effective_rust_bin is not None or cargo_bin is not None)
                oracle_fn = (
                    (
                        lambda: _run_conformance_oracle(
                            root=root_resolved,
                            python_bin=primary_py,
                            use_rust_bin=use_oracle_rust,
                            rust_bin_override=effective_rust_bin,
                            extra_env=child_extra_env,
                        )
                    )
                    if should_run_oracle
                    else None
                )
                if should_run_matrix:
                    matrix_step, oracle_step = _run_python_test_matrix(
                        root=root_resolved,
                        python_bin=primary_py,
                        workers=eff_workers,
                        label="python_primary_tests",
                        selected_partition=selected_partition,
                        extra_env=child_extra_env,
                        concurrent_side_task=oracle_fn,
                    )
                    steps.append(matrix_step)
                    if oracle_step is not None:
                        steps.append(oracle_step)
                elif oracle_fn is not None:
                    steps.append(oracle_fn())
            tier1_elapsed = time.perf_counter() - t_total0

            if tier >= 2 and all(s.ok for s in steps) and not no_rust:
                steps.append(
                    _run_tarball_install_smoke(
                        root=root_resolved,
                        python_bin=primary_py,
                        expected_version=version,
                        rust_bin=effective_rust_bin,
                    )
                )
        finally:
            if cargo_bin is not None and not had_preexisting_target:
                _cleanup_cargo_target(root_resolved, cargo_bin)

        if tier >= 2:
            tier2_elapsed = time.perf_counter() - t_total0

    total_elapsed = time.perf_counter() - t_total0
    overall_ok = all(s.ok for s in steps)
    return {
        "ok": overall_ok,
        "tier": tier,
        "version": version,
        "workers": eff_workers,
        "no_rust": bool(no_rust),
        "incremental": incremental_meta,
        "tier0_elapsed_s": round(tier0_elapsed, 3),
        "tier1_elapsed_s": round(tier1_elapsed, 3) if tier1_elapsed is not None else None,
        "tier2_elapsed_s": round(tier2_elapsed, 3) if tier2_elapsed is not None else None,
        "total_elapsed_s": round(total_elapsed, 3),
        "steps": [s.to_dict() for s in steps],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="VesperOS Multi-Core Pure-Rust Tiered Verification Runner."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Repository root directory (defaults to VesperOS repo root).",
    )
    parser.add_argument(
        "--tier",
        type=int,
        choices=(0, 1, 2),
        default=1,
        help="Verification tier: 0 (<5s docs/static), 1 (multi-core dev/QA), 2 (clean-HOME tarball install smoke).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=0,
        help="Concurrent black-box test workers (default: min(os.cpu_count(), 8)).",
    )
    parser.add_argument(
        "--no-rust",
        action="store_true",
        help="Skip offline Cargo test/build (for fixture unit testing).",
    )
    parser.add_argument(
        "--changed",
        action="store_true",
        help="Run incremental target selection for changed/untracked git files (or HEAD~1..HEAD when clean).",
    )
    parser.add_argument(
        "--changed-since",
        type=str,
        default=None,
        metavar="GIT_REF",
        help="Run incremental target selection for files changed in <git_ref>..HEAD unioned with working tree.",
    )
    parser.add_argument(
        "--rust-bin",
        type=Path,
        default=None,
        help="Prebuilt vesper Rust executable for the current tree (skips Cargo when supplied explicitly).",
    )
    parser.add_argument(
        "--secondary-python",
        type=str,
        default=None,
        help="Retained for CLI compatibility (no-op in pure-Rust single-engine builds).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON report.",
    )

    args = parser.parse_args(argv)
    if not args.root.is_dir():
        print(f"error: repository root does not exist: {args.root}", file=sys.stderr)
        return 2
    if args.rust_bin is not None:
        cand_rust = args.rust_bin.expanduser()
        if not (cand_rust.is_file() and os.access(str(cand_rust), os.X_OK)):
            print(f"error: --rust-bin is not an executable file: {args.rust_bin}", file=sys.stderr)
            return 2

    report = run_verification(
        root=args.root,
        tier=args.tier,
        workers=args.workers,
        no_rust=bool(args.no_rust),
        secondary_python=args.secondary_python,
        changed=bool(args.changed),
        changed_since=args.changed_since,
        rust_bin=args.rust_bin,
    )
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"[fast_verify] tier={report['tier']} version={report['version']} "
            f"status={status} elapsed={report['total_elapsed_s']:.3f}s"
        )
        for st in report["steps"]:
            st_flag = "OK" if st["ok"] else "FAIL"
            print(f"  - {st['name']}: {st_flag} ({st['elapsed_s']:.3f}s)")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
