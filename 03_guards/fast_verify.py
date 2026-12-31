#!/usr/bin/env python3
"""VesperOS Multi-Core Tiered Verification Runner (`03_guards/fast_verify.py`).

100% Python 3.9+ stdlib, pure ASCII (`byte < 128`), zero external dependencies,
and zero network stdlib imports.

Tiers:
  --tier 0 : Sub-5s Docs & Static Gate (`doc_parity_lint`, `privacy_lint`,
             pure-English doc/workflow/CLI `--help` check, `test_doc_parity_gate`).
  --tier 1 : Multi-Core Dev & QA Gate (Tier 0 + optional one-shot offline Cargo
             test/release pre-build + isolated-TMPDIR multi-core Python test pool +
             uncontended serial timing tail + `conformance/run_oracle.py`, with
             guaranteed `cargo clean` before exit).
  --tier 2 : Pre-Release Dual-Python + Cold Wheel Gate (Tier 1 on primary Python +
             multi-core pool & serial tail on secondary Python 3.9 when present +
             isolated `--no-index --no-cache-dir` wheel install, `vesper doctor`
             `scanned_files == 59`, `vesper gain --json`, and `0600` `card --svg`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import venv
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True

# Timing-sensitive or whole-tree residue suites run sequentially with zero concurrent CPU load.
SERIAL_TAIL_ORDER: Tuple[str, ...] = (
    "test_v30_m2_evolve_and_council.py",
    "test_redline_guard_perf.py",
    "test_redline_guard.py",
    "test_v19_prompt_budget_and_state.py",
    "test_fast_scan_cache.py",
    "test_v40_m1_rust_customs_up_and_card.py",
    "test_nightwatch_racer.py",
    "test_e2e_vesper.py",
)
SERIAL_TAIL_SET: frozenset[str] = frozenset(SERIAL_TAIL_ORDER)

_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]")
_ALLOWED_README_NAV = "[\u7b80\u4f53\u4e2d\u6587](README.zh-CN.md)"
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


def _check_pure_english_gate(root: Path) -> StepResult:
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
            if fname.endswith(".md") and not fname.startswith("._"):
                targets.append(Path(dirpath) / fname)

    pyproj = root / "pyproject.toml"
    if pyproj.is_file():
        targets.append(pyproj)
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        targets.extend(sorted(wf_dir.glob("*.yml")))

    for fpath in targets:
        if fpath.is_symlink() or not fpath.is_file():
            continue
        rel = fpath.resolve().relative_to(root.resolve()).as_posix()
        if rel == "README.zh-CN.md":
            continue
        txt = fpath.read_text(encoding="utf-8", errors="replace")
        if rel == "README.md":
            txt = txt.replace(_ALLOWED_README_NAV, "", 1)
        hits = _CJK_RE.findall(txt)
        if hits:
            violations.append((rel, len(hits)))

    handlers_py = root / "02_kernel" / "_cli_handlers.py"
    checked_parsers = 0
    if handlers_py.is_file():
        try:
            cli_mod = _load_script_module("vesper_fast_verify_cli_help", handlers_py)
            root_parser = cli_mod.build_parser()

            def _walk_parsers(parser: argparse.ArgumentParser, prefix: Tuple[str, ...] = ()) -> None:
                nonlocal checked_parsers
                checked_parsers += 1
                help_txt = parser.format_help()
                h_hits = _CJK_RE.findall(help_txt)
                if h_hits:
                    label = " ".join(prefix) if prefix else "vesper"
                    violations.append((f"cli_help:{label}", len(h_hits)))
                for action in getattr(parser, "_actions", ()):
                    if isinstance(action, argparse._SubParsersAction):
                        for name, child in sorted(action.choices.items()):
                            _walk_parsers(child, prefix + (name,))

            _walk_parsers(root_parser)
        except Exception as exc:
            violations.append((f"cli_parser_load_error:{exc}", 1))

    elapsed = time.perf_counter() - t0
    return StepResult(
        name="english_only_gate",
        ok=len(violations) == 0,
        elapsed_s=elapsed,
        details={
            "checked_files": len(targets),
            "checked_cli_parsers": checked_parsers,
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
) -> Dict[str, Any]:
    """Execute one unittest module inside its own isolated auto-cleaned TMPDIR."""
    dotted = _rel_test_to_dotted(rel_posix)
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"vfv_{worker_tag}_") as isolated_tmp:
        tmp_str = str(Path(isolated_tmp).resolve())
        env = {
            **os.environ,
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


def _discover_test_modules(root: Path) -> Tuple[List[str], List[str]]:
    """Partition `tests/test_*.py` and `contrib/labs/tests/test_*.py` into parallel + serial tail."""
    discovered: List[str] = []
    for sub_dir in ("tests", "contrib/labs/tests"):
        dpath = root / sub_dir
        if not dpath.is_dir():
            continue
        for p in sorted(dpath.glob("test_*.py")):
            if p.is_file() and not p.is_symlink():
                discovered.append(p.relative_to(root).as_posix())

    parallel: List[str] = []
    serial_by_name: Dict[str, List[str]] = {}
    for rel in discovered:
        fname = Path(rel).name
        if fname in SERIAL_TAIL_SET:
            serial_by_name.setdefault(fname, []).append(rel)
        else:
            parallel.append(rel)

    serial_ordered: List[str] = []
    for fname in SERIAL_TAIL_ORDER:
        serial_ordered.extend(serial_by_name.get(fname, ()))
    return parallel, serial_ordered


def _run_python_test_matrix(
    root: Path,
    python_bin: str,
    workers: int,
    label: str,
) -> StepResult:
    t0 = time.perf_counter()
    parallel_mods, serial_mods = _discover_test_modules(root)
    eff_workers = max(1, workers)

    parallel_results: List[Dict[str, Any]] = []
    t_par0 = time.perf_counter()
    if parallel_mods:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(eff_workers, len(parallel_mods))) as pool:
            fut_map = {
                pool.submit(_run_single_unittest_module, root, python_bin, rel, f"p{idx}"): rel
                for idx, rel in enumerate(parallel_mods)
            }
            by_rel: Dict[str, Dict[str, Any]] = {}
            for fut in concurrent.futures.as_completed(fut_map):
                rel = fut_map[fut]
                by_rel[rel] = fut.result()
            parallel_results = [by_rel[r] for r in parallel_mods]
    parallel_wall_s = time.perf_counter() - t_par0

    if parallel_mods and serial_mods:
        time.sleep(0.2)

    t_ser0 = time.perf_counter()
    serial_results: List[Dict[str, Any]] = []
    for idx, rel in enumerate(serial_mods):
        serial_results.append(_run_single_unittest_module(root, python_bin, rel, f"s{idx}"))
    serial_wall_s = time.perf_counter() - t_ser0

    all_results = parallel_results + serial_results
    failures = [r for r in all_results if not r["ok"]]
    total_tests = sum(int(r.get("tests_ran", 0)) for r in all_results)
    all_cleaned = all(bool(r.get("isolated_tmp_cleaned", False)) for r in all_results)
    elapsed = time.perf_counter() - t0

    return StepResult(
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


def _run_conformance_oracle(root: Path, python_bin: str, use_rust_bin: bool) -> StepResult:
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
    rust_bin = root / "target" / "release" / "vesper"
    strict_rust = bool(use_rust_bin and rust_bin.is_file())
    if strict_rust:
        cmd.extend(["--rust-bin", str(rust_bin), "--strict-rust-decisions", "--rust-pager"])

    with tempfile.TemporaryDirectory(prefix="vfv_oracle_") as tmp_dir:
        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": tmp_dir,
            "TEMP": tmp_dir,
            "TMP": tmp_dir,
        }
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


def _run_cold_wheel_smoke(root: Path, expected_version: str, expected_scanned_files: int) -> StepResult:
    t0 = time.perf_counter()
    build_py = root / "_vesper_build.py"
    if not build_py.is_file():
        return StepResult(
            name="cold_wheel_smoke",
            ok=False,
            elapsed_s=time.perf_counter() - t0,
            details={"error": "Missing _vesper_build.py"},
        )

    with tempfile.TemporaryDirectory(prefix="vfv_wheel_") as tmp:
        tmp_root = Path(tmp).resolve()
        wheelhouse = tmp_root / "wheelhouse"
        wheelhouse.mkdir()
        backend = _load_script_module("vesper_fast_verify_wheel_backend", build_py)
        whl_name = backend.build_wheel(str(wheelhouse))
        whl_path = wheelhouse / whl_name

        venv_dir = tmp_root / "venv"
        venv.create(str(venv_dir), with_pip=True)
        bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        py_exe = bin_dir / ("python.exe" if os.name == "nt" else "python")
        vesper_exe = bin_dir / ("vesper.exe" if os.name == "nt" else "vesper")

        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(tmp_root),
            "TEMP": str(tmp_root),
            "TMP": str(tmp_root),
        }
        inst = subprocess.run(
            [
                str(py_exe),
                "-B",
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-cache-dir",
                "--find-links",
                str(wheelhouse),
                "--no-build-isolation",
                "--no-deps",
                "--no-compile",
                str(whl_path),
            ],
            cwd=str(tmp_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if inst.returncode != 0:
            return StepResult(
                name="cold_wheel_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "pip_install", "stderr": inst.stderr[-800:]},
            )

        ver_proc = subprocess.run(
            [str(vesper_exe), "--version"],
            cwd=str(tmp_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        ver_out = ver_proc.stdout.strip()
        if ver_proc.returncode != 0 or ver_out != f"vesper {expected_version}":
            return StepResult(
                name="cold_wheel_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "version", "got": ver_out, "expected": f"vesper {expected_version}"},
            )

        doc_proc = subprocess.run(
            [str(vesper_exe), "doctor", "--json"],
            cwd=str(tmp_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            doc_json = json.loads(doc_proc.stdout)
        except ValueError:
            doc_json = {}
        scanned = doc_json.get("checks", {}).get("privacy_lint", {}).get("scanned_files")
        if (
            doc_proc.returncode != 0
            or not doc_json.get("ok")
            or doc_json.get("version") != expected_version
            or scanned != expected_scanned_files
        ):
            return StepResult(
                name="cold_wheel_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={
                    "stage": "doctor",
                    "returncode": doc_proc.returncode,
                    "version": doc_json.get("version"),
                    "scanned_files": scanned,
                    "expected_scanned_files": expected_scanned_files,
                },
            )

        empty_state = tmp_root / "empty_state"
        card_env = {**env, "VESPER_RUST_BIN": "disabled", "VESPER_STATE_DIR": str(empty_state)}
        gain_proc = subprocess.run(
            [str(vesper_exe), "gain", "--json"],
            cwd=str(tmp_root),
            env=card_env,
            capture_output=True,
            text=True,
            check=False,
        )
        svg_path = tmp_root / "card.svg"
        card_proc = subprocess.run(
            [str(vesper_exe), "card", "--svg", str(svg_path)],
            cwd=str(tmp_root),
            env=card_env,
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
                name="cold_wheel_smoke",
                ok=False,
                elapsed_s=time.perf_counter() - t0,
                details={"stage": "card_svg", "error": str(exc)},
            )

        card_ok = (
            gain_proc.returncode == 0
            and card_proc.returncode == 0
            and gain_doc.get("has_events") is False
            and set(gain_doc.get("savings", {}).values()) == {0}
            and svg_mode == 0o600
            and svg_bytes.isascii()
            and svg_tag == "{http://www.w3.org/2000/svg}svg"
        )
        return StepResult(
            name="cold_wheel_smoke",
            ok=card_ok,
            elapsed_s=time.perf_counter() - t0,
            details={
                "wheel": whl_name,
                "version": ver_out,
                "scanned_files": scanned,
                "svg_mode": oct(svg_mode),
                "svg_ascii": svg_bytes.isascii(),
            },
        )


def run_tier0(
    root: Path, python_bin: str, *, standalone: bool = True,
) -> Tuple[List[StepResult], str, int]:
    """Execute Tier 0 (< 5s Docs & Static Gate) and return `(steps, version, wheel_scanned_files)`."""
    steps: List[StepResult] = []
    version = ""
    wheel_scanned = 59

    # 1. doc_parity_lint
    t0 = time.perf_counter()
    doc_lint_py = root / "03_guards" / "doc_parity_lint.py"
    if doc_lint_py.is_file():
        doc_mod = _load_script_module("vesper_fast_verify_doc_parity", doc_lint_py)
        d_rep = doc_mod.scan_doc_parity(root)
        version = d_rep.version
        wheel_scanned = d_rep.wheel_scanned_files
        steps.append(
            StepResult(
                name="doc_parity_lint",
                ok=d_rep.ok,
                elapsed_s=time.perf_counter() - t0,
                details={
                    "version": d_rep.version,
                    "wheel_scanned_files": d_rep.wheel_scanned_files,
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
                details={"error": "Missing 03_guards/doc_parity_lint.py"},
            )
        )

    # 2. privacy_lint
    t1 = time.perf_counter()
    priv_lint_py = root / "03_guards" / "privacy_lint.py"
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
                details={"error": "Missing 03_guards/privacy_lint.py"},
            )
        )

    # 3. pure-English doc/workflow/CLI check
    steps.append(_check_pure_english_gate(root))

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

    return steps, version, wheel_scanned


def _resolve_secondary_python(primary_bin: str, candidate: Optional[str]) -> Optional[str]:
    cand = candidate if candidate is not None else "/usr/bin/python3"
    if not cand or not Path(cand).is_file() or not os.access(cand, os.X_OK):
        return None
    try:
        p1 = subprocess.run(
            [primary_bin, "-B", "-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        p2 = subprocess.run(
            [cand, "-B", "-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except Exception:
        return None
    if p1 == p2:
        return None
    return cand


def run_verification(
    root: Path,
    tier: int = 1,
    workers: int = 0,
    no_rust: bool = False,
    secondary_python: Optional[str] = None,
) -> Dict[str, Any]:
    """Run Tier 0, Tier 1, or Tier 2 verification and return a structured report."""
    t_total0 = time.perf_counter()
    root_resolved = Path(root).resolve()
    primary_py = sys.executable
    eff_workers = workers if workers > 0 else min(os.cpu_count() or 4, 8)

    steps, version, wheel_scanned = run_tier0(root_resolved, primary_py, standalone=tier == 0)
    tier0_elapsed = time.perf_counter() - t_total0
    tier1_elapsed: Optional[float] = None
    tier2_elapsed: Optional[float] = None

    if tier >= 1 and all(s.ok for s in steps):
        cargo_bin = None if no_rust else _find_offline_cargo(root_resolved)
        had_preexisting_target = (root_resolved / "target").exists()
        try:
            if cargo_bin is not None:
                rust_step = _run_cargo_prebuild_and_test(root_resolved, cargo_bin)
                steps.append(rust_step)

            if all(s.ok for s in steps):
                steps.append(
                    _run_python_test_matrix(
                        root=root_resolved,
                        python_bin=primary_py,
                        workers=eff_workers,
                        label="python_primary_tests",
                    )
                )
                steps.append(
                    _run_conformance_oracle(
                        root=root_resolved,
                        python_bin=primary_py,
                        use_rust_bin=cargo_bin is not None,
                    )
                )
            tier1_elapsed = time.perf_counter() - t_total0

            if tier >= 2 and all(s.ok for s in steps):
                sec_py = _resolve_secondary_python(primary_py, secondary_python)
                if sec_py is not None:
                    steps.append(
                        _run_python_test_matrix(
                            root=root_resolved,
                            python_bin=sec_py,
                            workers=eff_workers,
                            label="python_secondary_tests",
                        )
                    )
                steps.append(
                    _run_cold_wheel_smoke(
                        root=root_resolved,
                        expected_version=version,
                        expected_scanned_files=wheel_scanned,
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
        "tier0_elapsed_s": round(tier0_elapsed, 3),
        "tier1_elapsed_s": round(tier1_elapsed, 3) if tier1_elapsed is not None else None,
        "tier2_elapsed_s": round(tier2_elapsed, 3) if tier2_elapsed is not None else None,
        "total_elapsed_s": round(total_elapsed, 3),
        "steps": [s.to_dict() for s in steps],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="VesperOS Multi-Core Tiered Verification Runner."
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
        help="Verification tier: 0 (<5s docs/static), 1 (multi-core dev/QA), 2 (dual-Python + cold wheel).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=0,
        help="Concurrent Python test workers (default: min(os.cpu_count(), 8)).",
    )
    parser.add_argument(
        "--no-rust",
        action="store_true",
        help="Skip offline Cargo test/build and run Python-only conformance vectors.",
    )
    parser.add_argument(
        "--secondary-python",
        type=str,
        default=None,
        help="Optional secondary Python binary for Tier 2 (defaults to /usr/bin/python3 when distinct).",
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

    report = run_verification(
        root=args.root,
        tier=args.tier,
        workers=args.workers,
        no_rust=bool(args.no_rust),
        secondary_python=args.secondary_python,
    )
    if args.as_json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"VesperOS fast_verify Tier {report['tier']} {status} "
            f"in {report['total_elapsed_s']}s (workers={report['workers']})"
        )
        for step in report["steps"]:
            s_flag = "OK" if step["ok"] else "FAIL"
            print(f"  [{s_flag}] {step['name']} ({step['elapsed_s']}s)")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
