#!/usr/bin/env python3
"""VesperOS Pure-Stdlib AST Hollow-Validator Linter & Mutation Tester (`05_engines/mutation_tester.py`).

100% Python 3.9+ stdlib implementation (zero LLM calls, zero network calls, zero third-party
packages). Guards prompt-to-code rule crystallization against stub/hollow validators and weak
test suites by:
  1. Rejecting empty, constant-only, or exception-swallowing validators via AST lint (`HOLLOW_VALIDATOR`).
  2. Generating deterministic single-site AST mutants (`ast.NodeTransformer` + `ast.unparse`).
  3. Executing immutable test suites in an isolated symlink-safe temp workspace and enforcing
     a minimum mutation kill score (default `>= 0.80`).
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Type, Union

SCHEMA_VERSION = "1.0"
DEFAULT_MIN_MUTATION_SCORE = 0.80
DEFAULT_TIMEOUT_SEC = 15.0
DEFAULT_MAX_MUTANTS = 64

_SKIP_COPY_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".vesper_worktrees",
        ".vesper_journal",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "build",
        "dist",
        "node_modules",
        ".venv",
        "venv",
    }
)

_CMP_SWAP: Dict[Type[ast.cmpop], Type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.GtE,
    ast.Gt: ast.LtE,
    ast.LtE: ast.Gt,
    ast.GtE: ast.Lt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}

_TEST_RUNNER_SNIPPET = (
    "import importlib.util, os, sys, unittest\n"
    "path = sys.argv[1]\n"
    "spec = importlib.util.spec_from_file_location('_vesper_mut_test_mod', path)\n"
    "if spec is None or spec.loader is None:\n"
    "    sys.exit(2)\n"
    "mod = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(mod)\n"
    "suite = unittest.defaultTestLoader.loadTestsFromModule(mod)\n"
    "if suite.countTestCases() > 0:\n"
    "    res = unittest.TextTestRunner(verbosity=0).run(suite)\n"
    "    sys.exit(0 if res.wasSuccessful() else 1)\n"
)


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _effective_body(body: Sequence[ast.stmt]) -> List[ast.stmt]:
    stmts = list(body)
    while stmts and _is_docstring_stmt(stmts[0]):
        stmts.pop(0)
    return stmts


def _is_noop_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
        return True
    return False


def _is_pure_constant_expr(expr: Optional[ast.expr]) -> bool:
    if expr is None:
        return True
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, (ast.Tuple, ast.List)):
        return all(_is_pure_constant_expr(el) for el in expr.elts)
    return False


def _is_const_bool_or_none_return(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Return):
        return False
    val = stmt.value
    if val is None:
        return True
    if isinstance(val, ast.Constant) and (val.value is None or isinstance(val.value, bool)):
        return True
    if isinstance(val, ast.Tuple) and val.elts and isinstance(val.elts[0], ast.Constant):
        first = val.elts[0].value
        if (first is None or isinstance(first, bool)) and all(_is_pure_constant_expr(el) for el in val.elts):
            return True
    return False


def _has_meaningful_logic(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.Assert, ast.Raise, ast.Compare, ast.BoolOp, ast.Call)):
            return True
    return False


def _is_main_guard_if(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    pair = (left, right)
    has_name = any(isinstance(x, ast.Name) and x.id == "__name__" for x in pair)
    has_main = any(isinstance(x, ast.Constant) and x.value == "__main__" for x in pair)
    return has_name and has_main


def lint_validator_ast(validator_path: Union[str, Path]) -> Dict[str, Any]:
    """Inspect a validator Python file via `ast.parse` and reject hollow/stub validators fail-closed."""
    vp = Path(validator_path)
    try:
        source_text = vp.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {
            "ok": False,
            "status": "HOLLOW_VALIDATOR",
            "reasons": [f"Unable to read validator source: {exc}"],
        }

    try:
        tree = ast.parse(source_text, filename=str(vp))
    except SyntaxError as exc:
        return {
            "ok": False,
            "status": "HOLLOW_VALIDATOR",
            "reasons": [f"SyntaxError in validator at line {exc.lineno}: {exc.msg}"],
        }

    reasons: List[str] = []
    func_nodes: List[Union[ast.FunctionDef, ast.AsyncFunctionDef]] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_nodes.append(node)
            eff = _effective_body(node.body)
            if not eff or all(_is_noop_stmt(s) for s in eff):
                reasons.append(f"Hollow stub function '{node.name}' at line {node.lineno} contains only pass/ellipsis.")
            elif (
                all(_is_const_bool_or_none_return(s) or _is_noop_stmt(s) for s in eff)
                and any(_is_const_bool_or_none_return(s) for s in eff)
                and not _has_meaningful_logic(node)
            ):
                reasons.append(
                    f"Hollow function '{node.name}' at line {node.lineno} unconditionally returns a constant with zero branching or checks."
                )

        if isinstance(node, ast.ExceptHandler):
            is_bare = node.type is None
            is_broad = isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException")
            if is_bare or is_broad:
                eff_h = _effective_body(node.body)
                if not eff_h or all(_is_noop_stmt(s) or _is_const_bool_or_none_return(s) for s in eff_h):
                    kind_label = "bare 'except:'" if is_bare else f"broad 'except {getattr(node.type, 'id', 'Exception')}:'"
                    reasons.append(
                        f"Exception-swallowing {kind_label} handler at line {node.lineno} silently ignores failures."
                    )

    if not func_nodes:
        eff_mod = _effective_body(tree.body)
        non_import = [s for s in eff_mod if not isinstance(s, (ast.Import, ast.ImportFrom))]
        if not non_import or all(_is_noop_stmt(s) for s in non_import):
            reasons.append("Validator module has no executable logic.")
        else:
            has_check = any(
                isinstance(n, (ast.If, ast.Assert, ast.Raise, ast.Compare, ast.BoolOp))
                for stmt in non_import
                for n in ast.walk(stmt)
            )
            if not has_check:
                reasons.append("Validator module has no conditional checks, comparisons, or assertions.")

    return {
        "ok": len(reasons) == 0,
        "status": "PASS" if not reasons else "HOLLOW_VALIDATOR",
        "reasons": reasons,
    }


def _collect_mutation_sites(tree: ast.AST) -> List[Tuple[str, int, str, int]]:
    """Collect deterministic candidate single-site mutation descriptors `(kind, site_index, op_label, lineno)`.

    Walks AST in deterministic `ast.iter_child_nodes` preorder, skipping the `if __name__ == '__main__':`
    test condition itself.
    """
    sites: List[Tuple[str, int, str, int]] = []
    counter = 0

    def _visit(node: ast.AST, *, in_return: bool = False, in_compare: bool = False) -> None:
        nonlocal counter
        if isinstance(node, ast.If):
            if _is_main_guard_if(node):
                for stmt in node.body:
                    _visit(stmt)
                for stmt in node.orelse:
                    _visit(stmt)
                return
            sites.append(("if_invert", counter, "if_not", getattr(node, "lineno", 0)))
            counter += 1
            _visit(node.test)
            for stmt in node.body:
                _visit(stmt)
            for stmt in node.orelse:
                _visit(stmt)
            return

        if isinstance(node, ast.Compare):
            for op_idx, op in enumerate(node.ops):
                op_cls = type(op)
                if op_cls in _CMP_SWAP:
                    target_cls = _CMP_SWAP[op_cls]
                    sites.append(
                        (f"cmp:{op_idx}", counter, f"{op_cls.__name__}->{target_cls.__name__}", getattr(node, "lineno", 0))
                    )
                    counter += 1
            _visit(node.left, in_return=in_return, in_compare=True)
            for comp in node.comparators:
                _visit(comp, in_return=in_return, in_compare=True)
            return

        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                sites.append(("boolop", counter, "And->Or", getattr(node, "lineno", 0)))
                counter += 1
            elif isinstance(node.op, ast.Or):
                sites.append(("boolop", counter, "Or->And", getattr(node, "lineno", 0)))
                counter += 1
            for val in node.values:
                _visit(val, in_return=in_return, in_compare=in_compare)
            return

        if isinstance(node, ast.Return):
            if node.value is not None:
                _visit(node.value, in_return=True, in_compare=in_compare)
            return

        if isinstance(node, ast.Constant) and isinstance(node.value, bool) and (in_return or in_compare):
            label = "True->False" if node.value else "False->True"
            sites.append(("bool_const", counter, label, getattr(node, "lineno", 0)))
            counter += 1
            return

        for child in ast.iter_child_nodes(node):
            _visit(child, in_return=in_return, in_compare=in_compare)

    _visit(tree)
    return sites


class _SingleSiteMutator(ast.NodeTransformer):
    """Apply exactly one deterministic mutation at `target_site_idx`."""

    def __init__(self, target_site_idx: int) -> None:
        super().__init__()
        self.target_site_idx = target_site_idx
        self.counter = 0
        self._in_return = False
        self._in_compare = False

    def visit_If(self, node: ast.If) -> ast.AST:
        if _is_main_guard_if(node):
            node.body = [self.visit(s) for s in node.body]
            node.orelse = [self.visit(s) for s in node.orelse]
            return node
        idx = self.counter
        self.counter += 1
        node.test = self.visit(node.test)
        node.body = [self.visit(s) for s in node.body]
        node.orelse = [self.visit(s) for s in node.orelse]
        if idx == self.target_site_idx:
            node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
        return node

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        new_ops: List[ast.cmpop] = []
        for op in node.ops:
            op_cls = type(op)
            if op_cls in _CMP_SWAP:
                idx = self.counter
                self.counter += 1
                if idx == self.target_site_idx:
                    new_ops.append(_CMP_SWAP[op_cls]())
                else:
                    new_ops.append(op)
            else:
                new_ops.append(op)
        node.ops = new_ops
        prev_cmp = self._in_compare
        self._in_compare = True
        try:
            node.left = self.visit(node.left)
            node.comparators = [self.visit(c) for c in node.comparators]
        finally:
            self._in_compare = prev_cmp
        return node

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        if isinstance(node.op, (ast.And, ast.Or)):
            idx = self.counter
            self.counter += 1
            if idx == self.target_site_idx:
                node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
        node.values = [self.visit(v) for v in node.values]
        return node

    def visit_Return(self, node: ast.Return) -> ast.AST:
        prev_ret = self._in_return
        self._in_return = True
        try:
            if node.value is not None:
                node.value = self.visit(node.value)
        finally:
            self._in_return = prev_ret
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, bool) and (self._in_return or self._in_compare):
            idx = self.counter
            self.counter += 1
            if idx == self.target_site_idx:
                return ast.copy_location(ast.Constant(value=not node.value), node)
        return node


def generate_mutants(source_text: str, *, max_mutants: int = DEFAULT_MAX_MUTANTS) -> List[Dict[str, Any]]:
    """Generate deterministic single-site AST mutants using Python 3.9+ `ast.unparse`."""
    if max_mutants < 1:
        raise ValueError("max_mutants must be >= 1")
    tree = ast.parse(source_text)
    baseline_unparsed = ast.unparse(tree)
    sites = _collect_mutation_sites(tree)

    if len(sites) > max_mutants:
        # Deterministic evenly spaced subsample spanning the full file
        step = len(sites) / float(max_mutants)
        selected = [sites[int(i * step)] for i in range(max_mutants)]
    else:
        selected = sites

    mutants: List[Dict[str, Any]] = []
    for out_idx, (_kind, site_idx, op_label, lineno) in enumerate(selected, start=1):
        mut_tree = copy.deepcopy(tree)
        mut_tree = _SingleSiteMutator(site_idx).visit(mut_tree)
        ast.fix_missing_locations(mut_tree)
        mut_source = ast.unparse(mut_tree)
        if mut_source == baseline_unparsed:
            continue
        mutants.append(
            {
                "id": f"M{out_idx:03d}",
                "lineno": lineno,
                "op": op_label,
                "source": mut_source + "\n",
            }
        )
    return mutants


def _resolve_repo_regular_file(repo_root: Path, raw_rel: Union[str, Path]) -> Tuple[Path, str]:
    raw_str = str(raw_rel).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Invalid repo-relative path: {raw_rel!r}")
    p = Path(raw_str)
    if p.is_absolute():
        try:
            rel_posix = p.resolve().relative_to(repo_root).as_posix()
        except (OSError, ValueError) as exc:
            raise ValueError(f"Path escapes repository root: {raw_rel!r}") from exc
    else:
        if "\\" in raw_str:
            raise ValueError(f"Path must use POSIX separators: {raw_rel!r}")
        posix = PurePosixPath(raw_str)
        if not posix.parts or any(part in ("", ".", "..") for part in posix.parts):
            raise ValueError(f"Disallowed traversal in path: {raw_rel!r}")
        rel_posix = posix.as_posix()

    cur = repo_root
    parts = PurePosixPath(rel_posix).parts
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            lst = os.lstat(cur)
        except OSError as exc:
            raise ValueError(f"Referenced path missing or unreadable: {rel_posix!r}") from exc
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"Symlink component rejected: {rel_posix!r}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(lst.st_mode):
            raise ValueError(f"Parent path is not a directory: {rel_posix!r}")
        if idx == len(parts) - 1 and not stat.S_ISREG(lst.st_mode):
            raise ValueError(f"Target path is not a regular file: {rel_posix!r}")

    resolved = cur.resolve()
    resolved.relative_to(repo_root)
    return resolved, rel_posix


def _copy_workspace_safe(src_root: Path, dst_root: Path) -> None:
    """Copy workspace into temp directory skipping VCS/cache dirs and symlinks."""
    for dirpath, dirnames, filenames in os.walk(src_root):
        rel_dir = Path(dirpath).relative_to(src_root)
        target_dir = dst_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_COPY_DIRS
            and not d.endswith(".egg-info")
            and not os.path.islink(os.path.join(dirpath, d))
        )
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            src_file = Path(dirpath) / fname
            if os.path.islink(src_file) or not src_file.is_file():
                continue
            shutil.copy2(src_file, target_dir / fname)


def _run_test_suite(work_dir: Path, test_rels: Sequence[str], timeout_sec: float) -> Tuple[str, str]:
    """Run all test files in `work_dir`. Returns `("PASS" | "FAIL" | "TIMEOUT", detail)`."""
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(work_dir) + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""),
    }
    for rel in test_rels:
        test_abs = work_dir / rel
        try:
            proc = subprocess.run(
                [sys.executable, "-B", "-c", _TEST_RUNNER_SNIPPET, str(test_abs)],
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return "TIMEOUT", f"Test {rel} exceeded timeout ({timeout_sec}s)"
        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout).strip()[-240:]
            return "FAIL", f"Test {rel} exited {proc.returncode}: {err_tail}"
    return "PASS", "ok"


def run_ast_mutation_test(
    validator_path: Union[str, Path],
    test_paths: Sequence[Union[str, Path]],
    repo_dir: Union[str, Path],
    *,
    min_score: float = DEFAULT_MIN_MUTATION_SCORE,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    max_mutants: int = DEFAULT_MAX_MUTANTS,
) -> Dict[str, Any]:
    """Run AST hollow-validator lint and single-site mutation testing in an isolated temp workspace."""
    if isinstance(min_score, bool) or not isinstance(min_score, (int, float)) or not (0.0 < float(min_score) <= 1.0):
        raise ValueError(f"min_score must be in (0, 1.0], got {min_score!r}")
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)) or float(timeout_sec) <= 0:
        raise ValueError(f"timeout_sec must be > 0, got {timeout_sec!r}")
    if not test_paths:
        raise ValueError("test_paths must be a non-empty sequence")

    repo_root = Path(repo_dir).expanduser().resolve()
    if not repo_root.is_dir():
        raise ValueError(f"Repository directory does not exist: {repo_root}")

    val_abs, val_rel = _resolve_repo_regular_file(repo_root, validator_path)
    test_rels: List[str] = []
    for tp in test_paths:
        _, t_rel = _resolve_repo_regular_file(repo_root, tp)
        test_rels.append(t_rel)

    # 1. Hollow-validator AST lint
    lint_res = lint_validator_ast(val_abs)
    if not lint_res["ok"]:
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "status": "HOLLOW_VALIDATOR",
            "validator_path": val_rel,
            "test_paths": test_rels,
            "total_mutants": 0,
            "killed": 0,
            "survived": 0,
            "timed_out": 0,
            "mutation_score": 0.0,
            "min_score": float(min_score),
            "survivors": [],
            "hollow_reasons": lint_res["reasons"],
        }

    # 2. Generate single-site AST mutants
    orig_source = val_abs.read_bytes().decode("utf-8")
    mutants = generate_mutants(orig_source, max_mutants=max_mutants)
    if not mutants:
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "status": "NO_MUTANTS",
            "validator_path": val_rel,
            "test_paths": test_rels,
            "total_mutants": 0,
            "killed": 0,
            "survived": 0,
            "timed_out": 0,
            "mutation_score": 0.0,
            "min_score": float(min_score),
            "survivors": [],
            "hollow_reasons": ["Validator produced zero mutable AST sites."],
        }

    # 3. Copy workspace into isolated temp dir & run baseline + mutants
    with tempfile.TemporaryDirectory(prefix="vesper_mut_") as tmp_dir:
        work_dir = Path(tmp_dir) / "ws"
        _copy_workspace_safe(repo_root, work_dir)
        mut_target = work_dir / val_rel
        orig_bytes = mut_target.read_bytes()

        base_outcome, base_detail = _run_test_suite(work_dir, test_rels, float(timeout_sec))
        if base_outcome != "PASS":
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "status": "BASELINE_FAILED",
                "validator_path": val_rel,
                "test_paths": test_rels,
                "total_mutants": len(mutants),
                "killed": 0,
                "survived": 0,
                "timed_out": 0,
                "mutation_score": 0.0,
                "min_score": float(min_score),
                "survivors": [],
                "hollow_reasons": [],
                "baseline_detail": base_detail,
            }

        killed = 0
        survived = 0
        timed_out = 0
        survivors: List[Dict[str, Any]] = []

        try:
            for m in mutants:
                mut_target.write_text(m["source"], encoding="utf-8")
                outcome, _ = _run_test_suite(work_dir, test_rels, float(timeout_sec))
                if outcome == "TIMEOUT":
                    timed_out += 1
                    killed += 1
                elif outcome == "FAIL":
                    killed += 1
                else:
                    survived += 1
                    survivors.append({"id": m["id"], "lineno": m["lineno"], "op": m["op"]})
        finally:
            mut_target.write_bytes(orig_bytes)

    total = len(mutants)
    score = round(killed / float(total), 4) if total > 0 else 0.0
    ok = score >= float(min_score)
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": ok,
        "status": "PASS" if ok else "MUTATION_SCORE_TOO_LOW",
        "validator_path": val_rel,
        "test_paths": test_rels,
        "total_mutants": total,
        "killed": killed,
        "survived": survived,
        "timed_out": timed_out,
        "mutation_score": score,
        "min_score": float(min_score),
        "survivors": survivors,
        "hollow_reasons": [],
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="VesperOS Pure-Stdlib AST Hollow-Validator Linter & Mutation Tester.")
    p.add_argument("--validator", type=Path, required=True, help="Repo-relative path to validator script.")
    p.add_argument("--test", type=Path, action="append", required=True, dest="tests", help="Repo-relative test path (repeatable).")
    p.add_argument("--repo", type=Path, default=Path("."), help="Target repository directory.")
    p.add_argument("--min-score", type=float, default=DEFAULT_MIN_MUTATION_SCORE, help="Minimum mutation kill score in (0, 1.0].")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Per-mutant test timeout in seconds.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    res = run_ast_mutation_test(
        args.validator,
        args.tests,
        args.repo,
        min_score=args.min_score,
        timeout_sec=args.timeout,
    )
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(
            f"Mutation Gate {res['status']}: score={res['mutation_score']:.2%} "
            f"(killed={res['killed']}/{res['total_mutants']}, survived={res['survived']}, "
            f"min={res['min_score']:.2%})"
        )
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
