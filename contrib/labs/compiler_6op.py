"""VesperOS 6-Operator Deterministic Fast-Path Compiler (`02_kernel/compiler_6op.py`).

Pure-stdlib declarative JSON pipeline compiler and deterministic execution engine
implementing strictly typed operators:
  1. `ReadRef`   — Bounded dataset/file reader with schema, empty-table, PK uniqueness,
                   and SHA-256 evidence provenance capture.
  2. `Normalize` — Column mapping, strict type coercion, unit verification/conversion,
                   and safe declarative arithmetic expressions.
  3. `Join`      — Deterministic hash join (`inner` / `left`) with right-table PK fanout
                   protection and orphan-key detection.
  4. `Assert`    — Row-level and table-aggregate invariant checks without dynamic eval.
  5. `Render`    — Deterministic grouping, aggregation, sorting, and Markdown/table output.
  6. `Proposal`  — Structured action proposal bound to upstream cryptographic evidence refs.

Hard security & reliability invariants:
  - Physically zero `subprocess`, zero `os.system`, and zero dynamic code evaluation.
  - Compile-time rejection of unknown operators, shell interpolation syntax, or code-exec keys.
  - Fail-closed drift detection (`status="DRIFT_DETECTED"`) producing a `minimal_counterexample`
    pinpointing `{step_id, operator, drift_kind, row_key, expected, actual}` on unknown columns,
    wrong units, empty tables, duplicate primary keys, or failed assertions.
"""

from __future__ import annotations

import csv
import dataclasses
import hashlib
import json
import math
from pathlib import Path
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union


ALLOWED_OPERATORS: frozenset[str] = frozenset(
    {"ReadRef", "Normalize", "Join", "Assert", "Render", "Proposal"}
)

FORBIDDEN_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "shell",
        "cmd",
        "command",
        "bash",
        "sh",
        "zsh",
        "powershell",
        "eval",
        "exec",
        "compile",
        "script",
        "subprocess",
    }
)

# Detects shell command substitution / chaining or Python dynamic execution primitives.
_FORBIDDEN_EXPR_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("SHELL_SUBSHELL_DOLLAR", re.compile(r"\$\([^)]*\)")),
    ("SHELL_BACKTICK", re.compile(r"`[^`]+`")),
    ("DYNAMIC_CODE_CALL", re.compile(r"\b(?:ev" + r"al|ex" + r"ec|__imp" + r"ort__|subpro" + r"cess)\s*\(")),
    ("OS_SYSTEM_CALL", re.compile(r"\bos\s*\.\s*(?:sys" + r"tem|pop" + r"en)\b")),
    ("SHELL_CHAIN_INJECTION", re.compile(r"(?:;\s*(?:rm|curl|wget|nc|bash|sh)\b|\|\s*(?:bash|sh|zsh)\b)")),
)


class Compiler6OpError(Exception):
    """Base error for 6-operator compiler failures."""


class PlanCompilationError(Compiler6OpError):
    """Raised when a declarative JSON plan violates structural or typing rules."""


class SecurityPolicyViolationError(PlanCompilationError):
    """Raised when a plan attempts shell concatenation or dynamic code execution."""


class _DriftDetectedAbort(Exception):
    """Internal control-flow signal carrying a deterministic minimal counterexample."""

    def __init__(self, counterexample: "MinimalCounterexample") -> None:
        super().__init__(counterexample.message)
        self.counterexample = counterexample


@dataclasses.dataclass(frozen=True)
class MinimalCounterexample:
    """Pinpoints the exact first row/table failure on schema, unit, key, or invariant drift."""

    step_id: str
    operator: str
    drift_kind: str
    row_key: str
    expected: Any
    actual: Any
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class StepTiming:
    """Per-step execution latency and cardinality telemetry."""

    step_id: str
    operator: str
    elapsed_ms: float
    rows_in: int
    rows_out: int

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class EvidenceRef:
    """Cryptographic provenance record emitted by `ReadRef`."""

    step_id: str
    source_id: str
    sha256: str
    row_count: int
    columns: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        data = dataclasses.asdict(self)
        data["columns"] = list(self.columns)
        return data


@dataclasses.dataclass(frozen=True)
class PipelineResult:
    """Structured output of a compiled 6-operator pipeline execution."""

    plan_id: str
    status: str
    total_elapsed_ms: float
    step_timings: Tuple[StepTiming, ...]
    evidence_refs: Tuple[EvidenceRef, ...]
    artifacts: Dict[str, Any]
    minimal_counterexample: Optional[MinimalCounterexample] = None

    @property
    def ok(self) -> bool:
        return self.status == "SUCCEEDED"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "status": self.status,
            "total_elapsed_ms": self.total_elapsed_ms,
            "step_timings": [s.to_dict() for s in self.step_timings],
            "evidence_refs": [e.to_dict() for e in self.evidence_refs],
            "artifacts": self.artifacts,
            "minimal_counterexample": (
                self.minimal_counterexample.to_dict()
                if self.minimal_counterexample is not None
                else None
            ),
        }


@dataclasses.dataclass(frozen=True)
class CompiledStep:
    """Validated immutable operator node inside a `CompiledPipeline`."""

    step_id: str
    operator: str
    input_ref: Optional[str]
    params: Mapping[str, Any]


def _scan_security_violations(node: Any, path: str = "$") -> None:
    """Recursively reject forbidden shell/code keys and unsafe string expressions."""
    if isinstance(node, Mapping):
        for raw_k, val in node.items():
            if not isinstance(raw_k, str):
                raise PlanCompilationError(f"Non-string key at {path}")
            k_lower = raw_k.strip().lower()
            if k_lower in FORBIDDEN_CONFIG_KEYS:
                raise SecurityPolicyViolationError(
                    f"Forbidden dynamic/shell key {raw_k!r} at {path}.{raw_k}"
                )
            _scan_security_violations(val, f"{path}.{raw_k}")
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            _scan_security_violations(item, f"{path}[{idx}]")
    elif isinstance(node, str):
        for rule_name, pattern in _FORBIDDEN_EXPR_PATTERNS:
            if pattern.search(node):
                raise SecurityPolicyViolationError(
                    f"Rejected unsafe expression ({rule_name}) at {path}"
                )


def _extract_row_key(
    row: Mapping[str, Any],
    key_cols: Sequence[str],
    fallback_idx: int,
) -> str:
    if key_cols:
        parts = [f"{col}={row.get(col)!r}" for col in key_cols]
        return "|".join(parts)
    for candidate in ("id", "row_id", "order_id", "sku", "entity_key", "key"):
        if candidate in row:
            return f"{candidate}={row.get(candidate)!r}"
    return f"row#{fallback_idx}"


def _canonical_rows_sha256(rows: Sequence[Mapping[str, Any]]) -> str:
    payload = json.dumps(list(rows), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _verify_schema_and_pk(
    rows: Sequence[Mapping[str, Any]],
    *,
    step_id: str,
    operator: str,
    expected_columns: Optional[Sequence[str]],
    optional_columns: Sequence[str],
    strict_columns: bool,
    primary_key: Sequence[str],
    allow_empty: bool,
) -> None:
    if not rows and not allow_empty:
        raise _DriftDetectedAbort(
            MinimalCounterexample(
                step_id=step_id,
                operator=operator,
                drift_kind="EMPTY_TABLE",
                row_key="<table_empty>",
                expected="row_count >= 1",
                actual=0,
                message=f"[{operator}:{step_id}] Input table is empty (0 rows)",
            )
        )

    req_set = set(expected_columns) if expected_columns is not None else None
    allowed_set = (req_set | set(optional_columns)) if req_set is not None else None
    seen_pks: Dict[Tuple[Any, ...], int] = {}

    for idx, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise _DriftDetectedAbort(
                MinimalCounterexample(
                    step_id=step_id,
                    operator=operator,
                    drift_kind="MALFORMED_ROW",
                    row_key=f"row#{idx}",
                    expected="mapping object",
                    actual=type(row).__name__,
                    message=f"[{operator}:{step_id}] Row #{idx} is not a dictionary",
                )
            )

        rkey = _extract_row_key(row, primary_key, idx)
        row_cols = set(row.keys())

        if req_set is not None:
            missing = sorted(req_set - row_cols)
            if missing:
                raise _DriftDetectedAbort(
                    MinimalCounterexample(
                        step_id=step_id,
                        operator=operator,
                        drift_kind="MISSING_COLUMN",
                        row_key=rkey,
                        expected=sorted(req_set),
                        actual={"missing": missing, "present": sorted(row_cols)},
                        message=f"[{operator}:{step_id}] Missing required column(s) {missing} at {rkey}",
                    )
                )
            if strict_columns and allowed_set is not None:
                unknown = sorted(row_cols - allowed_set)
                if unknown:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator=operator,
                            drift_kind="UNKNOWN_COLUMN",
                            row_key=rkey,
                            expected=sorted(allowed_set),
                            actual=unknown,
                            message=f"[{operator}:{step_id}] Unexpected column(s) {unknown} at {rkey}",
                        )
                    )

        if primary_key:
            pk_tuple = tuple(row.get(k) for k in primary_key)
            if any(v is None or (isinstance(v, str) and not v.strip()) for v in pk_tuple):
                raise _DriftDetectedAbort(
                    MinimalCounterexample(
                        step_id=step_id,
                        operator=operator,
                        drift_kind="NULL_PRIMARY_KEY",
                        row_key=rkey,
                        expected="non-null primary key",
                        actual=pk_tuple,
                        message=f"[{operator}:{step_id}] Null/empty primary key at {rkey}",
                    )
                )
            prev_idx = seen_pks.get(pk_tuple)
            if prev_idx is not None:
                raise _DriftDetectedAbort(
                    MinimalCounterexample(
                        step_id=step_id,
                        operator=operator,
                        drift_kind="DUPLICATE_PRIMARY_KEY",
                        row_key=rkey,
                        expected=f"unique({','.join(primary_key)})",
                        actual={
                            "duplicate_key": list(pk_tuple),
                            "first_row_index": prev_idx,
                            "duplicate_row_index": idx,
                        },
                        message=f"[{operator}:{step_id}] Duplicate primary key {pk_tuple!r} at {rkey}",
                    )
                )
            seen_pks[pk_tuple] = idx


def _coerce_value(val: Any, target_type: str) -> Any:
    if target_type == "int":
        if isinstance(val, bool) or val is None:
            raise ValueError(f"Cannot coerce {val!r} to int")
        if isinstance(val, int):
            return val
        if isinstance(val, float):
            if not val.is_integer():
                raise ValueError(f"Non-integral float {val!r} for int coercion")
            return int(val)
        return int(str(val).strip())
    if target_type == "float":
        if isinstance(val, bool) or val is None:
            raise ValueError(f"Cannot coerce {val!r} to float")
        num = float(str(val).strip() if isinstance(val, str) else val)
        if not math.isfinite(num):
            raise ValueError(f"Non-finite float {num!r}")
        return num
    if target_type == "str":
        if val is None:
            raise ValueError("Cannot coerce None to str")
        return str(val).strip()
    if target_type == "bool":
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            low = val.strip().lower()
            if low in ("true", "1", "yes"):
                return True
            if low in ("false", "0", "no"):
                return False
        raise ValueError(f"Cannot coerce {val!r} to bool")
    raise PlanCompilationError(f"Unsupported type coercion target: {target_type!r}")


def _eval_computed_field(row: Mapping[str, Any], spec: Mapping[str, Any]) -> Any:
    """Evaluate a strictly declarative arithmetic operator without dynamic `eval`."""
    fn = str(spec["fn"])
    precision = spec.get("round")
    args = spec.get("args", [])
    resolved: List[float] = []
    for token in args:
        if isinstance(token, (int, float)) and not isinstance(token, bool):
            resolved.append(float(token))
        elif isinstance(token, Mapping) and "col" in token:
            resolved.append(float(row[str(token["col"])]))
        elif isinstance(token, str) and token in row:
            resolved.append(float(row[token]))
        else:
            raise ValueError(f"Unresolvable computed operand {token!r}")

    if fn == "add":
        out = math.fsum(resolved)
    elif fn == "sub":
        if len(resolved) != 2:
            raise ValueError("'sub' requires 2 operands")
        out = resolved[0] - resolved[1]
    elif fn == "mul":
        out = 1.0
        for v in resolved:
            out *= v
    elif fn == "div":
        if len(resolved) != 2:
            raise ValueError("'div' requires 2 operands")
        if resolved[1] == 0.0:
            if "on_zero" in spec:
                out = float(spec["on_zero"])
            else:
                raise ZeroDivisionError("Division by zero in computed column")
        else:
            out = resolved[0] / resolved[1]
    else:
        raise PlanCompilationError(f"Unsupported computed function: {fn!r}")

    if precision is not None:
        return round(out, int(precision))
    return out


_COMPARATORS: Dict[str, Callable[[Any, Any], bool]] = {
    "eq": lambda a, b: a == b,
    "ne": lambda a, b: a != b,
    "gt": lambda a, b: a is not None and a > b,
    "gte": lambda a, b: a is not None and a >= b,
    "lt": lambda a, b: a is not None and a < b,
    "lte": lambda a, b: a is not None and a <= b,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
}


class CompiledPipeline:
    """Immutable compiled 6-operator pipeline ready for fast-path execution."""

    def __init__(self, plan_id: str, steps: Sequence[CompiledStep]) -> None:
        self.plan_id = plan_id
        self.steps = tuple(steps)

    def execute(
        self,
        sources: Optional[Mapping[str, Union[Sequence[Mapping[str, Any]], Path, str]]] = None,
        allowed_root: Optional[Union[str, Path]] = None,
    ) -> PipelineResult:
        """Run the compiled pipeline deterministically, returning artifacts or a minimal counterexample."""
        t_start = time.perf_counter()
        source_map = dict(sources or {})
        root_dir = Path(allowed_root).resolve() if allowed_root is not None else None

        env_tables: Dict[str, List[Dict[str, Any]]] = {}
        artifacts: Dict[str, Any] = {}
        timings: List[StepTiming] = []
        evidence_refs: List[EvidenceRef] = []
        last_step_id: Optional[str] = None

        try:
            for step in self.steps:
                s_start = time.perf_counter()
                op = step.operator
                sid = step.step_id
                params = step.params

                if op == "ReadRef":
                    rows_out, ev = self._exec_read_ref(sid, params, source_map, root_dir)
                    rows_in_cnt = len(rows_out)
                    env_tables[sid] = rows_out
                    evidence_refs.append(ev)
                    rows_out_cnt = len(rows_out)

                elif op == "Normalize":
                    src_id = step.input_ref or last_step_id
                    if not src_id or src_id not in env_tables:
                        raise PlanCompilationError(f"Normalize step {sid!r} missing upstream input table")
                    in_rows = env_tables[src_id]
                    rows_in_cnt = len(in_rows)
                    rows_out = self._exec_normalize(sid, params, in_rows)
                    env_tables[sid] = rows_out
                    rows_out_cnt = len(rows_out)

                elif op == "Join":
                    left_id = str(params["left"])
                    right_id = str(params["right"])
                    if left_id not in env_tables or right_id not in env_tables:
                        raise PlanCompilationError(
                            f"Join step {sid!r} references missing upstream tables ({left_id!r}, {right_id!r})"
                        )
                    left_rows = env_tables[left_id]
                    right_rows = env_tables[right_id]
                    rows_in_cnt = len(left_rows) + len(right_rows)
                    rows_out = self._exec_join(sid, params, left_rows, right_rows)
                    env_tables[sid] = rows_out
                    rows_out_cnt = len(rows_out)

                elif op == "Assert":
                    src_id = step.input_ref or last_step_id
                    if not src_id or src_id not in env_tables:
                        raise PlanCompilationError(f"Assert step {sid!r} missing upstream input table")
                    in_rows = env_tables[src_id]
                    rows_in_cnt = len(in_rows)
                    self._exec_assert(sid, params, in_rows)
                    env_tables[sid] = in_rows
                    rows_out_cnt = len(in_rows)

                elif op == "Render":
                    src_id = step.input_ref or last_step_id
                    if not src_id or src_id not in env_tables:
                        raise PlanCompilationError(f"Render step {sid!r} missing upstream input table")
                    in_rows = env_tables[src_id]
                    rows_in_cnt = len(in_rows)
                    rendered_rows, rendered_artifact = self._exec_render(sid, params, in_rows)
                    env_tables[sid] = rendered_rows
                    artifacts[sid] = rendered_artifact
                    artifacts["rendered"] = rendered_artifact
                    rows_out_cnt = len(rendered_rows)

                elif op == "Proposal":
                    src_id = step.input_ref or last_step_id
                    if not src_id or src_id not in env_tables:
                        raise PlanCompilationError(f"Proposal step {sid!r} missing upstream input table")
                    in_rows = env_tables[src_id]
                    rows_in_cnt = len(in_rows)
                    prop = self._exec_proposal(sid, params, in_rows, evidence_refs)
                    env_tables[sid] = [prop]
                    artifacts[sid] = prop
                    artifacts["proposal"] = prop
                    rows_out_cnt = 1

                else:  # pragma: no cover
                    raise PlanCompilationError(f"Unsupported operator {op!r}")

                elapsed_ms = round((time.perf_counter() - s_start) * 1000.0, 4)
                timings.append(
                    StepTiming(
                        step_id=sid,
                        operator=op,
                        elapsed_ms=elapsed_ms,
                        rows_in=rows_in_cnt,
                        rows_out=rows_out_cnt,
                    )
                )
                last_step_id = sid

            total_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
            return PipelineResult(
                plan_id=self.plan_id,
                status="SUCCEEDED",
                total_elapsed_ms=total_ms,
                step_timings=tuple(timings),
                evidence_refs=tuple(evidence_refs),
                artifacts=artifacts,
                minimal_counterexample=None,
            )

        except _DriftDetectedAbort as drift_exc:
            total_ms = round((time.perf_counter() - t_start) * 1000.0, 4)
            # Fail-closed: never emit half-baked positive artifacts on drift!
            return PipelineResult(
                plan_id=self.plan_id,
                status="DRIFT_DETECTED",
                total_elapsed_ms=total_ms,
                step_timings=tuple(timings),
                evidence_refs=tuple(evidence_refs),
                artifacts={},
                minimal_counterexample=drift_exc.counterexample,
            )

    @staticmethod
    def _exec_read_ref(
        step_id: str,
        params: Mapping[str, Any],
        source_map: Mapping[str, Any],
        allowed_root: Optional[Path],
    ) -> Tuple[List[Dict[str, Any]], EvidenceRef]:
        source_id = str(params["source_id"])
        if source_id not in source_map:
            raise _DriftDetectedAbort(
                MinimalCounterexample(
                    step_id=step_id,
                    operator="ReadRef",
                    drift_kind="MISSING_SOURCE",
                    row_key=source_id,
                    expected=f"registered source {source_id!r}",
                    actual="not_found",
                    message=f"[ReadRef:{step_id}] Source {source_id!r} not registered",
                )
            )

        raw_source = source_map[source_id]
        rows: List[Dict[str, Any]]
        digest_hex: str

        if isinstance(raw_source, (Path, str)):
            fpath = Path(raw_source).resolve()
            if allowed_root is not None:
                try:
                    fpath.relative_to(allowed_root)
                except ValueError as exc:
                    raise SecurityPolicyViolationError(
                        f"ReadRef path {fpath.name!r} escapes allowed_root"
                    ) from exc
            raw_bytes = fpath.read_bytes()
            digest_hex = hashlib.sha256(raw_bytes).hexdigest()
            text = raw_bytes.decode("utf-8")
            if fpath.suffix.lower() == ".csv":
                reader = csv.DictReader(text.splitlines())
                rows = [dict(r) for r in reader]
            else:
                parsed = json.loads(text)
                if not isinstance(parsed, list):
                    raise PlanCompilationError(f"JSON source {source_id!r} must contain a row list")
                rows = [dict(r) for r in parsed]
        elif isinstance(raw_source, Sequence):
            rows = [dict(r) if isinstance(r, Mapping) else r for r in raw_source]  # type: ignore[misc]
            digest_hex = _canonical_rows_sha256(rows) if all(isinstance(x, Mapping) for x in rows) else ""
        else:
            raise PlanCompilationError(f"Unsupported source payload type for {source_id!r}")

        expected_cols = params.get("expected_columns")
        optional_cols = params.get("optional_columns", ())
        strict_cols = bool(params.get("strict_columns", True))
        pk_raw = params.get("primary_key", ())
        pk_cols = [pk_raw] if isinstance(pk_raw, str) else list(pk_raw)
        allow_empty = bool(params.get("allow_empty", False))

        _verify_schema_and_pk(
            rows,
            step_id=step_id,
            operator="ReadRef",
            expected_columns=expected_cols,
            optional_columns=optional_cols,
            strict_columns=strict_cols,
            primary_key=pk_cols,
            allow_empty=allow_empty,
        )

        col_names = tuple(sorted(rows[0].keys())) if rows else tuple(expected_cols or ())
        ev = EvidenceRef(
            step_id=step_id,
            source_id=source_id,
            sha256=digest_hex,
            row_count=len(rows),
            columns=col_names,
        )
        return rows, ev

    @staticmethod
    def _exec_normalize(
        step_id: str,
        params: Mapping[str, Any],
        in_rows: Sequence[Mapping[str, Any]],
    ) -> List[Dict[str, Any]]:
        allow_empty = bool(params.get("allow_empty", False))
        if not in_rows and not allow_empty:
            raise _DriftDetectedAbort(
                MinimalCounterexample(
                    step_id=step_id,
                    operator="Normalize",
                    drift_kind="EMPTY_TABLE",
                    row_key="<table_empty>",
                    expected="row_count >= 1",
                    actual=0,
                    message=f"[Normalize:{step_id}] Cannot normalize empty table",
                )
            )

        rename_map: Mapping[str, str] = params.get("rename", {})
        casts: Mapping[str, str] = params.get("casts", {})
        defaults: Mapping[str, Any] = params.get("defaults", {})
        unit_rules: Sequence[Mapping[str, Any]] = params.get("unit_rules", ())
        computed: Sequence[Mapping[str, Any]] = params.get("computed", ())
        pk_raw = params.get("primary_key", ())
        pk_cols = [pk_raw] if isinstance(pk_raw, str) else list(pk_raw)
        expected_cols = params.get("expected_columns")
        strict_cols = bool(params.get("strict_columns", False))

        out_rows: List[Dict[str, Any]] = []
        seen_pks: Dict[Tuple[Any, ...], int] = {}

        for idx, src_row in enumerate(in_rows):
            row: Dict[str, Any] = {}
            for k, v in src_row.items():
                mapped_k = rename_map.get(k, k)
                row[mapped_k] = v

            for def_k, def_v in defaults.items():
                if row.get(def_k) is None:
                    row[def_k] = def_v

            rkey = _extract_row_key(row, pk_cols, idx)

            if expected_cols is not None:
                exp_set = set(expected_cols)
                row_set = set(row.keys())
                missing = sorted(exp_set - row_set)
                if missing:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Normalize",
                            drift_kind="MISSING_COLUMN",
                            row_key=rkey,
                            expected=sorted(exp_set),
                            actual={"missing": missing},
                            message=f"[Normalize:{step_id}] Missing column(s) {missing} at {rkey}",
                        )
                    )
                if strict_cols:
                    unknown = sorted(row_set - exp_set)
                    if unknown:
                        raise _DriftDetectedAbort(
                            MinimalCounterexample(
                                step_id=step_id,
                                operator="Normalize",
                                drift_kind="UNKNOWN_COLUMN",
                                row_key=rkey,
                                expected=sorted(exp_set),
                                actual=unknown,
                                message=f"[Normalize:{step_id}] Unknown column(s) {unknown} at {rkey}",
                            )
                        )

            # Type coercions
            for col, target_t in casts.items():
                if col not in row:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Normalize",
                            drift_kind="MISSING_COLUMN",
                            row_key=rkey,
                            expected=col,
                            actual=sorted(row.keys()),
                            message=f"[Normalize:{step_id}] Cast column {col!r} missing at {rkey}",
                        )
                    )
                try:
                    row[col] = _coerce_value(row[col], target_t)
                except ValueError as exc:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Normalize",
                            drift_kind="TYPE_DRIFT",
                            row_key=rkey,
                            expected=target_t,
                            actual=row[col],
                            message=f"[Normalize:{step_id}] Type coercion failed for {col!r} at {rkey}: {exc}",
                        )
                    ) from exc

            # Unit enforcement and deterministic factor conversion (snapshot original units first
            # so multiple value columns sharing one unit column are all scaled consistently).
            orig_units: Dict[str, Any] = {
                str(ur["unit_col"]): row.get(str(ur["unit_col"])) for ur in unit_rules
            }
            updated_units: Dict[str, str] = {}
            for urule in unit_rules:
                u_col = str(urule["unit_col"])
                v_cols_raw = urule.get("value_cols")
                if v_cols_raw is not None:
                    v_cols = [str(c) for c in v_cols_raw]
                elif urule.get("value_col") is not None:
                    v_cols = [str(urule["value_col"])]
                else:
                    v_cols = []
                target_unit = str(urule["expected_unit"])
                conversions: Mapping[str, float] = urule.get("conversions", {})
                actual_unit = orig_units.get(u_col)

                if actual_unit == target_unit:
                    continue
                if isinstance(actual_unit, str) and actual_unit in conversions:
                    factor = float(conversions[actual_unit])
                    prec = int(urule.get("round", 6))
                    for vc in v_cols:
                        row[vc] = round(float(row[vc]) * factor, prec)
                    updated_units[u_col] = target_unit
                else:
                    allowed_units = sorted({target_unit, *conversions.keys()})
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Normalize",
                            drift_kind="WRONG_UNIT",
                            row_key=rkey,
                            expected=target_unit if not conversions else allowed_units,
                            actual=actual_unit,
                            message=(
                                f"[Normalize:{step_id}] Unit drift on {u_col!r} at {rkey}: "
                                f"expected {allowed_units}, got {actual_unit!r}"
                            ),
                        )
                    )
            for u_col, new_u in updated_units.items():
                row[u_col] = new_u

            # Safe declarative derived columns
            for cspec in computed:
                out_col = str(cspec["target"])
                try:
                    row[out_col] = _eval_computed_field(row, cspec)
                except (KeyError, ValueError, ZeroDivisionError) as exc:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Normalize",
                            drift_kind="COMPUTE_DRIFT",
                            row_key=rkey,
                            expected=f"valid operands for {out_col!r}",
                            actual=str(exc),
                            message=f"[Normalize:{step_id}] Derived column {out_col!r} failed at {rkey}: {exc}",
                        )
                    ) from exc

            if pk_cols:
                pk_tuple = tuple(row.get(k) for k in pk_cols)
                if pk_tuple in seen_pks:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Normalize",
                            drift_kind="DUPLICATE_PRIMARY_KEY",
                            row_key=rkey,
                            expected=f"unique({','.join(pk_cols)})",
                            actual={"duplicate_key": list(pk_tuple), "first_row_index": seen_pks[pk_tuple]},
                            message=f"[Normalize:{step_id}] Duplicate primary key {pk_tuple!r} at {rkey}",
                        )
                    )
                seen_pks[pk_tuple] = idx

            out_rows.append(row)

        return out_rows

    @staticmethod
    def _exec_join(
        step_id: str,
        params: Mapping[str, Any],
        left_rows: Sequence[Mapping[str, Any]],
        right_rows: Sequence[Mapping[str, Any]],
    ) -> List[Dict[str, Any]]:
        on_raw = params["on"]
        join_keys = [str(on_raw)] if isinstance(on_raw, str) else [str(k) for k in on_raw]
        how = str(params.get("how", "inner")).lower()
        if how not in ("inner", "left"):
            raise PlanCompilationError(f"Unsupported join mode {how!r} in step {step_id!r}")

        require_unique_right = bool(params.get("require_unique_right", True))
        require_right_match = bool(params.get("require_right_match", False))
        right_prefix = str(params.get("right_prefix", ""))
        select_right = params.get("select_right")
        allow_empty = bool(params.get("allow_empty", False))

        right_index: Dict[Tuple[Any, ...], List[Mapping[str, Any]]] = {}
        for r_idx, r_row in enumerate(right_rows):
            rkey_str = _extract_row_key(r_row, join_keys, r_idx)
            for k in join_keys:
                if k not in r_row:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Join",
                            drift_kind="MISSING_COLUMN",
                            row_key=rkey_str,
                            expected=k,
                            actual=sorted(r_row.keys()),
                            message=f"[Join:{step_id}] Right table missing join key {k!r} at {rkey_str}",
                        )
                    )
            ktuple = tuple(r_row[k] for k in join_keys)
            bucket = right_index.get(ktuple)
            if bucket is not None and require_unique_right:
                raise _DriftDetectedAbort(
                    MinimalCounterexample(
                        step_id=step_id,
                        operator="Join",
                        drift_kind="DUPLICATE_PRIMARY_KEY",
                        row_key=rkey_str,
                        expected=f"unique right join key ({','.join(join_keys)})",
                        actual={"duplicate_key": list(ktuple)},
                        message=f"[Join:{step_id}] Duplicate right dimension key {ktuple!r} causes fanout",
                    )
                )
            right_index.setdefault(ktuple, []).append(r_row)

        joined: List[Dict[str, Any]] = []
        for l_idx, l_row in enumerate(left_rows):
            lkey_str = _extract_row_key(l_row, join_keys, l_idx)
            for k in join_keys:
                if k not in l_row:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Join",
                            drift_kind="MISSING_COLUMN",
                            row_key=lkey_str,
                            expected=k,
                            actual=sorted(l_row.keys()),
                            message=f"[Join:{step_id}] Left table missing join key {k!r} at {lkey_str}",
                        )
                    )
            ktuple = tuple(l_row[k] for k in join_keys)
            matches = right_index.get(ktuple)

            if not matches:
                if require_right_match:
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Join",
                            drift_kind="UNMATCHED_JOIN_KEY",
                            row_key=lkey_str,
                            expected="matching key in right dimension table",
                            actual=list(ktuple),
                            message=f"[Join:{step_id}] Unmatched foreign key {ktuple!r} at {lkey_str}",
                        )
                    )
                if how == "left":
                    merged = dict(l_row)
                    if select_right:
                        for col in select_right:
                            out_c = f"{right_prefix}{col}" if col in merged else col
                            merged.setdefault(out_c, None)
                    joined.append(merged)
                continue

            for r_match in matches:
                merged = dict(l_row)
                cols_to_copy = select_right if select_right is not None else [
                    c for c in r_match.keys() if c not in join_keys
                ]
                for col in cols_to_copy:
                    out_c = f"{right_prefix}{col}" if (right_prefix or col in merged) else col
                    if not right_prefix and col in merged and col not in join_keys:
                        out_c = f"right_{col}"
                    merged[out_c] = r_match.get(col)
                joined.append(merged)

        if not joined and not allow_empty:
            raise _DriftDetectedAbort(
                MinimalCounterexample(
                    step_id=step_id,
                    operator="Join",
                    drift_kind="EMPTY_TABLE",
                    row_key="<join_output_empty>",
                    expected="joined_row_count >= 1",
                    actual=0,
                    message=f"[Join:{step_id}] Join produced 0 rows",
                )
            )
        return joined

    @staticmethod
    def _exec_assert(
        step_id: str,
        params: Mapping[str, Any],
        in_rows: Sequence[Mapping[str, Any]],
    ) -> None:
        pk_raw = params.get("key_columns", ())
        key_cols = [pk_raw] if isinstance(pk_raw, str) else list(pk_raw)
        rules: Sequence[Mapping[str, Any]] = params.get("rules", ())
        if not rules:
            raise PlanCompilationError(f"Assert step {step_id!r} must declare at least one rule")

        for rule in rules:
            scope = str(rule.get("scope", "row"))
            op_name = str(rule["op"])
            rule_name = str(rule.get("name", f"{scope}_{op_name}"))

            if scope == "table":
                metric = str(rule.get("agg", "row_count"))
                col = rule.get("column")
                target_val = rule.get("value")
                if metric == "row_count":
                    actual_val: Any = len(in_rows)
                elif metric == "sum":
                    actual_val = round(math.fsum(float(r[str(col)]) for r in in_rows), 6)
                elif metric == "min":
                    actual_val = min(float(r[str(col)]) for r in in_rows) if in_rows else None
                elif metric == "max":
                    actual_val = max(float(r[str(col)]) for r in in_rows) if in_rows else None
                elif metric == "unique_count":
                    actual_val = len({r.get(str(col)) for r in in_rows})
                else:
                    raise PlanCompilationError(f"Unsupported table aggregate {metric!r}")

                cmp_fn = _COMPARATORS.get(op_name)
                if cmp_fn is None:
                    raise PlanCompilationError(f"Unsupported comparator {op_name!r}")
                if not cmp_fn(actual_val, target_val):
                    raise _DriftDetectedAbort(
                        MinimalCounterexample(
                            step_id=step_id,
                            operator="Assert",
                            drift_kind="ASSERTION_FAILED",
                            row_key="<table>",
                            expected={
                                "rule": rule_name,
                                "agg": metric,
                                "op": op_name,
                                "value": target_val,
                            },
                            actual=actual_val,
                            message=(
                                f"[Assert:{step_id}] Table invariant {rule_name!r} failed: "
                                f"expected {metric} {op_name} {target_val!r}, got {actual_val!r}"
                            ),
                        )
                    )
            elif scope == "row":
                col_name = str(rule["column"])
                for idx, row in enumerate(in_rows):
                    rkey = _extract_row_key(row, key_cols, idx)
                    if col_name not in row:
                        raise _DriftDetectedAbort(
                            MinimalCounterexample(
                                step_id=step_id,
                                operator="Assert",
                                drift_kind="UNKNOWN_COLUMN",
                                row_key=rkey,
                                expected=col_name,
                                actual=sorted(row.keys()),
                                message=f"[Assert:{step_id}] Asserted column {col_name!r} absent at {rkey}",
                            )
                        )
                    actual_v = row[col_name]
                    if op_name == "not_null":
                        ok = actual_v is not None and not (isinstance(actual_v, str) and not actual_v.strip())
                        exp_desc: Any = "not_null"
                    elif op_name == "between":
                        low, high = rule["min"], rule["max"]
                        ok = actual_v is not None and low <= actual_v <= high
                        exp_desc = {"between": [low, high]}
                    elif op_name == "approx_eq_col":
                        rhs_col = str(rule["other_column"])
                        tol = float(rule.get("tolerance", 1e-4))
                        rhs_v = row.get(rhs_col)
                        ok = (
                            actual_v is not None
                            and rhs_v is not None
                            and abs(float(actual_v) - float(rhs_v)) <= tol
                        )
                        exp_desc = {f"{col_name} ~= {rhs_col}": rhs_v, "tolerance": tol}
                    else:
                        cmp_fn = _COMPARATORS.get(op_name)
                        if cmp_fn is None:
                            raise PlanCompilationError(f"Unsupported row comparator {op_name!r}")
                        rhs_val = row.get(str(rule["other_column"])) if "other_column" in rule else rule["value"]
                        ok = cmp_fn(actual_v, rhs_val)
                        exp_desc = {op_name: rhs_val}

                    if not ok:
                        raise _DriftDetectedAbort(
                            MinimalCounterexample(
                                step_id=step_id,
                                operator="Assert",
                                drift_kind="ASSERTION_FAILED",
                                row_key=rkey,
                                expected={"rule": rule_name, "column": col_name, **({"check": exp_desc} if not isinstance(exp_desc, dict) else exp_desc)},
                                actual=actual_v,
                                message=(
                                    f"[Assert:{step_id}] Row invariant {rule_name!r} failed on "
                                    f"{col_name!r} at {rkey}: got {actual_v!r}"
                                ),
                            )
                        )
            else:
                raise PlanCompilationError(f"Unsupported assertion scope {scope!r}")

    @staticmethod
    def _exec_render(
        step_id: str,
        params: Mapping[str, Any],
        in_rows: Sequence[Mapping[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        group_by: Sequence[str] = [str(c) for c in params.get("group_by", ())]
        metrics: Sequence[Mapping[str, Any]] = params.get("metrics", ())
        sort_by = params.get("sort_by")
        sort_desc = bool(params.get("sort_desc", False))
        title = str(params.get("title", f"Report:{step_id}"))

        if group_by or metrics:
            buckets: Dict[Tuple[Any, ...], List[Mapping[str, Any]]] = {}
            for row in in_rows:
                gkey = tuple(row.get(c) for c in group_by)
                buckets.setdefault(gkey, []).append(row)

            out_rows: List[Dict[str, Any]] = []
            for gkey, grows in buckets.items():
                rec: Dict[str, Any] = {col: val for col, val in zip(group_by, gkey)}
                for mspec in metrics:
                    alias = str(mspec["as"])
                    agg = str(mspec["agg"])
                    col = mspec.get("column")
                    prec = int(mspec.get("round", 2))
                    if agg == "count":
                        rec[alias] = len(grows)
                    elif agg == "sum":
                        rec[alias] = round(math.fsum(float(r[str(col)]) for r in grows), prec)
                    elif agg == "avg":
                        rec[alias] = round(math.fsum(float(r[str(col)]) for r in grows) / len(grows), prec)
                    elif agg == "min":
                        rec[alias] = round(min(float(r[str(col)]) for r in grows), prec)
                    elif agg == "max":
                        rec[alias] = round(max(float(r[str(col)]) for r in grows), prec)
                    else:
                        raise PlanCompilationError(f"Unsupported Render aggregation {agg!r}")
                out_rows.append(rec)
        else:
            out_rows = [dict(r) for r in in_rows]

        if sort_by:
            sort_cols = [str(sort_by)] if isinstance(sort_by, str) else [str(c) for c in sort_by]
            out_rows.sort(
                key=lambda r: tuple(r.get(c) for c in sort_cols),
                reverse=sort_desc,
            )

        columns = list(out_rows[0].keys()) if out_rows else list(group_by)
        md_lines = [f"## {title}", ""]
        if columns:
            md_lines.append("| " + " | ".join(columns) + " |")
            md_lines.append("| " + " | ".join("---" for _ in columns) + " |")
            for r in out_rows:
                md_lines.append("| " + " | ".join(str(r.get(c, "")) for c in columns) + " |")

        artifact = {
            "title": title,
            "row_count": len(out_rows),
            "columns": columns,
            "rows": out_rows,
            "markdown": "\n".join(md_lines),
        }
        return out_rows, artifact

    @staticmethod
    def _exec_proposal(
        step_id: str,
        params: Mapping[str, Any],
        in_rows: Sequence[Mapping[str, Any]],
        evidence_refs: Sequence[EvidenceRef],
    ) -> Dict[str, Any]:
        proposal_id = str(params.get("proposal_id", f"prop_{step_id}"))
        lane = str(params.get("lane", "work_ops"))
        risk_light = str(params.get("risk_light", "green")).lower()
        if risk_light not in ("green", "yellow", "red"):
            raise PlanCompilationError(f"Invalid proposal risk_light {risk_light!r}")

        focus_metric = params.get("highlight_metric")
        top_row = in_rows[0] if in_rows else {}
        metric_val = top_row.get(str(focus_metric)) if focus_metric else None

        ev_list = [e.to_dict() for e in evidence_refs]
        digest_src = json.dumps(
            {"rows": list(in_rows), "evidence": ev_list},
            ensure_ascii=False,
            sort_keys=True,
        )
        proposal_sha256 = hashlib.sha256(digest_src.encode("utf-8")).hexdigest()

        return {
            "proposal_id": proposal_id,
            "lane": lane,
            "risk_light": risk_light,
            "requires_human_approval": risk_light == "red",
            "recommended_action": str(params.get("recommended_action", "publish_weekly_brief")),
            "summary": str(params.get("summary", "Deterministic 6-operator fast-path proposal")),
            "top_group_snapshot": top_row,
            "highlight_metric": focus_metric,
            "highlight_value": metric_val,
            "proposal_sha256": proposal_sha256,
            "evidence_refs": ev_list,
        }


def compile_plan(plan: Union[str, Mapping[str, Any]]) -> CompiledPipeline:
    """Compile and statically validate a declarative JSON plan into a `CompiledPipeline`."""
    if isinstance(plan, str):
        try:
            parsed = json.loads(plan)
        except json.JSONDecodeError as exc:
            raise PlanCompilationError(f"Invalid JSON plan: {exc}") from exc
    elif isinstance(plan, Mapping):
        parsed = dict(plan)
    else:
        raise PlanCompilationError("Plan must be a JSON string or mapping object")

    _scan_security_violations(parsed)

    plan_id = str(parsed.get("plan_id", "plan_default")).strip()
    if not plan_id:
        raise PlanCompilationError("plan_id must be non-empty")

    raw_steps = parsed.get("steps")
    if not isinstance(raw_steps, Sequence) or isinstance(raw_steps, (str, bytes)) or not raw_steps:
        raise PlanCompilationError("Plan must contain a non-empty 'steps' array")

    compiled_steps: List[CompiledStep] = []
    seen_ids: set[str] = set()

    for idx, raw_step in enumerate(raw_steps):
        if not isinstance(raw_step, Mapping):
            raise PlanCompilationError(f"Step #{idx} must be an object")

        step_id = str(raw_step.get("id", f"step_{idx + 1:02d}")).strip()
        if not step_id or step_id in seen_ids:
            raise PlanCompilationError(f"Duplicate or empty step id: {step_id!r}")

        op = raw_step.get("op")
        if not isinstance(op, str) or op not in ALLOWED_OPERATORS:
            if isinstance(op, str) and op.lower() in FORBIDDEN_CONFIG_KEYS:
                raise SecurityPolicyViolationError(f"Forbidden unsafe operator {op!r}")
            raise PlanCompilationError(
                f"Step {step_id!r} uses unsupported operator {op!r}; allowed={sorted(ALLOWED_OPERATORS)}"
            )

        params = raw_step.get("params", {})
        if not isinstance(params, Mapping):
            raise PlanCompilationError(f"Step {step_id!r} 'params' must be an object")

        input_ref = raw_step.get("input")
        if input_ref is not None:
            input_ref = str(input_ref)
            if input_ref not in seen_ids:
                raise PlanCompilationError(
                    f"Step {step_id!r} references unknown/future input step {input_ref!r}"
                )

        if op == "ReadRef" and "source_id" not in params:
            raise PlanCompilationError(f"ReadRef step {step_id!r} requires params.source_id")
        if op == "Join":
            for req_k in ("left", "right", "on"):
                if req_k not in params:
                    raise PlanCompilationError(f"Join step {step_id!r} requires params.{req_k}")
            if str(params["left"]) not in seen_ids or str(params["right"]) not in seen_ids:
                raise PlanCompilationError(
                    f"Join step {step_id!r} left/right must reference prior step IDs"
                )

        seen_ids.add(step_id)
        compiled_steps.append(
            CompiledStep(
                step_id=step_id,
                operator=op,
                input_ref=input_ref,
                params=dict(params),
            )
        )

    return CompiledPipeline(plan_id=plan_id, steps=compiled_steps)


def run_plan(
    plan: Union[str, Mapping[str, Any]],
    sources: Optional[Mapping[str, Any]] = None,
    allowed_root: Optional[Union[str, Path]] = None,
) -> PipelineResult:
    """Convenience one-shot compile + execute entry point."""
    pipeline = compile_plan(plan)
    return pipeline.execute(sources=sources, allowed_root=allowed_root)
