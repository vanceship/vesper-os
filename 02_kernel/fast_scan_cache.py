#!/usr/bin/env python3
"""VesperOS Anti-Fake-Green SQLite WAL Content-Addressed Incremental Scan Cache (`02_kernel/fast_scan_cache.py`).

Pure-stdlib incremental scanning engine backed by SQLite WAL:
  - Composite cache validation tuple: `(rel_path, size, mtime_ns, content_sha256, rules_fingerprint)`.
  - Automatically invalidates on 5 canonical mutations:
      1. Normal content edit (`MODIFIED`)
      2. Same-size mutation, even when `mtime_ns` is artificially preserved (`SAME_SIZE_MUTATED`)
      3. Truncation (`TRUNCATED`)
      4. File deletion (`DELETED`, pruned from cache)
      5. `rules_fingerprint` version upgrade (`RULES_UPGRADED`)
  - Single-query cache preload + single-transaction batched commit for production speed.
  - Built-in `benchmark(n_files=1000)` synthetic 1,000-file interleaved benchmark verifying
    >50x warm-scan speedup with 100% output equivalence and 5/5 anti-fake-green invalidation probes.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import statistics
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".vesper_journal",
        ".vesper_worktrees",
        ".venv",
        "venv",
        "node_modules",
    }
)

CACHE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_cache_scoped_entries (
    root_dir TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    rules_fingerprint TEXT NOT NULL,
    result_json TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (root_dir, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_scan_cache_scoped_fingerprint
    ON scan_cache_scoped_entries (rules_fingerprint);
"""

AnalyzerFn = Callable[[Path, bytes], Any]


@dataclasses.dataclass(frozen=True)
class ScanRunResult:
    """Deterministic summary and per-file outputs of an incremental scan pass."""

    root_dir: str
    rules_fingerprint: str
    verify_content_hash: bool
    total_files: int
    cache_hits: int
    cache_misses: int
    deleted_count: int
    invalidation_breakdown: Dict[str, int]
    elapsed_ms: float
    results: Dict[str, Any]

    def summary_dict(self) -> Dict[str, Any]:
        return {
            "root_dir": self.root_dir,
            "rules_fingerprint": self.rules_fingerprint,
            "verify_content_hash": self.verify_content_hash,
            "total_files": self.total_files,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "deleted_count": self.deleted_count,
            "invalidation_breakdown": dict(self.invalidation_breakdown),
            "elapsed_ms": self.elapsed_ms,
        }


def _apply_wal_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA busy_timeout=5000;")
    deadline = time.monotonic() + 5.0
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL;").fetchone()
            break
        except sqlite3.OperationalError as exc:
            # 并发首次切换 WAL 时，SQLite 可能在忙等待处理器之外直接返回 SQLITE_BUSY。
            if str(exc) != "database is locked" or time.monotonic() >= deadline:
                raise
            time.sleep(0.01)
    conn.execute("PRAGMA synchronous=NORMAL;")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FastScanCache:
    """SQLite WAL content-addressed incremental scan cache."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = ":memory:" if str(db_path) == ":memory:" else str(Path(db_path).expanduser().resolve())
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        try:
            _apply_wal_pragmas(self.conn)
            # 旧条目缺少来源目录，保留旧表，但不继承其缓存结果。
            self.conn.executescript(CACHE_SCHEMA_SQL)
        except Exception:
            self.conn.close()
            raise

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "FastScanCache":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def journal_mode(self) -> str:
        return str(self.conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()

    def entry_count(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM scan_cache_scoped_entries").fetchone()[0])

    def clear(self) -> None:
        self.conn.execute("BEGIN IMMEDIATE;")
        try:
            self.conn.execute("DELETE FROM scan_cache_scoped_entries")
            self.conn.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

    def scan_directory(
        self,
        root_dir: Path,
        *,
        rules_fingerprint: str,
        analyzer: AnalyzerFn,
        extensions: Optional[Sequence[str]] = None,
        skip_dirs: Sequence[str] = tuple(DEFAULT_SKIP_DIRS),
        verify_content_hash: bool = True,
        prune_deleted: bool = True,
    ) -> ScanRunResult:
        """Scan `root_dir` incrementally with full 5-key anti-fake-green validation."""
        if not isinstance(rules_fingerprint, str) or not rules_fingerprint.strip():
            raise ValueError("rules_fingerprint must be a non-empty string")
        clean_fp = rules_fingerprint.strip()

        root = Path(root_dir).expanduser().resolve()
        if not root.is_dir():
            raise NotADirectoryError(f"Scan root is not a directory: {root}")

        ext_set: Optional[Set[str]] = None
        if extensions is not None:
            ext_set = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions}
        skip_set = set(skip_dirs)

        t0 = time.perf_counter()

        root_str = str(root)
        cache_files = {self.db_path + suffix for suffix in ("", "-wal", "-shm", "-journal")}
        # Single bulk preload of cache table avoids N SQL round-trips on warm scans.
        cached_map: Dict[str, Tuple[int, int, str, str, str]] = {}
        for row in self.conn.execute(
            """
            SELECT rel_path, size, mtime_ns, content_sha256, rules_fingerprint, result_json
            FROM scan_cache_scoped_entries WHERE root_dir = ?
            """,
            (root_str,),
        ):
            cached_map[str(row[0])] = (
                int(row[1]),
                int(row[2]),
                str(row[3]),
                str(row[4]),
                str(row[5]),
            )

        results: Dict[str, Any] = {}
        seen_paths: Set[str] = set()
        to_upsert: List[Tuple[str, str, int, int, str, str, str, float]] = []

        cache_hits = 0
        cache_misses = 0
        breakdown: Dict[str, int] = {
            "NEW": 0,
            "MODIFIED": 0,
            "SAME_SIZE_MUTATED": 0,
            "TRUNCATED": 0,
            "RULES_UPGRADED": 0,
            "DELETED": 0,
        }
        now_ts = time.time()

        # Deterministic directory walk via os.scandir (reduces per-file stat/lstat syscalls)
        disk_files: List[Tuple[str, Path, int, int]] = []
        root_prefix_len = len(root_str) + (0 if root_str.endswith(os.sep) else 1)

        def _walk_dir(dir_path: str) -> None:
            sub_dirs: List[str] = []
            local_files: List[Tuple[str, Path, int, int]] = []
            with os.scandir(dir_path) as it:
                for entry in it:
                    name = entry.name
                    if entry.path in cache_files or entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if name not in skip_set:
                            sub_dirs.append(entry.path)
                        continue
                    if name.startswith("._") or name.endswith((".pyc", ".pyo")):
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    if ext_set is not None:
                        _, ext = os.path.splitext(name)
                        if ext.lower() not in ext_set:
                            continue
                    st = entry.stat(follow_symlinks=False)
                    rel = entry.path[root_prefix_len:]
                    if os.sep != "/":
                        rel = rel.replace(os.sep, "/")
                    local_files.append((rel, Path(entry.path), int(st.st_size), int(st.st_mtime_ns)))
            local_files.sort(key=lambda item: item[0])
            disk_files.extend(local_files)
            sub_dirs.sort()
            for sd in sub_dirs:
                _walk_dir(sd)

        _walk_dir(root_str)

        for rel, fpath, size, mtime_ns in disk_files:
            seen_paths.add(rel)
            cached = cached_map.get(rel)

            if not verify_content_hash and cached is not None:
                c_size, c_mtime, c_sha, c_fp, c_res_json = cached
                if c_fp == clean_fp and c_size == size and c_mtime == mtime_ns:
                    results[rel] = json.loads(c_res_json)
                    cache_hits += 1
                    continue

            with open(fpath, "rb") as fh:
                raw_bytes = fh.read()
            content_sha = _sha256_bytes(raw_bytes)

            if cached is not None:
                c_size, c_mtime, c_sha, c_fp, c_res_json = cached
                if (
                    c_fp == clean_fp
                    and c_size == size
                    and c_mtime == mtime_ns
                    and c_sha == content_sha
                ):
                    results[rel] = json.loads(c_res_json)
                    cache_hits += 1
                    continue

                # Classify exact invalidation reason for observability and testing
                if c_fp != clean_fp:
                    breakdown["RULES_UPGRADED"] += 1
                elif size < c_size:
                    breakdown["TRUNCATED"] += 1
                elif size == c_size and content_sha != c_sha:
                    breakdown["SAME_SIZE_MUTATED"] += 1
                else:
                    breakdown["MODIFIED"] += 1
            else:
                breakdown["NEW"] += 1

            analyzed = analyzer(fpath, raw_bytes)
            serialized = json.dumps(analyzed, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            results[rel] = json.loads(serialized)
            to_upsert.append((root_str, rel, size, mtime_ns, content_sha, clean_fp, serialized, now_ts))
            cache_misses += 1

        deleted_paths = sorted(set(cached_map.keys()) - seen_paths)
        deleted_count = len(deleted_paths)
        breakdown["DELETED"] = deleted_count

        if to_upsert or (prune_deleted and deleted_paths):
            self.conn.execute("BEGIN IMMEDIATE;")
            try:
                if to_upsert:
                    self.conn.executemany(
                        """
                        INSERT INTO scan_cache_scoped_entries (
                            root_dir, rel_path, size, mtime_ns, content_sha256,
                            rules_fingerprint, result_json, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(root_dir, rel_path) DO UPDATE SET
                            size = excluded.size,
                            mtime_ns = excluded.mtime_ns,
                            content_sha256 = excluded.content_sha256,
                            rules_fingerprint = excluded.rules_fingerprint,
                            result_json = excluded.result_json,
                            updated_at = excluded.updated_at
                        """,
                        to_upsert,
                    )
                if prune_deleted and deleted_paths:
                    self.conn.executemany(
                        "DELETE FROM scan_cache_scoped_entries WHERE root_dir = ? AND rel_path = ?",
                        [(root_str, path) for path in deleted_paths],
                    )
                self.conn.execute("COMMIT;")
            except Exception:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK;")
                raise

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return ScanRunResult(
            root_dir=str(root),
            rules_fingerprint=clean_fp,
            verify_content_hash=verify_content_hash,
            total_files=len(disk_files),
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            deleted_count=deleted_count,
            invalidation_breakdown=breakdown,
            elapsed_ms=elapsed_ms,
            results=results,
        )


# =============================================================================
# Synthetic Heavy Parser & Interleaved 1,000-File Benchmark
# =============================================================================

_BENCH_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("R01_HEADING", re.compile(r"^#{1,4}\s+.+$")),
    ("R02_KV_META", re.compile(r"^[a-z_]{2,24}:\s+.+$")),
    ("R03_BULLET", re.compile(r"^\s*[-*]\s+.+$")),
    ("R04_CODE_REF", re.compile(r"`[A-Za-z0-9_./:-]{2,}`")),
    ("R05_METRIC", re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|B|KB|MB|%|x)\b")),
    ("R06_TAG", re.compile(r"\[[A-Z0-9_-]{3,16}\]")),
    ("R07_WARN_WORD", re.compile(r"\b(?:TODO|FIXME|HACK|DEPRECATED)\b")),
    ("R08_LINK_LIKE", re.compile(r"\b[a-z0-9_-]+/[a-z0-9_.-]+\.(?:md|json|py)\b")),
)
_BENCH_TOKEN_RE = re.compile(r"[A-Za-z0-9_]{2,}")


def synthetic_heavy_rule_analyzer(path: Path, raw_bytes: bytes) -> Dict[str, Any]:
    """Deterministic pure-CPU rule-parsing analyzer (no artificial sleep).

    Simulates a realistic VesperOS combined linter + privacy SHA-256 token matcher +
    n-gram knowledge-graph indexer: UTF-8 decode, frontmatter parse, line-by-line
    multi-regex rule scan, per-token & rolling-shingle SHA-256 fingerprinting,
    and deterministic summary output.
    """
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    rule_hits: Dict[str, int] = {name: 0 for name, _ in _BENCH_RULES}
    meta: Dict[str, str] = {}
    in_frontmatter = len(lines) >= 2 and lines[0].strip() == "---"

    bigram_digest = hashlib.sha256()
    token_count = 0
    unique_shingles: Set[str] = set()
    # Synthetic empty SHA-256 blocklist lookup mirrors `privacy_lint.py` token-hash checking
    sentinel_hashes: frozenset[str] = frozenset(
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        }
    )
    blocklist_hits = 0

    for idx, line in enumerate(lines):
        if in_frontmatter and idx > 0:
            if line.strip() == "---":
                in_frontmatter = False
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
        for rule_name, pat in _BENCH_RULES:
            matches = pat.findall(line)
            if matches:
                rule_hits[rule_name] += len(matches)
        tokens = _BENCH_TOKEN_RE.findall(line.lower())
        token_count += len(tokens)
        for tok in tokens:
            th = hashlib.sha256(tok.encode("utf-8")).hexdigest()
            if th in sentinel_hashes:
                blocklist_hits += 1
        if len(tokens) >= 2:
            for i in range(len(tokens) - 1):
                pair = f"{tokens[i]}:{tokens[i + 1]}"
                sh = hashlib.sha256(pair.encode("utf-8")).hexdigest()[:12]
                unique_shingles.add(sh)
                bigram_digest.update(sh.encode("ascii"))
        if len(tokens) >= 3:
            for i in range(len(tokens) - 2):
                tri = f"{tokens[i]}:{tokens[i + 1]}:{tokens[i + 2]}"
                tsh = hashlib.sha256(tri.encode("utf-8")).hexdigest()[:12]
                unique_shingles.add(tsh)
                bigram_digest.update(tsh.encode("ascii"))

    return {
        "file": path.name,
        "lines": len(lines),
        "tokens": token_count,
        "unique_shingles": len(unique_shingles),
        "blocklist_hits": blocklist_hits,
        "doc_id": meta.get("id", ""),
        "domain": meta.get("domain", ""),
        "rule_hits": rule_hits,
        "bigram_sig": bigram_digest.hexdigest()[:16],
    }


def _populate_synthetic_corpus(corpus_dir: Path, n_files: int) -> None:
    """Create `n_files` deterministic structured Markdown files across 10 subdirectories."""
    domains = ("infra_ops", "work_ops", "guard_core", "kernel_bus", "cockpit_ui")
    for i in range(n_files):
        sub = corpus_dir / f"shard_{i % 10:02d}"
        sub.mkdir(parents=True, exist_ok=True)
        dom = domains[i % len(domains)]
        lines = [
            "---",
            f"id: SYN-DOC-{i:04d}",
            f"domain: {dom}",
            f"revision: rev-{(i % 7) + 1}",
            "---",
            f"# Synthetic Rule Document {i:04d} [RULE-{i % 19:02d}]",
            "",
        ]
        # ~120 structured lines (~6.8 KB per file) mimicking realistic contract + playbook docs.
        for j in range(56):
            lines.append(
                f"- Entry {j:02d} checks `02_kernel/module_{j % 5}.py` latency budget "
                f"{10 + ((i + j) % 90)}ms with threshold {50 + (j % 40)}% [CHK-{j:02d}]"
            )
            lines.append(
                f"  policy_ref_{j:02d}: 01_contracts/spec_{(i + j) % 6}.json "
                f"deterministic invariant verification pass {(i * 3 + j) % 100}"
            )
        (sub / f"doc_{i:04d}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _run_5_invalidation_probes(corpus_dir: Path, cache: FastScanCache, base_fp: str) -> Dict[str, bool]:
    """Verify all 5 anti-fake-green cache invalidation modes outside benchmark timing."""
    probe_file = corpus_dir / "shard_00" / "doc_0000.md"
    probe_rel = "shard_00/doc_0000.md"
    orig_bytes = probe_file.read_bytes()
    orig_stat = probe_file.stat()

    # 1. Normal edit
    probe_file.write_bytes(orig_bytes + b"\n- extra_probe_line\n")
    r_edit = cache.scan_directory(corpus_dir, rules_fingerprint=base_fp, analyzer=synthetic_heavy_rule_analyzer)
    edit_ok = r_edit.cache_misses == 1 and r_edit.invalidation_breakdown["MODIFIED"] == 1

    # 2. Same-size edit with restored mtime_ns (strict anti-fake-green check)
    cur_bytes = probe_file.read_bytes()
    cur_stat = probe_file.stat()
    mutated_same_size = bytearray(cur_bytes)
    idx = mutated_same_size.find(b"Synthetic")
    mutated_same_size[idx : idx + 9] = b"Synthetik"
    assert len(mutated_same_size) == len(cur_bytes)
    probe_file.write_bytes(bytes(mutated_same_size))
    os.utime(probe_file, ns=(cur_stat.st_atime_ns, cur_stat.st_mtime_ns))
    r_same = cache.scan_directory(corpus_dir, rules_fingerprint=base_fp, analyzer=synthetic_heavy_rule_analyzer)
    same_size_ok = r_same.cache_misses == 1 and r_same.invalidation_breakdown["SAME_SIZE_MUTATED"] == 1

    # 3. Truncation
    probe_file.write_bytes(orig_bytes[: max(10, len(orig_bytes) // 2)])
    r_trunc = cache.scan_directory(corpus_dir, rules_fingerprint=base_fp, analyzer=synthetic_heavy_rule_analyzer)
    trunc_ok = r_trunc.cache_misses == 1 and r_trunc.invalidation_breakdown["TRUNCATED"] == 1

    # 4. Deletion
    probe_file.unlink()
    r_del = cache.scan_directory(corpus_dir, rules_fingerprint=base_fp, analyzer=synthetic_heavy_rule_analyzer)
    del_ok = r_del.deleted_count == 1 and probe_rel not in r_del.results

    # Restore file for rule fingerprint upgrade test
    probe_file.write_bytes(orig_bytes)
    os.utime(probe_file, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
    cache.scan_directory(corpus_dir, rules_fingerprint=base_fp, analyzer=synthetic_heavy_rule_analyzer)

    # 5. Rules fingerprint upgrade invalidates entire corpus
    r_fp = cache.scan_directory(
        corpus_dir,
        rules_fingerprint=f"{base_fp}-v2",
        analyzer=synthetic_heavy_rule_analyzer,
    )
    fp_ok = r_fp.cache_misses == r_fp.total_files and r_fp.invalidation_breakdown["RULES_UPGRADED"] == r_fp.total_files

    return {
        "modified_detected": edit_ok,
        "same_size_same_mtime_detected": same_size_ok,
        "truncated_detected": trunc_ok,
        "deleted_pruned": del_ok,
        "rules_fingerprint_upgrade_invalidated": fp_ok,
    }


def benchmark(
    n_files: int = 1000,
    *,
    rounds: int = 5,
    verify_content_hash: bool = True,
    min_speedup: float = 50.0,
) -> Dict[str, Any]:
    """Run an interleaved cold-vs-warm benchmark on `n_files` synthetic files.

    Follows benchmark hygiene:
      - Interleaved `rounds` (default >= 5) comparing tuned cold WAL batch scan vs warm WAL cache scan.
      - Reports median and min..max range for both cold and warm passes.
      - Verifies 100% output equivalence (`cold.results == warm.results`), non-empty execution,
        and 5/5 anti-fake-green invalidation probes.
    """
    if n_files < 1:
        raise ValueError("n_files must be >= 1")
    if rounds < 1:
        raise ValueError("rounds must be >= 1")

    cold_times_ms: List[float] = []
    warm_times_ms: List[float] = []
    exact_matches = 0
    total_errors = 0
    rules_fp = "rules-v1.2.0-sha-bench"

    with tempfile.TemporaryDirectory(prefix="vesper_scan_bench_") as tmp:
        tmp_root = Path(tmp).resolve()
        corpus_dir = tmp_root / "corpus"
        corpus_dir.mkdir(parents=True, exist_ok=True)
        _populate_synthetic_corpus(corpus_dir, n_files)

        for r_idx in range(rounds):
            db_path = tmp_root / f"cache_round_{r_idx}.sqlite"
            with FastScanCache(db_path) as cache:
                cold = cache.scan_directory(
                    corpus_dir,
                    rules_fingerprint=rules_fp,
                    analyzer=synthetic_heavy_rule_analyzer,
                    verify_content_hash=verify_content_hash,
                )
                warm = cache.scan_directory(
                    corpus_dir,
                    rules_fingerprint=rules_fp,
                    analyzer=synthetic_heavy_rule_analyzer,
                    verify_content_hash=verify_content_hash,
                )

                cold_times_ms.append(cold.elapsed_ms)
                warm_times_ms.append(warm.elapsed_ms)

                round_ok = (
                    cold.total_files == n_files
                    and warm.total_files == n_files
                    and cold.cache_misses == n_files
                    and cold.cache_hits == 0
                    and warm.cache_hits == n_files
                    and warm.cache_misses == 0
                    and len(cold.results) == n_files
                    and cold.results == warm.results
                )
                if round_ok:
                    exact_matches += 1
                else:
                    total_errors += 1

        # Run 5 anti-fake-green invalidation probes on a dedicated fresh cache outside benchmark timing
        probe_db = tmp_root / "cache_probes.sqlite"
        with FastScanCache(probe_db) as probe_cache:
            probe_cache.scan_directory(
                corpus_dir,
                rules_fingerprint=rules_fp,
                analyzer=synthetic_heavy_rule_analyzer,
                verify_content_hash=True,
            )
            probes = _run_5_invalidation_probes(corpus_dir, probe_cache, rules_fp)

    cold_median = round(statistics.median(cold_times_ms), 3)
    warm_median = round(statistics.median(warm_times_ms), 3)
    speedup_median = round(cold_median / max(warm_median, 0.001), 2)
    probes_all_ok = all(probes.values())
    all_rounds_match = exact_matches == rounds and total_errors == 0
    meets_target = speedup_median >= min_speedup

    return {
        "ok": bool(all_rounds_match and probes_all_ok and meets_target),
        "n_files": n_files,
        "rounds": rounds,
        "verify_content_hash": verify_content_hash,
        "min_speedup_target": min_speedup,
        "cold_median_ms": cold_median,
        "cold_range_ms": [min(cold_times_ms), max(cold_times_ms)],
        "warm_median_ms": warm_median,
        "warm_range_ms": [min(warm_times_ms), max(warm_times_ms)],
        "speedup_median": speedup_median,
        "meets_speedup_target": meets_target,
        "exact_match_rounds": exact_matches,
        "error_rounds": total_errors,
        "output_100pct_equal": all_rounds_match,
        "invalidation_probes": probes,
        "invalidation_probes_ok": probes_all_ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VesperOS Fast Incremental Scan Cache Benchmark.")
    parser.add_argument("--files", type=int, default=1000, help="Number of synthetic files (default 1000).")
    parser.add_argument("--rounds", type=int, default=5, help="Interleaved cold/warm rounds (default 5).")
    parser.add_argument("--min-speedup", type=float, default=50.0, help="Required minimum speedup ratio.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    args = parser.parse_args(argv)

    rep = benchmark(n_files=args.files, rounds=args.rounds, min_speedup=args.min_speedup)
    if args.as_json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(
            f"FastScanCache Benchmark ({rep['n_files']} files, {rep['rounds']} rounds): "
            f"cold={rep['cold_median_ms']}ms, warm={rep['warm_median_ms']}ms, "
            f"speedup={rep['speedup_median']}x (target>={rep['min_speedup_target']}x), "
            f"equal={rep['output_100pct_equal']}, probes={rep['invalidation_probes_ok']}"
        )
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
