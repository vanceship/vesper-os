"""Comprehensive unit and CLI tests for `02_kernel/fast_scan_cache.py`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, Sequence

from tests._loader import REPO_ROOT, load_vesper_module

fsc_mod = load_vesper_module("vesper_fast_scan_cache", "02_kernel/fast_scan_cache.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


def _run_vesper(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(VESPER_CLI), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60.0,
        check=False,
    )


class TestFastScanCache(unittest.TestCase):
    def test_wal_persistence_and_all_5_invalidation_counterexamples(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fsc_5inv_") as tmp:
            root = Path(tmp).resolve()
            corpus = root / "corpus"
            (corpus / "sub").mkdir(parents=True)
            db_path = root / "scan_cache.sqlite"

            f_edit = corpus / "edit.txt"
            f_same = corpus / "same_size.txt"
            f_trunc = corpus / "trunc.txt"
            f_del = corpus / "sub" / "delete_me.txt"
            f_keep = corpus / "keep.txt"

            f_edit.write_bytes(b"line-alpha-1\n")
            f_same.write_bytes(b"secret=AAAA1111\n")
            f_trunc.write_bytes(b"0123456789abcdef0123456789\n")
            f_del.write_bytes(b"ephemeral-record\n")
            f_keep.write_bytes(b"unchanged-content\n")

            call_counter = {"count": 0}

            def _counting_analyzer(path: Path, raw: bytes) -> Dict[str, Any]:
                call_counter["count"] += 1
                return {
                    "name": path.name,
                    "len": len(raw),
                    "text": raw.decode("utf-8"),
                }

            # Cold scan
            with fsc_mod.FastScanCache(db_path) as cache:
                self.assertEqual(cache.journal_mode(), "wal")
                cold = cache.scan_directory(corpus, rules_fingerprint="rules-v1", analyzer=_counting_analyzer)
                self.assertEqual(cold.total_files, 5)
                self.assertEqual(cold.cache_hits, 0)
                self.assertEqual(cold.cache_misses, 5)
                self.assertEqual(call_counter["count"], 5)
                self.assertEqual(cache.entry_count(), 5)

            # Re-open from disk -> Warm scan must invoke analyzer 0 times and return exact same results
            call_counter["count"] = 0
            with fsc_mod.FastScanCache(db_path) as cache:
                warm = cache.scan_directory(corpus, rules_fingerprint="rules-v1", analyzer=_counting_analyzer)
                self.assertEqual(warm.cache_hits, 5)
                self.assertEqual(warm.cache_misses, 0)
                self.assertEqual(call_counter["count"], 0)
                self.assertEqual(warm.results, cold.results)

                # Invalidation #1: Normal edit (MODIFIED)
                f_edit.write_bytes(b"line-alpha-1\nline-alpha-2-appended\n")
                r1 = cache.scan_directory(corpus, rules_fingerprint="rules-v1", analyzer=_counting_analyzer)
                self.assertEqual(r1.cache_misses, 1)
                self.assertEqual(r1.cache_hits, 4)
                self.assertEqual(r1.invalidation_breakdown["MODIFIED"], 1)
                self.assertEqual(call_counter["count"], 1)
                self.assertIn("appended", r1.results["edit.txt"]["text"])

                # Invalidation #2: Same-size edit WITH artificially preserved mtime_ns (SAME_SIZE_MUTATED)
                call_counter["count"] = 0
                st_before = f_same.stat()
                new_same_bytes = b"secret=BBBB2222\n"
                self.assertEqual(len(new_same_bytes), st_before.st_size)
                f_same.write_bytes(new_same_bytes)
                os.utime(f_same, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
                self.assertEqual(f_same.stat().st_mtime_ns, st_before.st_mtime_ns)
                self.assertEqual(f_same.stat().st_size, st_before.st_size)

                r2 = cache.scan_directory(corpus, rules_fingerprint="rules-v1", analyzer=_counting_analyzer)
                self.assertEqual(r2.cache_misses, 1)
                self.assertEqual(r2.cache_hits, 4)
                self.assertEqual(r2.invalidation_breakdown["SAME_SIZE_MUTATED"], 1)
                self.assertEqual(call_counter["count"], 1)
                self.assertEqual(r2.results["same_size.txt"]["text"], "secret=BBBB2222\n")

                # Invalidation #3: Truncation (including truncation down to empty file)
                call_counter["count"] = 0
                f_trunc.write_bytes(b"")
                r3 = cache.scan_directory(corpus, rules_fingerprint="rules-v1", analyzer=_counting_analyzer)
                self.assertEqual(r3.cache_misses, 1)
                self.assertEqual(r3.cache_hits, 4)
                self.assertEqual(r3.invalidation_breakdown["TRUNCATED"], 1)
                self.assertEqual(r3.results["trunc.txt"]["len"], 0)
                self.assertEqual(call_counter["count"], 1)

                # Invalidation #4: Deletion -> pruned from results and DB
                call_counter["count"] = 0
                f_del.unlink()
                r4 = cache.scan_directory(corpus, rules_fingerprint="rules-v1", analyzer=_counting_analyzer)
                self.assertEqual(r4.total_files, 4)
                self.assertEqual(r4.cache_hits, 4)
                self.assertEqual(r4.cache_misses, 0)
                self.assertEqual(r4.deleted_count, 1)
                self.assertEqual(r4.invalidation_breakdown["DELETED"], 1)
                self.assertNotIn("sub/delete_me.txt", r4.results)
                self.assertEqual(cache.entry_count(), 4)
                self.assertEqual(call_counter["count"], 0)

                # Invalidation #5: rules_fingerprint version upgrade -> full invalidation
                call_counter["count"] = 0
                r5 = cache.scan_directory(corpus, rules_fingerprint="rules-v2", analyzer=_counting_analyzer)
                self.assertEqual(r5.total_files, 4)
                self.assertEqual(r5.cache_hits, 0)
                self.assertEqual(r5.cache_misses, 4)
                self.assertEqual(r5.invalidation_breakdown["RULES_UPGRADED"], 4)
                self.assertEqual(call_counter["count"], 4)

    def test_benchmark_mini_corpus_and_cli_subcommand(self) -> None:
        # Fast in-process benchmark check on 100 files across 3 interleaved rounds
        rep = fsc_mod.benchmark(n_files=100, rounds=3, verify_content_hash=True, min_speedup=20.0)
        self.assertTrue(rep["ok"], msg=rep)
        self.assertTrue(rep["output_100pct_equal"])
        self.assertTrue(rep["invalidation_probes_ok"])
        self.assertGreater(rep["speedup_median"], 20.0)

        # CLI `scan-cache-bench` smoke check
        proc = _run_vesper(["scan-cache-bench", "--files", "60", "--rounds", "2", "--min-speedup", "15", "--json"])
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        cli_json = json.loads(proc.stdout)
        self.assertTrue(cli_json["ok"])
        self.assertTrue(cli_json["output_100pct_equal"])
        self.assertTrue(cli_json["invalidation_probes_ok"])


if __name__ == "__main__":
    unittest.main()
