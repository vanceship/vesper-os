# 05_engines — Local Recall & Multi-Lane Racing (Experimental / Personal-Lab)

> **Status: Experimental / Personal-Lab Extension.** These modules are optional lab engines and are not required to use VesperOS's core safety guardrails or event kernel.

This directory contains 4 pure-stdlib engine modules:

1. **`knowledge_graph.py`**: Lightweight SQLite FTS5 local Markdown knowledge-atom index and 1-hop relation recall engine with incremental scanning, strict UTF-8 byte-budget trimming (default `<= 600 B`), and outcome-based weight updates.
2. **`nightwatch_racer.py`**: 5-lane blind-race runner (4 candidate lanes + 1 mandatory adversarial canary) with single-winner arbitration, weekly 10% budget circuit breaking, and 7-day `< 40%` adoption throttling.
   - Subprocess `command` lanes run with real `concurrent.futures.ProcessPoolExecutor` isolation in `parallel=True` mode, providing isolated per-lane temporary directories and per-lane `SIGKILL` timeout/crash isolation.
   - Legacy unpicklable Python closures or `lambda` callables fall back to serial execution and explicitly record `execution_mode: "inprocess_fallback"` in `summary_json`.
3. **`jit_crystallizer.py`**: SQLite WAL (`0600`) JIT incremental crystallizer promoting repeated verified executions (`>= 2` successes) into hash-locked deterministic tools with fail-closed zero-token `REUSE_RECEIPT` checks and automatic `DEOPT_FALLBACK` on failure, timeout, schema mismatch, or empty output.
4. **`tournament_arena.py`**: Offline APFS CoW (`cp -cR` / symlink-safe `copytree` fallback) 2-implementer vs 2-adversarial-oracle + JSONL Immunity Bank machine judge with non-vacuous test verification, deterministic `(runtime_ms, diff_bytes)` ranking, and automatic failure-seed recording.

## Honest Boundaries

- `knowledge_graph.py` is a **lightweight SQLite FTS5 keyword/bigram index with 1-hop recall**, not a vector embedding store or full graph database.
- Durable external workflow runtimes (such as `dbos-transact-py` or `jj-vcs/jj`) are not integrated into the production path.
