# VesperOS Experimental Brain-Building Labs (`contrib/labs/`)

This directory archives the 10 early `v1.x` experimental brain-building and orchestration
prototype modules (`9,261` LOC) along with their dedicated test suites (`contrib/labs/tests/`).

These prototypes are excluded from the packaged Python wheel (`vesper-os`) and from the
`0.0.x` Rust single-binary hot path (`crates/`), keeping the active core focused strictly on:
1. Deterministic safety guardrails (`<= 2.5 ms` Rust / `<= 19.0 ms` Python stdlib `PreToolUse` / `Stop` hooks and G8 Policy IR).
2. Lossless process-boundary output paging (`vesper exec` / `vesper page`) and context slimming (`python/07_context/`).
3. Cache-aware token waste & near-miss observability (`vesper up`, `vesper top`, `vesper card`).

## Archived Modules

- `brain_db.py`: Bitemporal 6-table SQLite event/fact prototype store.
- `compiler_6op.py`: Deterministic 6-operator tabular report pipeline prototype.
- `event_kernel.py`: Sensor dedupe and bounded wake-payload event loop prototype.
- `cockpit_ui.py`: Legacy HTML decision-card fragment renderer (superseded by `python/04_cockpit/cockpit_server.py`).
- `decision_card.py`: 7-line structured escalation card schema prototype.
- `intent_compiler.py`: Multi-lane utterance splitter and traffic-light classifier prototype.
- `jit_crystallizer.py`: Repeated tool-call receipt crystallization prototype.
- `knowledge_graph.py`: Bilingual SQLite FTS5 atom & 1-hop graph recall prototype.
- `nightwatch_racer.py`: Multiprocess N-way blind candidate racing prototype.
- `tournament_arena.py`: Adversarial unit-test oracle arena prototype.

## Running Archived Lab Tests

From the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s contrib/labs/tests -v
```
