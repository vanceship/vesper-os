# VesperOS Python Control Plane (`python/`)

100% Python 3.9+ stdlib control plane for VesperOS (`v0.0.17`), packaged directly into `vesper_os/` by `python/_vesper_build.py` with zero external runtime or build dependencies.

## Directory Layout

- `python/vesper.py` -- Thin lazy PEP 562 CLI router and zero-arg welcome card (`vesper` entrypoint).
- `python/_vesper_build.py` -- Pure-stdlib PEP 517 + PEP 660 offline wheel build backend (`backend-path = ["python"]`).
- `python/00_constitution/` -- Immutable G1-G7 red-line rule constitution (`python/00_constitution/redlines.json`).
- `python/01_contracts/` -- JSON Schemas for hook protocols, rule ledgers, triage, council receipts, and the 38-lock mechanical displacement catalog.
- `python/02_kernel/` -- Unified CLI handlers, ledger spine, portable VTX transaction engine (`python/02_kernel/vtx_portable.py`), process-boundary output pager, constitution compiler, and fast scan cache.
- `python/03_guards/` -- Deterministic G1-G8 red-line hook guard, activation lifecycle, PATH shims, file hardening, undo journal, and repository parity/privacy gates.
- `python/04_cockpit/` -- 5-lock `127.0.0.1` read-only local web cockpit (`python/04_cockpit/cockpit_server.py`) and offline HTML exporter.
- `python/05_engines/` -- Prompt-to-G8 declarative rule crystallizer, mutation tester, and 3-bucket mechanical displacement receipt.
- `python/06_playbooks/` -- Operational guides for prompt-to-code rule extraction.
- `python/07_context/` -- Zero-write 3-ledger Context X-Ray (`python/07_context/context_xray.py`) and byte-conserving memory slimmer.
- `python/08_evolve/` -- Poteto self-evolution loop (`ruminate`, `ablate`, `principles`) and zero-key anti-recursion multi-model CLI council.

## Running from Source vs Installed Wheel

```sh
# Source checkout
PYTHONDONTWRITEBYTECODE=1 python3 -B python/vesper.py doctor --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 2 --json

# Installed wheel (vesper_os/)
vesper doctor --json
```
