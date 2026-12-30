# 04_cockpit — Cockpit & Routing Prototypes (Experimental / Personal-Lab)

> **Status: Experimental / Personal-Lab Extension.** This layer is separate from VesperOS's host-agnostic core quartet (`redline_guard`, `heal_arbiter`, `event_kernel`, `undo_journal`).

This directory contains 3 pure-stdlib prototypes for minimalist human approval flows:

1. **`intent_compiler.py`**: Deterministic rule-based routing prototype that maps short commands into lanes, risk lights (`green`/`yellow`/`red`), and invariants, escalating cross-lane sensitive data flows to `red`.
2. **`decision_card.py`**: Strict 7-line single-recommendation decision card validator and renderer (rejecting multiple-choice ambiguity and half-baked placeholders), with optional offline `.aiff` briefing synthesis via macOS `/usr/bin/say`.
3. **`cockpit_ui.py`**: Zero-external-link, offline single-page HTML cockpit renderer with built-in external-URL rejection.

## Honest Boundaries

- `intent_compiler.py` is currently a **deterministic Chinese-keyword and rule-based routing prototype**, not a general multilingual NLU model.
- Offline voice synthesis relies on macOS `/usr/bin/say` (non-macOS hosts support `--dry-run` text script output only; no local neural TTS engine is bundled).
