# 04_cockpit -- Local Read-Only Cockpit & Legacy Prototypes

This directory contains the production `vesper ui` loopback cockpit and 3 earlier personal-lab prototypes:

1. **`cockpit_server.py`** (`vesper ui`): 100% Python stdlib, `127.0.0.1`-only 5-lock read-only local cockpit and `0600` offline HTML exporter (`--export-html`). Network stdlib imports (`http`, `socket`, `urllib`, `webbrowser`) are quarantined strictly to `04_cockpit/`. Renders 5 real-data cards (Guardrails, Split-Pane Folded vs Raw Log Inspector, Context X-Ray 3-Ledger Receipt, Undo & Slim Journals, Poteto Evolution & Council Verification) with zero disk writes on HTTP routes.
2. **`intent_compiler.py`** (Experimental): Deterministic Chinese-keyword and rule-based routing prototype mapping short commands into lanes and risk lights.
3. **`decision_card.py`** (Experimental): 7-line single-recommendation decision card validator/renderer with optional macOS `/usr/bin/say` `.aiff` briefing synthesis.
4. **`cockpit_ui.py`** (Experimental): Zero-external-link offline single-page HTML cockpit renderer used by `vesper nightwatch-demo`.
