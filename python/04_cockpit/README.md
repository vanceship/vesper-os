# 04_cockpit -- 127.0.0.1 5-Lock Read-Only Local Cockpit

This directory contains the production `vesper ui` loopback cockpit:

- **`cockpit_server.py`** (`vesper ui`): 100% Python stdlib, `127.0.0.1`-only 5-lock read-only local cockpit and `0600` offline HTML exporter (`--export-html`). Network stdlib imports (`http`, `socket`, `socketserver`, `urllib`, `webbrowser`) are quarantined strictly to `python/04_cockpit/`. Renders 5 real-data cards (Guardrails, Split-Pane Folded vs Raw Log Inspector, Context X-Ray 3-Ledger Receipt, Undo & Slim Journals, Poteto Evolution & Council Verification) with zero disk writes on HTTP routes.

*(Early experimental `intent_compiler.py`, `decision_card.py`, and `cockpit_ui.py` prototypes are archived in `contrib/labs/`.)*
