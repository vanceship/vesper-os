# 00_constitution — Dual-Layer Red-Line Rule Source

This directory stores VesperOS's declarative red-line rule source (`redlines.json`), defining the 5 red-light approval boundaries and G7 human-attention triage policy.

## Design Principles

1. **Software + OS Dual-Layer Protection**: `redlines.json` is a declarative source of truth enforced by local lifecycle hooks (`python/03_guards/redline_guard.py`) and cryptographic unlock verification (`python/03_guards/undo_journal.py`). Tamper resistance relies on host-side hook enforcement and offline human cryptographic signatures (`ssh-ed25519` or `hmac-sha256`), not on LLM prompt obedience.
2. **No Runtime Downgrade**: `MandateEnvelope` hardcodes the 5 red-light action boundaries and protected-target guards in code; any runtime envelope attempting to clear or weaken the red-line blocklist is rejected fail-closed.
3. **Self-Referential Target Protection**: Automated writes targeting `python/00_constitution/*` or `python/03_guards/*` trigger `ERR_REDLINE_PROTECTED_TARGET` (and G6 hook denial) unless accompanied by a valid, non-expired, cryptographically signed unlock envelope.
4. **Zero-Privacy Rule Definitions**: Rule files define generic safety categories and action contracts only; personal paths, organizational secrets, and private identifiers are strictly forbidden.
