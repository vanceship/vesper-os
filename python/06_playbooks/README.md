# 06_playbooks — Declarative & Operator Playbooks

This directory holds host-agnostic, zero-privacy operator playbooks pairing host AI coding assistants with VesperOS deterministic kernel verification.

## Available Playbooks

- [`prompt_to_code_extraction.md`](prompt_to_code_extraction.md): 4-step workflow for extracting natural-language policy rules into pure-stdlib validators, verifying 1-byte source/validator drift via `vesper rules verify`, and gating patches with mandatory `immutable_paths` anti-test-tampering locks via `vesper rules gate` (`HOLD / NO-AUTO-MERGE`).

## Playbook Constraints

- Every playbook must respect the 5 red-light boundaries in `python/00_constitution/redlines.json` and never bypass local guard hooks.
- Playbooks must contain zero personal paths, private organizational terms, or hardcoded credentials, and must pass `python/03_guards/privacy_lint.py` with `violation_count: 0`.
