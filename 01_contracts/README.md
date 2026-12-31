# 01_contracts -- Cross-Layer JSON Schemas

This directory contains the 10 static JSON Schema (Draft 2020-12) contracts shared across `02_kernel/`, `03_guards/`, `05_engines/`, and `08_evolve/`:

- `finding.schema.json`: Proposal schema accepted by `03_guards/heal_arbiter.py`, binding a reproduction command, unified diff patch file, verification command, regression command, `immutable_paths`, and timeout thresholds.
- `envelope.schema.json`: Deterministic authorization envelope schema validated by `MandateEnvelope` (`03_guards/undo_journal.py`) and G6 verification (`03_guards/redline_guard.py`). Enforces time windows (`issued_at`, `expires_at`), `kill_all` emergency stop, byte-exact `(action, target, content_sha256)` grants, and cryptographic signature fields (`sig_alg`, `key_id`, `signature`, `nonce`).
- `undo.schema.json`: Schema for `UndoJournal` snapshot records in `manifest.json` (`clone_mode`, `before_sha256`, and TTL expiry timestamp).
- `triage.schema.json`: Contracts for G7 human-attention firewall decisions (`EscalationTriageDecision`) and sanitized audit events (`AttentionShieldEvent`).
- `constitution.schema.json`: Single-source JSON constitution (`ConstitutionSource`) and deterministic SHA-256 manifest (`ConstitutionManifest`) schemas used by `02_kernel/constitution_compiler.py` for thin multi-client rule generation and 1-byte drift detection.
- `jit_receipt.schema.json`: Contracts for JIT incremental crystallizer trajectory observations, crystallized receipts, zero-token check verdicts, and deopt fallback records (archived prototype in `contrib/labs/jit_crystallizer.py`).
- `council.schema.json`: Contracts for offline heterogeneous multi-vendor council receipts, evolution gate verdicts, tournament arena verdicts, and 1-card 3-line morning digests (`03_guards/evolution_guard.py`, `08_evolve/model_council.py`, `contrib/labs/tournament_arena.py`).
- `hook_protocol.schema.json`: Client-neutral stdin/stdout JSON contract (`--protocol generic`, `schema_version: "1.0"`) for `03_guards/redline_guard.py` and `vesper hook generic`.
- `protected_paths.schema.json`: Additive user-defined G6/G5 policy contract (`protected_paths`, `protected_basenames`, `protected_dir_segments`, `protected_globs`, `guarded_script_patterns`, `scratch_roots`, `prompt_budgets`, `prompt_closure_budget`, `prompt_closure_files`, `closure_scan_roots`, `allow_flat_rewrite`, `rule_ledger_path`, `prompt_bounce_limit`) enforced by `03_guards/redline_guard.py`.
- `rule_ledger.schema.json`: Declarative prompt-to-code rule ledger contract binding source prompt line slices, standalone stdlib validators, unit test suites, and G8 Zero-ACE `PolicyIR` digests (`ir_sha256`) enforced by `05_engines/rule_crystallizer.py` and `03_guards/_redline_g8.py`.
