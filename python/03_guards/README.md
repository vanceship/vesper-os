# 03_guards -- Safety Guardrails & Deterministic Verification

This directory contains the 11 pure-stdlib guardrail, lifecycle, lint, and verification modules (plus 7 lazy `_redline_*.py` sub-analyzers and `redline_guard_hooks.json`) that form VesperOS's deterministic defense perimeter:

1. **`redline_guard.py`** (with lazy sibling modules `_redline_ast.py`, `_redline_crypto.py`, `_redline_g3.py`, `_redline_g8.py`, `_redline_policy.py`, `_redline_prompt_budget.py`, `_redline_write_targets.py`, and reference template `redline_guard_hooks.json`)
   - Enforces G1-G8 lifecycle boundaries plus a `Stop` anti-hand-off hook across **Antigravity**, **Claude Code Hooks**, and the **client-neutral JSON protocol (`--protocol generic`)** via `HookProtocolAdapter` (see `docs/HOOK_PROTOCOL.md` and `python/01_contracts/hook_protocol.schema.json`).
   - Supports an optional additive **custom protected paths and prompt-budget policy layer** (`_redline_policy.py`, `python/01_contracts/protected_paths.schema.json`) discovered from `VESPER_PROTECTED_PATHS_FILE`, payload `protectedPathsFile` / `protected_paths_file`, or `<cwd>/.vesper/protected_paths.json` with self-protection, fail-closed validation, and zero fast-path overhead when unset.
   - Uses a slim top-level entry point (`json`, `os`, `re`, `sys`), lazy per-gate module loading, and `-B -S` invocation to keep benign read-only cold-start medians at `<= 19.0 ms`.
   - **`_redline_ast.py`**: Performs `shlex` semantic tokenization, Python `ast` static inspection, and heredoc (`<<`/`<<-`), here-string (`<<<`), input redirection (`<`), and pipeline (`|`) analysis.
   - **`_redline_crypto.py`**: Enforces fail-closed cryptographic verification (`ssh-ed25519` via host `ssh-keygen` on macOS/Linux, or `hmac-sha256` with nonce binding) for G6 protected-path, guarded-script, prompt-retirement, and rule-promotion unlock envelopes.
   - **`_redline_g3.py`** & **`_redline_write_targets.py`**: Restricts interactive `rm -r` `ask` confirmations strictly to verified non-symlink scratch subdirectories, parses write targets across 13 write utilities (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`) with Zip-Slip archive checks, and enforces the inline `defense_manifest.json` SHA-256 drift gate (`[G6:DEFENSE_DRIFT]`).
   - **`_redline_prompt_budget.py`**: Enforces per-file and transitive SHA-256-deduplicated prompt-closure byte ceilings, rule conservation against `rule_ledger.json` (`[G5:RULE_EVAPORATION_BLOCKED]`), and workspace-isolated XDG bounce circuit breaking (`COOLDOWN_DEFER`).
   - **`_redline_g8.py`**: Evaluates `status == "verified"` declarative G8 Zero-ACE `PolicyIR` rules directly without importing or executing `validators/*.py` (`[G8:CRYSTALLIZED_RULE_VIOLATION]`, `[G8:INTEGRITY_DRIFT]`).
2. **`activation_manager.py`**
   - Implements transactional `vesper activate`, `vesper deactivate`, `vesper doctor` (`--require-active`, plus honest per-host `takeover_scope` probing and canonical dual-install `render_hybrid_cli_router`), and one-shot `vesper audit` (exit codes `0`, `10`..`13`, `2`), managing idempotent shell profile sentinels, `defense_manifest.json`, and `activation.pointer.json` custom `--state-file` propagation.
3. **`shim_generator.py`**
   - Generates fail-closed `0755` POSIX `/bin/sh` wrapper shims (`vesper install-shims` and `--preset recommended` 13-command write shims) that route PATH-resolved commands through `redline_guard.py -B -S --protocol generic`.
4. **`hardening_manager.py`**
   - Implements WAL-journaled reversible static defense file hardening (`vesper harden --level standard|immutable` and `vesper unharden [--recover]`), auto-probing macOS `chflags uchg` / Linux `chattr +i` with honest `L1_CHMOD_ONLY` fallback and `(st_dev, st_ino)` identity verification.
5. **`heal_arbiter.py`**
   - Runs 4-gate constructive verification inside a disposable `git worktree`: **Gate 1 (base must fail) -> Gate 2 (patch must pass) -> Gate 3 (regression must pass) -> Gate 4 (revert must re-fail)**.
   - Auto-probes platform-native no-network + credential-directory write-deny sandboxing (`MacOsSandboxExecRunner` on macOS, `BubblewrapSandboxRunner` on Linux) by default (`--sandbox-fallback auto|fail-closed|allow-unsafe`, failing closed automatically in unattended mode when live sandbox probing fails).
6. **`undo_journal.py`**
   - **`UndoJournal`**: Takes 10-minute TTL instant snapshots via macOS APFS `cp -c` (`clonefile`, with cross-volume `copy2` fallback) and performs SHA-256-verified atomic restores, plus a **30-day same-volume tombstone mode** (`tombstone_remove`, `tombstone_restore`, `tombstone_list`, `tombstone_prune`) with 6 hard safety locks.
   - **`MandateEnvelope`**: Hardcodes the 5 red-light blocklist boundaries and protected-target rules, supporting `kill_all` emergency stops and byte-exact `(action, target, content_sha256)` verification.
7. **`escalation_triage.py`**
   - Implements the G7 human-attention firewall: intercepts routine self-healing escalations from worker agents, routes them to coordinator handling, and logs sanitized JSONL audit trails while passing genuine tagged red-light escalations.
8. **`evolution_guard.py`**
   - Offline deterministic self-evolution guard with 4 hard brakes: heterogeneous multi-vendor receipt gate, frozen hot-path lock with single-use signed unlock envelopes and SQLite WAL nonce consumption, canonical-target SQLite anti-loop circuit breaker (opens at `>= 2` consecutive failures), and 1-card 3-line morning digest generator (default `HOLD / NO-AUTO-MERGE`).
9. **`privacy_lint.py`**
   - Day-0 zero-privacy scan gate blocking personal absolute path patterns (`/Users/<name>/`, `/Volumes/<vol>/`, `/home/<name>/`, `C:\Users\<name>\`), common API key/token/private-key headers, and optional external plaintext (`--blocklist-file`) or SHA-256 (`--blocklist-sha256`) blocklists.
10. **`doc_parity_lint.py`**
    - Mechanical CI/repository parity gate verifying active version equality across all 7 Python/Cargo sources and docs, live relative links and backtick repo paths, dynamic `conformance/*.json` vector counts and `_vesper_build.py` wheel `scanned_files` counts, 12-command EN/ZH CLI symmetry, `Layer 2.5` positioning, `docs/diagram_manifest.json` architecture PNG version/dimension/SHA-256 locks, and zero stale M0 disclaimers.
11. **`fast_verify.py`**
    - Pure-stdlib multi-core tiered verification runner (`--tier 0|1|2`, `--workers N`, `--no-rust`, `--json`): sub-5s Tier 0 static/doc gates, isolated-`TMPDIR` parallel unit test pool with uncontended serial timing tail + one-shot offline Cargo pre-build & `cargo clean` in Tier 1, and dual-Python (`3.12` + `3.9`) + cold `--no-index` `61`-file wheel smoke test in Tier 2.
