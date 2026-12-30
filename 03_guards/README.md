# 03_guards — Safety Guardrails & Deterministic Verification

This directory contains the 5 pure-stdlib guardrail and verification modules that form VesperOS's deterministic defense perimeter:

1. **`redline_guard.py`** (with reference template `redline_guard_hooks.json`)
   - Enforces G1–G7 lifecycle boundaries plus a `Stop` anti-hand-off hook across **Antigravity** and **Claude Code Hooks** via `HookProtocolAdapter`.
   - Uses `shlex` tokenization and Python `ast` static inspection to block obfuscated shell commands and inline `python -c` bypasses (such as quote splitting, flag splitting, `git -C/-c push`, and `find -delete/-exec`).
   - Enforces fail-closed cryptographic verification (`ssh-ed25519` or `hmac-sha256` with nonce binding) for G6 protected-path unlock envelopes, with zero hardcoded private model defaults (`VESPER_CODEX_MODEL`).
2. **`heal_arbiter.py`**
   - Runs 4-gate constructive verification inside a disposable `git worktree`: **Gate 1 (base must fail) -> Gate 2 (patch must pass) -> Gate 3 (regression must pass) -> Gate 4 (revert must re-fail)**.
   - Auto-probes macOS Seatbelt no-network + credential-directory write-deny sandboxing by default (`--sandbox-no-net` enforces strict fail-closed denial; `--allow-network` explicitly opts out).
3. **`undo_journal.py`**
   - **`UndoJournal`**: Takes 10-minute TTL instant snapshots via macOS APFS `cp -c` (`clonefile`, with cross-volume `copy2` fallback) and performs SHA-256-verified atomic restores; `expire()` strictly removes snapshots without touching original target files.
   - **`MandateEnvelope`**: Hardcodes the 5 red-light blocklist boundaries and protected-target rules, supporting `kill_all` emergency stops and byte-exact `(action, target, content_sha256)` verification.
4. **`escalation_triage.py`**
   - Implements the G7 human-attention firewall: intercepts routine self-healing escalations from worker agents, routes them to coordinator handling, and logs sanitized JSONL audit trails while passing genuine tagged red-light escalations.
5. **`privacy_lint.py`**
   - Day-0 zero-privacy scan gate blocking personal absolute path patterns (`/Users/<name>/`, `/Volumes/<vol>/`, `/home/<name>/`, `C:\Users\<name>\`), common API key/token/private-key headers, and optional external plaintext (`--blocklist-file`) or SHA-256 (`--blocklist-sha256`) blocklists.
