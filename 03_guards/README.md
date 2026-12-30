# 03_guards — Safety Guardrails & Deterministic Verification

This directory contains the 5 pure-stdlib guardrail and verification modules that form VesperOS's deterministic defense perimeter:

1. **`redline_guard.py`** (with lazy sibling modules `_redline_ast.py`, `_redline_crypto.py`, and reference template `redline_guard_hooks.json`)
   - Enforces G1–G7 lifecycle boundaries plus a `Stop` anti-hand-off hook across **Antigravity** and **Claude Code Hooks** via `HookProtocolAdapter`.
   - Uses a slim top-level entry point (`json`, `os`, `re`, `sys`), lazy per-gate regex compilation, and `-B -S` invocation to keep cold-start latency under 20 ms for common file reads and `git status` checks.
   - **`_redline_ast.py`** (loaded on demand for complex shell, heredoc, here-string, pipe, or Python commands): Performs `shlex` semantic tokenization, Python `ast` static inspection, and heredoc (`<<`/`<<-`), here-string (`<<<`), input redirection (`<`), and pipeline (`|`) analysis—blocking secret reads, remote/decoded pipes (`curl | sh`, `base64 -d | bash`), and unverified interpreter pipes in unattended mode without false positives on benign commands.
   - **`_redline_crypto.py`** (loaded on demand for G6 unlocks or `sign-envelope`): Enforces fail-closed cryptographic verification (`ssh-ed25519` via host `ssh-keygen` on macOS/Linux, or `hmac-sha256` with nonce binding) for G6 protected-path unlock envelopes, with zero hardcoded private model defaults (`VESPER_CODEX_MODEL`).
2. **`heal_arbiter.py`**
   - Runs 4-gate constructive verification inside a disposable `git worktree`: **Gate 1 (base must fail) -> Gate 2 (patch must pass) -> Gate 3 (regression must pass) -> Gate 4 (revert must re-fail)**.
   - Auto-probes macOS Seatbelt no-network + credential-directory write-deny sandboxing by default (`--sandbox-no-net` enforces strict fail-closed denial; `--allow-network` explicitly opts out).
3. **`undo_journal.py`**
   - **`UndoJournal`**: Takes 10-minute TTL instant snapshots via macOS APFS `cp -c` (`clonefile`, with cross-volume `copy2` fallback) and performs SHA-256-verified atomic restores; `expire()` strictly removes snapshots without touching original target files. Includes an in-place **30-day same-volume tombstone mode** (`tombstone_remove`, `tombstone_restore`, `tombstone_list`, `tombstone_prune`) with 6 hard safety locks: default-deny `ephemeral_roots` allowlist, sovereign data guard (`.vesper-keep`, DB/ledger/secret extensions, raw-data paths), same-volume `st_dev` enforcement, symlink/traversal refusal, write-ahead `fsync` ledger before atomic `os.replace`, and restore collision protection.
   - **`MandateEnvelope`**: Hardcodes the 5 red-light blocklist boundaries and protected-target rules, supporting `kill_all` emergency stops and byte-exact `(action, target, content_sha256)` verification.
4. **`escalation_triage.py`**
   - Implements the G7 human-attention firewall: intercepts routine self-healing escalations from worker agents, routes them to coordinator handling, and logs sanitized JSONL audit trails while passing genuine tagged red-light escalations.
5. **`evolution_guard.py`**
   - Offline deterministic self-evolution guard with 4 hard brakes: host-injected heterogeneous multi-vendor receipt gate, frozen hot-path lock with single-use signed unlock envelopes and SQLite WAL nonce consumption, canonical-target SQLite anti-loop circuit breaker (opens at `>= 2` consecutive failures), and 1-card 3-line morning digest generator (default `HOLD / NO-AUTO-MERGE`).
6. **`privacy_lint.py`**
   - Day-0 zero-privacy scan gate blocking personal absolute path patterns (`/Users/<name>/`, `/Volumes/<vol>/`, `/home/<name>/`, `C:\Users\<name>\`), common API key/token/private-key headers, and optional external plaintext (`--blocklist-file`) or SHA-256 (`--blocklist-sha256`) blocklists.
