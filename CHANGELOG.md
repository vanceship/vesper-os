# Changelog

All notable changes to **VesperOS** are documented in this file using slow-cadence `0.0.x` pre-1.0 SemVer (`0.0.1` through `0.0.10`).

## [0.0.10] - 2026-12-31

### Added & Improved
- **Zero-Network Rust Single-Binary Cargo Workspace (`Cargo.toml`, `deny.toml`, `crates/`)**:
  - Scaffolded a 5-crate offline Cargo workspace at `0.0.10` (`vesper-core`, `vesper-guard`, `vesper-ctx`, `vesper-hud`, `vesper`) with strict `cargo-deny` bans against outbound network/TLS client crates (`reqwest`, `ureq`, `hyper`, `tokio`, `axum`, `curl`, `attohttpc`, `isahc`, `rustls`, `openssl`, `openssl-sys`) and zero banned crates in resolved Cargo metadata.
  - Implemented `O_NOFOLLOW` symlink-refusing atomic `0600` file primitives, SHA-256 Content-Addressed Storage (`blobs/sha256/<prefix>/<digest>`), bundled SQLite WAL state with dual `porter` + `trigram` FTS5 virtual tables, append-only `events.jsonl` cursor streaming, 3x4 ratchet cell evaluation, and cache-honest `NetSavedBreakdown` accounting (`1.0x` uncached + `0.10x` cache-read discount minus recall and 60s retry penalty).
  - Implemented multi-protocol (`ClaudeCode`, `Codex`, `Cursor`, `Antigravity`, `Generic`) `PreToolUse` and `Stop` hook serialization enforcing the **Zero-Command-Mangling Invariant** on `Allow`/`Neutral` verdicts inside `std::panic::catch_unwind`, with a `<= 2.5 ms` cold-start target for `vesper hook claude` and a `~2.36 ms` median on the build host.
  - Implemented lossless gap-marked output skeletonization (`[...elided L{start}-L{end} ({count} lines) | ref: {id}...]`) with 4 unconditional passthrough locks (`VESPER_PASSTHROUGH=1`, interactive TTY, `--json`/`--porcelain`, binary NUL) plus lazy `ratatui`/`crossterm` TUI rendering on `vesper top`.
- **Cross-Language Black-Box Conformance Oracle (`conformance/`)**:
  - Exported 5 pure-ASCII black-box JSON vector suites (`153` vectors total across `hook_guard_vectors.json`, `pager_exec_vectors.json`, `policy_ir_vectors.json`, `cockpit_http_vectors.json`, and `ablate_scoring_vectors.json`) plus `conformance/run_oracle.py` (runs 153 Python oracle vectors; `--rust-bin` checks Rust hook decisions against the Python oracle and reports remaining parity differences).
- **Lean Core Wheel & Experimental Lab Archive (`contrib/labs/`)**:
  - Archived 10 early experimental brain-building prototype modules (`9,261` LOC) and their 50 unit tests cleanly into `contrib/labs/`, keeping `07_context/*.py` intact at `1,476` LOC and trimming packaged Python wheel `scanned_files` from `69` to `59`.
- **Thin Lazy Router, Output Pager, Poteto Self-Evolution, Council & 5-Lock Cockpit**:
  - Split `vesper.py` into a `<= 280` LOC PEP 562 lazy CLI router with 2-drill `vesper up`/`down` onboarding and `<state_dir>/ledger.jsonl` spine (`02_kernel/ledger_spine.py`).
  - Added process-boundary output paging (`vesper exec` / `vesper page`), consecutive-failure retry circuit breaker (exit `125`), and reversible `vesper slim skills|rules` (`02_kernel/output_pager.py`).
  - Added Poteto self-evolution trio (`vesper evolve ruminate|ablate|principles|init` in `08_evolve/poteto_loop.py`) and zero-key anti-recursion multi-model CLI council (`vesper council models|ask|review` in `08_evolve/model_council.py`).
  - Added `127.0.0.1` 5-lock read-only local cockpit (`04_cockpit/cockpit_server.py`, `vesper ui` & `0600` `--export-html`) with thread-safe module loading, `409` tampered-page withholding, and 64 KB boundary-straddling secret redaction.
  - Aligned full-repository version parity to `0.0.10` across Python, PEP 517/660 wheel metadata, `vesper doctor --json`, `vesper ui`, Cargo workspace, and regression tests.

## [0.0.9] - 2026-12-31

### Added & Improved
- **Context X-Ray (`07_context/context_xray.py`, `vesper xray`)**:
  - Added a 100% Python 3.9+ stdlib, strictly offline (zero network stdlib imports, AST-verified), zero-write Context X-Ray receipt separating three ledgers honestly: `disk_static` (exact startup rule/memory disk bytes, symlink-deduplicated `SKILL.md` descriptions, key-only MCP server counts, duplicates, KV-cache breakers, and unresolved pointers), `session_telemetry` (optional local Claude Code / Codex JSONL usage counters without storing chat prose), and `recoverable_preview` (0-100 bloat score/grade and standalone dark-theme `--svg` card export).
- **100% Lossless Memory Slimmer & Atomic Undo (`07_context/memory_slimmer.py`, `vesper slim`)**:
  - Added plan-first (`--plan` default) structural parser offloading non-pinned `MEMORY.md` items into `memory/offloaded_*.md` with pre/post SHA-256 byte-conservation verification, `0700`/`0600` multi-file transaction journals (`vesper slim status`), and conflict-safe `vesper slim undo [--tx ID | --latest]`.

## [0.0.8] - 2026-12-30

### Added & Fixed
- **G8 Zero-ACE Declarative IR Runtime, Explicit Promotion & Sourceless Apply (`03_guards/_redline_g8.py`)**:
  - `vesper rules compile` and `apply` emit canonical pure-data JSON IR and deterministic `ir_sha256`. Runtime hooks evaluate only `status == "verified"` declarative IR directly without importing or executing `validators/*.py` (Zero-ACE), failing closed with `[G8:INTEGRITY_DRIFT]` on mutating operations while keeping read-only shell commands unbricked.
- **13-Command Write Shim Preset & Inline Per-Invocation SHA Drift Gate (`03_guards/_redline_write_targets.py`)**:
  - Added `--preset recommended` wrapping 13 write commands (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`) with lazy `tarfile`/`zipfile` Zip-Slip inspection and XDG `0600` `defense_manifest.json` drift checks (`[G6:DEFENSE_DRIFT]`, exit `126`).
- **Reversible `vesper harden`/`unharden`, One-Shot `vesper audit` & Formatting-Free Chinese Clause Lexicon**:
  - Added WAL-journaled reversible `03_guards/hardening_manager.py` (`uchg` / `chattr +i` with `chmod a-w` fallback), zero-daemon `vesper audit` (exit codes `0`, `10`..`13`, `2`), and pure-ASCII `05_engines/_rule_lexicon.py` Chinese triple-gate filesystem prohibition parser.

## [0.0.7] - 2026-12-30

### Added & Fixed
- **3x4 Prompt-Budget Ratchet Truth Table & Workspace-Isolated XDG Bounce State**:
  - Added `RatchetVerdict` enum and `allow_flat_rewrite` (`O == B` only; never `O > B`) in `03_guards/_redline_prompt_budget.py`, moved default bounce state to `${XDG_STATE_HOME:-~/.local/state}/vesper/bounce/`, added cached `O(1)` forward-reference closure indexing, preserved `<= 19.0 ms` read-only cold starts under global policies, and added `activation.pointer.json` end-to-end `--state-file` propagation.

## [0.0.6] - 2026-12-30

### Added
- **Policy Pre-Validation, Transactional Activation, G3 Scratch Tiering & Multilingual Rules**:
  - Added `vesper policy validate`, transactional `03_guards/activation_manager.py` (`vesper activate`/`deactivate` with LIFO rollback and profile sentinels), lazy `03_guards/_redline_g3.py` restricting interactive `rm -r` `ask` confirmations strictly to verified non-symlink scratch subdirectories, and `vesper rules init-spec` / `vesper rules apply`.

## [0.0.5] - 2026-12-30

### Added
- **Prompt-Budget Closure Gate, Rule Conservation Lock & AST Mutation Tester**:
  - Added transitive SHA-256-deduplicated prompt-closure byte ceilings, `[G5:RULE_EVAPORATION_BLOCKED]` conservation checks against `rule_ledger.json`, `"retire_prompt_rule"` signed G6 grants, 6-kind declarative rule compilation (`05_engines/rule_crystallizer.py`), and pure-stdlib AST mutation testing (`05_engines/mutation_tester.py`, `>= 80%` kill threshold).

## [0.0.4] - 2026-12-30

### Added
- **Anti-Test-Tampering Gate, Guarded Scripts, Command Shims & Rule Ledger**:
  - Added `immutable_paths` enforcement in `03_guards/heal_arbiter.py` (`PATCH_TOUCHES_IMMUTABLE`), `guarded_script_patterns` + `run_guarded_script` G6 envelopes, `03_guards/shim_generator.py` (`vesper install-shims`), and deterministic LF-normalized line-slice drift verification (`vesper rules {verify,gate,hash-slice}`).

## [0.0.3] - 2026-12-30

### Added
- **Client-Neutral Hook Protocol, Linux Container Support & Custom Protected Paths**:
  - Added `--protocol generic` (`01_contracts/hook_protocol.schema.json` and `docs/HOOK_PROTOCOL.md`), `BubblewrapSandboxRunner` + cgroup v1/v2 memory helpers in `02_kernel/adapters.py`, and additive `.vesper/protected_paths.json` G6 policy discovery with automatic self-protection.

## [0.0.2] - 2026-12-30

### Added & Fixed
- **Evolution Guard & 30-Day Same-Volume Tombstones**:
  - Added `03_guards/evolution_guard.py` (heterogeneous council receipt checks, frozen hot-path locks with single-use signed envelopes, and anti-loop circuit breaker) and 30-day same-volume tombstone mode in `03_guards/undo_journal.py`, plus early experimental JIT/arena prototypes (subsequently archived to `contrib/labs/` in `0.0.10`).

## [0.0.1] - 2026-12-30

### Added & Fixed
- **Initial Guardrail, Cryptographic Unlock & Zero-Dependency Stdlib Packaging Baseline**:
  - Shipped lazy-split `03_guards/redline_guard.py` (`_redline_ast.py`, `_redline_crypto.py`) achieving `< 19.0 ms` `-B -S` cold starts, static heredoc/here-string/pipe inspection, offline `ssh-ed25519` & `hmac-sha256` G6 unlock envelopes (`vesper sign-envelope`), `claude-code` & `antigravity` hook installers, zero-dependency PEP 517 + PEP 660 stdlib wheel backend (`pyproject.toml`, `_vesper_build.py`), `MacOsSandboxExecRunner`, and GitHub Actions Ubuntu/macOS CI workflows.
