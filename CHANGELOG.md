# Changelog

All notable changes to **VesperOS** are documented in this file using slow-cadence `0.0.x` pre-1.0 SemVer (`0.0.1` through `0.0.19`).

## [0.0.19] - 2027-01-02

### Added & Fixed
- **Headless Cloud-Sandbox Guard Decoupling & 13-Command Shim Topology (`crates/vesper/src/main.rs`, `crates/vesper-ctx/src/lib.rs`, `crates/vesper/src/shims_cmd.rs`, `crates/vesper/src/lifecycle_cmd.rs`)**:
  - Decoupled outbound `G1`--`G8` security enforcement from `VESPER_AGENT_MODE` output folding so `vesper exec` and POSIX command shims always enforce policy guards in clean `env -i` headless containers and CI runners while leaving stdout/stderr folding strictly opt-in.
  - Added pure-Rust `vesper activate --shims` (`--bin-dir`, `--policy`, `--preset`, `--rule-ledger`, `--no-profile`) and `vesper shims` (`install`, `status`, `uninstall`, `exec`) covering all 13 write commands (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`) with PATH-safe non-recursive OS binary resolution.
- **Linear `O(N)` Lookaround Lowering, `vesper rules verify [--fix]` & Full Pure-Rust Rule Lifecycle (`crates/vesper-guard/src/lookaround.rs`, `crates/vesper-guard/src/gates.rs`, `crates/vesper-guard/src/lib.rs`, `crates/vesper/src/rules_cmd.rs`)**:
  - Added deterministic linear-time lookaround lowering (`patterns` + `except_patterns`) and domain-scoped `[G8:RULE_COMPILE_ERROR]` fail-closed enforcement so malformed command regexes deny shell execution with recovery hints without locking out non-command file operations or recovery commands.
  - Added `vesper rules verify [--fix]` plus pure-Rust `vesper rules` `compile`, `apply`, `gate`, `promote`, `demote`, and `show` subcommands with seamless `v0.0.12` rule ledger compatibility (`crates/vesper/tests/field6_guard_rules_test.rs`).
- **Pure-Rust Defense Integrity (`vesper audit`, `vesper harden`), Migration Docs & `v0.0.19` Retina Blueprints (`crates/vesper/src/defense_cmd.rs`, `docs/CLOUD_SANDBOX_SHIM_MIGRATION.md`, `docs/CLOUD_SANDBOX_SHIM_MIGRATION.zh-CN.md`, `docs/diagram_manifest.json`)**:
  - Added `vesper audit` (`HEALTHY` / `DRIFTED` byte-level shim, policy, and ledger verification surfaced in `vesper doctor --json`) and `vesper harden` with honest `L1` POSIX `0444`/`0555` fallback inside unprivileged containers (`crates/vesper/tests/field6_shims_defense_test.rs`), published bilingual cloud-sandbox & migration guides, and re-rendered all 4 localized `v0.0.19` Retina Layer 2.5 architecture PNGs offline.

## [0.0.18] - 2027-01-02

### Added, Unified & Retired
- **100% Pure-Rust Single-Engine Unification & Duplicate Python Runtime Retirement (`Cargo.toml`, `deny.toml`, `crates/vesper/`, `crates/vesper-core/`, `crates/vesper-guard/`, `crates/vesper-ctx/`, `crates/vesper-hud/`)**:
  - Retired the duplicate `python/` product runtime, `contrib/` prototype scripts, `.whl` build backend, and hybrid shell/Python CLI delegation routers, unifying VesperOS onto one zero-network standalone Rust executable (`engine.topology = "single-binary"` in `vesper doctor --json`, zero Python runtime required, zero banned network crates under `deny.toml`).
  - Added persistent G5 2-bounce prompt-budget circuit breaking (`prompt_bounce_limit`, `prompt_bounce_state_path`, `[G5:PROMPT_BOUNCE_BREAKER]`) in `crates/vesper-guard/src/gates.rs` and pure-Rust conformance endpoints in `crates/vesper/src/conformance_ext.rs` so all `189/189` strict black-box conformance vectors (`68` `hook_guard`, `30` `pager_exec`, `32` `policy_ir`, `17` `cockpit_http`, `14` `ablate_scoring`, `12` `vtx`, `16` `lifecycle`) execute directly against the compiled `vesper` binary.
- **4-Group / 6-Command Porcelain CLI Convergence & `--help-all` Compatibility (`crates/vesper/src/main.rs`)**:
  - Converged `vesper --help` (and bare `vesper`) onto the 6 daily porcelain commands organized into 4 product pillars (**Lifecycle**: `activate`, `deactivate`, `uninstall`; **Health & Coverage**: `doctor`; **Layer 2.5 Transactions & Recall**: `tx` `run|read|undo|status`; **Mechanical Rules Receipt**: `rules` `list|scan|report`), while preserving 100% backward compatibility for hidden host-hook and plumbing commands (`hook`, `exec`/`run`, `page`, `search`, `rewind`, `up`, `card`/`gain`, `top`, `disable`) documented under `vesper --help-all`.
- **Streamlined Pure-Rust CI, `FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION` Gate & `v0.0.18` Retina Blueprints (`scripts/`, `.github/workflows/`, `docs/architecture-*.png`, `docs/diagram_manifest.json`)**:
  - Relocated pure-stdlib repository verification and diagram tools into `scripts/` (`privacy_lint.py`, `doc_parity_lint.py` with mechanical `FORBIDDEN_PYTHON_RUNTIME_REINTRODUCTION` enforcement, `fast_verify.py`, and zero-network `render_visual_png.py`), streamlined `.github/workflows/{ci,macos-ci,release}.yml` to drop multi-Python wheel matrices, and re-rendered all 4 localized English and Simplified Chinese `v0.0.18` Retina Layer 2.5 architecture PNGs offline.

## [0.0.17] - 2027-01-02

### Added & Improved
- **Pure-Rust Single-Binary Completeness & Non-Destructive Host Lifecycle (`crates/vesper/src/rules_cmd.rs`, `crates/vesper/src/lifecycle_cmd.rs`, `crates/vesper/src/main.rs`, `python/05_engines/rule_receipt.py`, `python/03_guards/activation_manager.py`, `python/02_kernel/_cli_handlers.py`)**:
  - Ported `vesper rules` (`[--workspace <dir>] [--file <path>...] [--workspace-only] [--all] [--diff] [--svg <path>] [--json]`) directly into the standalone Rust binary so visitors running the single precompiled `vesper` executable (`T2` Rust-only topology, zero Python installed) render the full `38`-lock Mechanical Displacement Receipt (`28` outbound + `10` return/cockpit locks; `0` repo-dev CI lints) and 3-bucket local prose audit (`COVERED_BY_BUILTIN`, `CODIFIABLE_TO_G8`, `KEEP_AS_PROSE`) with full negation and exception protection.
  - Added symmetric first-class host lifecycle commands across Rust, Python, and hybrid POSIX routers (`render_hybrid_cli_router`) while keeping `python/07_context/*` (`1,476` LOC) and `python/03_guards/redline_guard.py` 100% byte-identical and preserving `<= 2.5 ms` `vesper hook claude` cold-start median latency:
    - `vesper activate [--host claude|cursor|all] [--home <dir>] [--bin-path <path>] [--dry-run] [--json]`: fails closed (`exit 2`) on symlinked target configs or parent directories, writes timestamped `0600` backups under `<state_dir>/backups/host_configs/` before modifying existing files, performs additive non-destructive JSON merges preserving 100% of user `mcpServers`, `permissions`, `env`, and third-party hooks (`0600` atomic write), and runs idempotently without duplicating entries.
    - `vesper deactivate` (alias `disable`) `[--host claude|cursor|all] [--home <dir>] [--dry-run] [--json]`: removes only VesperOS hook entries while preserving user keys and third-party hooks (`0600`), exiting `0` idempotently when already clean or absent.
    - `vesper uninstall [--home <dir>] [--bin-dir <dir>] [--purge-data] [--dry-run] [--json]`: executes `deactivate --host all` first so Claude Code and Cursor never break with `command not found: vesper`, removes VesperOS binaries without following symlinks outside `<home>`, and preserves `<state_dir>` (`<home>/.vesper`) user audit logs, CAS blobs, and VTX undo history by default (`state_data_preserved: true`), deleting `<state_dir>` only on explicit `--purge-data`.
- **Deterministic Release Packager, SHA-256 Verifying POSIX Installer & GitHub Release Pipeline (`scripts/package_release.py`, `scripts/install.sh`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`, `.github/workflows/macos-ci.yml`)**:
  - Added `scripts/package_release.py` (pure Python 3.9+ stdlib, zero network imports) producing bit-for-bit reproducible `vesper-v0.0.17-<target>.tar.gz` archives (`mtime=0`, `uid=0`, `gid=0`), `install.sh` (`0755`), and sorted `SHA256SUMS.txt`.
  - Added `scripts/install.sh` (`#!/bin/sh`, `set -eu`, 100% POSIX) enforcing mandatory fail-closed SHA-256 verification before extracting any tarball (`[VESPER_INSTALL_ERR] SHA-256 verification failed`, `exit 1` with zero mutations on mismatch), same-directory atomic upgrade swaps preserving `$HOME/.vesper`, and `--activate`, `--deactivate`, and `--uninstall [--purge-data]` delegation.
  - Added `.github/workflows/release.yml` (matrix build + clean-HOME air-gapped single-binary lifecycle verification on `macos-latest` `aarch64-apple-darwin` and `ubuntu-24.04` `x86_64-unknown-linux-gnu` + unified `SHA256SUMS.txt` + `gh release upload --clobber`) and wired `tests/test_single_binary_lifecycle.py` into both `ci.yml` and `macos-ci.yml`.
- **Single Beginner Path Homepage, `181/181` Conformance Suite & `v0.0.17` Retina Blueprints (`README.md`, `README.zh-CN.md`, `docs/INSTALL_AND_LIFECYCLE.md`, `conformance/lifecycle_vectors.json`, `python/03_guards/doc_parity_lint.py`, `docs/architecture-*.png`, `docs/diagram_manifest.json`)**:
  - Restructured `README.md` and `README.zh-CN.md` around a single verified binary quickstart (60-second checksum-verified install -> 30-second `/tmp/vesper-try` `19+1` MVCC undo walkthrough -> non-destructive `activate` / `deactivate` / `uninstall`, with developer `uv` and offline `cargo` source workflows organized in a dedicated bottom reference and `docs/INSTALL_AND_LIFECYCLE.md`).
  - Expanded `python/03_guards/doc_parity_lint.py` to mechanically lint `scripts/install.sh`, `.github/workflows/release.yml`, and `docs/INSTALL_AND_LIFECYCLE.md` version strings (`0.0.17`), added `8` cross-engine `lifecycle` conformance vectors (`181/181` total), and re-rendered all 4 localized English and Simplified Chinese `v0.0.17` Retina Layer 2.5 diagrams offline.

## [0.0.16] - 2027-01-01

### Added & Improved
- **Layer 2.5 `VTX` Speculative Capability Transactions (`crates/vesper/src/vtx/`, `crates/vesper/src/main.rs`, `python/02_kernel/vtx_portable.py`, `python/02_kernel/_cli_handlers.py`, `python/03_guards/activation_manager.py`)**:
  - Added the `vesper tx` (`run | undo | read | status`) command family across Rust, Python, and dual-install POSIX routers (`T1`--`T4`) while keeping `python/07_context/*` (`1,476` LOC) and `python/03_guards/redline_guard.py` 100% byte-identical and preserving `<= 2.5 ms` `vesper hook claude|cursor` fast-path latency (`68/68` strict `hook_guard` parity).
  - **Ephemeral Kernel Capability Envelope & Cross-OS Honesty (`Cap`)**: On macOS Rust (`cap_backend = "macos_seatbelt"`), runs child commands under an ephemeral `0600` XNU Seatbelt profile under `<state_dir>/vtx/runtime/sbpl/<tx_id>.sb` (unlinked immediately on exit; `0` dotfiles in `<workspace>`) blocking `.env` secret reads (`file-read-data` denied while keeping `file-read-metadata` `stat`/`lstat` open for `git status` and `os.scandir`), `.git/hooks` / `.git/config*` / `~/.local/bin` / `LaunchAgents` persistence writes, non-loopback network outbound, and `localhost:9233` host Chrome CDP port access while allowing local `socketpair` IPC and ephemeral loopback test ports, translating denials into `[VTX_CAUSAL_DENY]`. On Linux and pure-Python wheel installs (`cap_backend = "portable_tx_gate"`, surfaced in `vesper doctor --json` via `vtx_capability_backend`), runs portable CoW staging and post-execution persistence/blast-radius revert without faking kernel enforcement.
  - **`L0` Zero Disk Staging & `L1` CoW Undo Ring (`Delta`)**: `--tier L0` executes read-only checks with `0` disk pre-snapshots (`0 B` undo staging). Seatbelt blocks workspace writes and the portable gate retains managed pre-images in memory for rollback. `--tier L1` stages managed non-ignored files (`git ls-files -z --cached --others --exclude-standard`, skipping `.gitignore`d directories such as `node_modules/` and secret vault files) via macOS APFS `clonefile(2)` (`CLONE_NOFOLLOW`) or portable `0600` hardlink/copy fallback, auto-reverts mass deletes exceeding `--max-deletes` (`exit 70`, `ABORTED_BLAST_RADIUS`), and prunes untouched pre-images on commit to `O(|Delta|)` changed files (`DAR = 1.0x`, `32`-tx / `64 MiB` FIFO cap).
  - **`19+1` MVCC Partial-Undo Honesty, `--dry-run`, Conflict Diff Disclosure, `--verify-cmd` Gate & Lineage (`MVCC / Lineage`)**: `vesper tx undo <tx_id>` verifies on-disk SHA-256 against `post_sha256` per file so uncontended agent changes revert byte-exact while post-transaction human or sibling edits remain 100% untouched (`MVCC_CONFLICT_PROTECTED`), reporting `"UNDONE"` only on `0` conflicts and `"UNDONE_PARTIAL_MVCC"` (`review_required: true`) whenever any conflict is preserved, archiving conflict baselines under `<state_dir>/vtx/conflicts/<tx_id>/` with bounded unified `diff_summary` disclosure, supporting zero-write `--dry-run` previews, enforcing `--verify-cmd <cmd>` (`exit 76` on check failure, setting `deliverable_ready: true` strictly when `conflict_count == 0` and `verification_status == "passed"`), and transitively invalidating downstream `--depends-on` transactions (`exit 75`, `INVALIDATED_STALE_LINEAGE`).
  - **Unified CAS `O(1)`-Memory Causal Anchor Folder (`CausalEvidence`)**: Streams `stdout+stderr` (`exit 0` and non-zero) into unified SHA-256 CAS (`<state_dir>/blobs/sha256/<2hex>/<64hex>` + `state.sqlite` / CAS index so both `vesper tx read <tx_id> --verify` and `vesper page <blob_sha256> --verify` work seamlessly), passing short outputs through unchanged and folding oversized logs into a `<= 2.4 KB` 4-slot receipt with `[xN]` duplicate collapsing and two-priority causal queues (Tier-1 hard faults vs Tier-2 high-risk `exit 0` warnings such as `DROP COLUMN`).
- **173-Vector Conformance Contract, `VTX` Regression Suite & `v0.0.16` Retina Blueprints (`conformance/vtx_vectors.json`, `conformance/run_oracle.py`, `tests/test_vtx_transactions.py`, `docs/architecture-*.png`, `docs/diagram_manifest.json`)**:
  - Preserved all `161` existing conformance vectors untouched and added `12` cross-engine `vtx` vectors (`173/173` total), added end-to-end tests covering `19+1` partial undo, same-file mixed human+agent cross-file signature breakage caught by `--verify-cmd`, transitive `--depends-on` lineage invalidation vs parallel task survival, macOS Seatbelt indirect script/hardlink/CDP escapes, 400-file mass-delete `< 50 ms` auto-restore, and 12-worker `flock` ledger concurrency, updated packaged wheel `scanned_files` parity to `62`, and re-rendered all 4 localized English and Simplified Chinese `v0.0.16` Retina Layer 2.5 diagrams offline.

## [0.0.15] - 2027-01-01

### Added & Improved
- **Unified `--state-dir` Routing, Cross-Backend `exec`/`page --verify` Parity & Upgrade Fallback (`crates/vesper/src/main.rs`, `crates/vesper-core/src/db.rs`, `python/02_kernel/_cli_handlers.py`, `python/02_kernel/output_pager.py`, `python/03_guards/activation_manager.py`)**:
  - Unified root-level (`vesper --state-dir <dir> <cmd>` / `--state-dir=<dir>`) and subcommand-level (`vesper <cmd> --state-dir <dir>` / `--state-dir=<dir>`) state directory resolution across Rust `vesper`, Python `vesper`, and a canonical POSIX `/bin/sh` dual-install router (`render_hybrid_cli_router`), eliminating silent Rust-to-Python backend flipping and child-command flag misparsing.
  - Closed the storage split between Rust CAS (`blobs/sha256/` + `state.sqlite`) and Python page artifacts (`pages/pg-*.{log,json}` + `ledger.jsonl`) so pages folded by `exec` in either engine (`exit 0` or non-zero) are readable, sliceable (`--lines START:END` or `START-END`), searchable (`--grep`), and cryptographically verifiable (`--verify`) by `page` in both Rust and Python (including historical `v0.0.14` state directories), failing closed (`exit 1`, `[VESPER INTEGRITY ERROR]`) on tampered bytes, missing blobs, corrupt SQLite/JSON records, legacy records missing digests, or wrong state directories.
  - Added Rust-first `PATH` delegation for Python control-plane verbs (`vesper rules`, `vesper up --activate`, `vesper doctor --require-active`), explicit Rust-only diagnostics when the Python package is absent, and clean Python fallback when `VESPER_RUST_BIN` is missing or broken during an upgrade (with `VESPER_STRICT_RUST=1` opt-in fail-closed enforcement), keeping `python/07_context/*` (`1,476` LOC) and `python/03_guards/redline_guard.py` byte-identical.
- **Honest `vesper doctor` Engine, Version Skew, Policy & Takeover Scope Introspection (`crates/vesper/src/main.rs`, `python/02_kernel/_cli_handlers.py`, `python/03_guards/activation_manager.py`)**:
  - Upgraded `vesper doctor` across both Python and Rust (text and `--json` modes) to report `engine` (`entrypoint`, `topology` across `python-only` / `rust-only` / `dual`, `degraded_fallback`), `version_detail` (flagging Rust/Python `version_skew`), `policy` (constitution/redlines load status, `38` built-in locks + enforced G8 locks, read-only `resolved_state_dir`), and per-host `takeover_scope` (`claude_code`, `cursor`, `codex`, `antigravity` separating `outbound_guard` and `inbound_folding`, explicitly reporting `"unknown"` wherever a host's internal inbound tool-output replacement cannot be proven locally).
- **161-Vector Conformance Contract, 30,000-Line HTTP 429 Regression & `v0.0.15` Retina Blueprints (`conformance/pager_exec_vectors.json`, `conformance/run_oracle.py`, `tests/test_cli_contract_and_30k_demo.py`, `docs/architecture-*.png`, `docs/diagram_manifest.json`)**:
  - Preserved all `153` existing conformance vectors untouched and added `8` cross-engine `pager_exec` vectors (`30/30` suite, `161/161` total), locked the internal 30,000-line `HTTP 429 Too Many Requests` (`exit 1`, single-execution counter `== 1`, OS-entropy randomized `Retry-After` trials, and `4`-topology x `3`-flag matrix) regression suite without adding a public `vesper demo` subcommand, and re-rendered all 4 localized English and Simplified Chinese `v0.0.15` Retina Layer 2.5 diagrams offline.

## [0.0.14] - 2027-01-01

### Added & Improved
- **Standardized Repository Root & `python/` Control-Plane Layout (`python/`, `pyproject.toml`, `python/_vesper_build.py`, `python/README.md`)**:
  - Consolidated all 9 Python control-plane layer directories (`python/00_constitution` through `python/08_evolve`), the PEP 562 lazy CLI router (`python/vesper.py`), and the pure-stdlib PEP 517/660 wheel build backend (`python/_vesper_build.py`, `backend-path = ["python"]`) under a single top-level `python/` directory, reducing the repository root from `27` entries to `17` standard open-source entries while keeping `python/07_context/*` (`1,476` LOC) and `python/03_guards/redline_guard.py` 100% byte-identical and preserving the exact `61`-file `vesper_os/` wheel namespace.
- **macOS Loopback Cockpit Zero-DNS Bind & Stalled-Socket Teardown (`python/04_cockpit/cockpit_server.py`)**:
  - Overrode `CockpitHTTPServer.server_bind` to bypass `socket.getfqdn("127.0.0.1")` (eliminating `35 s` mDNS/reverse-DNS stalls on macOS CI runners) and added active client-socket tracking with bounded per-request timeouts and `SHUT_RDWR` teardown on `server_close()` so silent half-open TCP connections never block `--idle-timeout` auto-shutdown while keeping all 5 security locks intact (`<= 620` LOC).
- **Capability-Descriptive Test Suite Hygiene & Mechanical Layout Gate (`tests/`, `contrib/labs/tests/`, `python/03_guards/doc_parity_lint.py`, `python/03_guards/fast_verify.py`)**:
  - Renamed all `28` legacy version-prefixed `test_v*` test modules to capability-descriptive pure-ASCII names, updated `SERIAL_TAIL_ORDER` and `python/` incremental target mapping in `python/03_guards/fast_verify.py`, and enforced `FORBIDDEN_ROOT_LAYER_DIR`, `FORBIDDEN_ROOT_PYTHON_ENTRY`, and `LEGACY_VERSION_PREFIXED_TEST` mechanically in `python/03_guards/doc_parity_lint.py`.
- **Localized `v0.0.14` Retina Architecture Blueprints (`docs/architecture-*.png`, `docs/diagram_manifest.json`)**:
  - Bumped SemVer to `0.0.14` across all 7 Python/Cargo manifests and re-rendered all 4 localized English and Simplified Chinese Retina Layer 2.5 blueprints offline with `python/` layer paths and updated SHA-256 locks.

## [0.0.13] - 2027-01-01

### Added & Improved
- **Mechanical Displacement Receipt (`Prayers -> Breakers`: `01_contracts/builtin_mechanical_catalog.json`, `05_engines/rule_receipt.py`, `vesper rules`)**:
  - Added a pure-ASCII runtime lock catalog (`01_contracts/builtin_mechanical_catalog.json`) covering the exact `38` active runtime locks (`28` outbound and `Stop` locks across `G0`--`G8` and `STOP_QA` plus `10` return passthrough, `exit 125` retry circuit breaker, and `127.0.0.1` 5-lock read-only cockpit locks; `0` repository-only CI linters mixed into user bills).
  - Implemented `05_engines/rule_receipt.py` (`<= 220` LOC pure Python 3.9+ stdlib, zero network imports, read-only `O_NOFOLLOW` file probing) with optional ledger discovery (`resolve_optional_ledger`, defaulting cleanly to `ledger_status="absent"` with `exit 0` instead of requiring `--ledger`), a zero-LLM fail-closed 3-bucket host prose classifier (`COVERED_BY_BUILTIN`, `CODIFIABLE_TO_G8`, `KEEP_AS_PROSE`) guarded by an `Exception & Mixed-Intent Guard`, dual-ledger `utf8_bytes_div_4` accounting (`factory_capability` vs `(file, line_no)`-deduplicated `local_displacement`), a `<= 20`-line terminal ASCII receipt (`--all`, `--diff`, `--workspace-only`), and an atomic `0600` pure-ASCII `#0B0F14` dark SVG card (`760x380`, zero paths or user prose).
  - Made `vesper rules` subcommands optional (`vesper rules`, `vesper rules list`, `vesper rules report` without `--ledger`, and `vesper rules scan` without `prompt_file`) while keeping explicit `--ledger` and explicit `prompt_file` workflows 100% backwards-compatible, and added a read-only `rules_receipt` summary card to `04_cockpit/cockpit_server.py` (`<= 620` LOC).
- **Cross-Host Cursor & Claude Hook Compatibility (`crates/vesper-guard/src/lib.rs`)**:
  - Normalized Cursor camelCase hook events loaded from shared `~/.claude/settings.json` configs (`"preToolUse"` / `"pre_tool_use"`, `"beforeShellExecution"` synthesized into `Bash` G1-G8 inspection from top-level `"command"`, `"stop"`, `"beforeSubmitPrompt"` returning `{"continue": true}`, and non-mutating `"postToolUse"` / `"postToolUseFailure"` / `"beforeMCPExecution"` / `"afterAgentResponse"` lifecycle events returning neutral `{}` instead of `[G0:INVALID_HOOK_PAYLOAD]`), emitting zero-mangling `{}` on allow and dual `"permission": "deny"` + `hookSpecificOutput.permissionDecision = "deny"` fields on block while preserving `68/68` `hook_guard_vectors.json` conformance parity and `<= 2.5 ms` cold-start latency.
- **Localized `v0.0.13` Retina Blueprints & `61`-File Wheel Parity (`docs/architecture-*.png`, `docs/diagram_manifest.json`)**:
  - Bumped SemVer to `0.0.13` across all 7 Python/Cargo version sources, updated packaged wheel `scanned_files` parity to `61`, and re-rendered all 4 localized English and Simplified Chinese Retina Layer 2.5 architecture PNGs offline with updated `docs/diagram_manifest.json` SHA-256 locks.

## [0.0.12] - 2026-12-31

### Added & Improved
- **Layer 2.5 Bidirectional Chokepoint Customs Positioning & Localized Retina Architecture Blueprints (`docs/architecture-16x9.png`, `docs/architecture-3x4.png`, `docs/architecture-16x9.zh-CN.png`, `docs/architecture-3x4.zh-CN.png`, `docs/diagram_manifest.json`)**:
  - Updated English and Chinese README positioning to frame VesperOS as **Layer 2.5 — the Local Bidirectional Chokepoint Customs** between Layer 2 AI coding agent hosts and Layer 3 local OS processes, filesystems, and context windows (pairing downward `vesper-guard` outbound inspection with upward `vesper-ctx` lossless CAS/Dual-FTS5 return paging).
  - Re-rendered localized English (`docs/architecture-16x9.png`, `docs/architecture-3x4.png`) and Simplified Chinese (`docs/architecture-16x9.zh-CN.png`, `docs/architecture-3x4.zh-CN.png`) Retina blueprints (`2400x1350` and `1620x2160`) offline with zero external requests, and locked their active SemVer, pixel dimensions, SHA-256 digests, and EN/ZH README locale bindings in `docs/diagram_manifest.json` verified mechanically by `03_guards/doc_parity_lint.py`.
- **Full-Repository Mechanical Documentation & Version Parity Gate (`03_guards/doc_parity_lint.py`, `tests/test_doc_parity_gate.py`)**:
  - Added a zero-dependency, pure-ASCII Python 3.9+ stdlib parity linter enforcing identical active versions across all 7 Python and Cargo manifests, `README.md`, `README.zh-CN.md`, `docs/HOOK_PROTOCOL.md`, and top `CHANGELOG.md` release headers (`@v0.0.12` install tags, zero stale prior-release install commands).
  - Mechanically validates every relative Markdown link, backtick-referenced repository path, archived `contrib/labs/` module reference, layer `README.md` file inventory, dynamic `conformance/*.json` vector counts (`153/153`: `68` + `22` + `32` + `17` + `14`), dynamic `_vesper_build.py` wheel `scanned_files` count (`59`), 12-command EN/ZH CLI symmetry, and fenced `sh` CLI flag parsing on every test and CI run.
  - Resolved 23 documentation/manifest drift items across `README.md`, `README.zh-CN.md`, `CONTRIBUTING.md`, `docs/HOOK_PROTOCOL.md`, `01_contracts/README.md`, `03_guards/README.md`, `04_cockpit/README.md`, `06_playbooks/prompt_to_code_extraction.md`, `contrib/labs/README.md`, and `Cargo.toml`.
- **Multi-Core Tiered Verification Runner (`03_guards/fast_verify.py`, `tests/test_fast_verify_runner.py`)**:
  - Added a pure-stdlib 3-tier verification runner (`--tier 0|1|2`, `--workers N`, `--no-rust`, `--json`): `< 5 s` Tier 0 static/doc parity gate, Tier 1 multi-core parallel Python test pool with per-worker auto-cleaned `TMPDIR` isolation plus an uncontended serial tail for cold-start latency benchmarks and one-shot offline Cargo build/clean, and Tier 2 dual-Python (`3.12` + `3.9`) + cold `--no-index --no-cache-dir` `59`-file wheel verification.
  - Wired `03_guards/fast_verify.py --tier 1 --no-rust --json` and `03_guards/doc_parity_lint.py --root . --json` into `.github/workflows/ci.yml` and `.github/workflows/macos-ci.yml`, excluding repo-only linters (`doc_parity_lint.py`, `fast_verify.py`) from the end-user wheel so `vesper doctor` `scanned_files` stays locked at `59`.

## [0.0.11] - 2026-12-31

### Added & Improved
- **100% Strict Rust G1-G8 Zero-Mangling Outbound Hook (`crates/vesper-guard`)**:
  - Upgraded `vesper-guard` from the M0 envelope scaffold to the complete deterministic G1-G8 outbound and `Stop` inspection engine across `ClaudeCode`, `Codex`, `Cursor`, `Antigravity`, and `Generic` hosts, achieving **`68 / 68` (100%)** strict decision parity against the Python oracle (`conformance/run_oracle.py --rust-bin target/release/vesper --strict-rust-decisions`) while keeping 30-run cold-start medians `<= 2.5 ms`, zero command mangling on `Allow`/`Neutral`, and `std::panic::catch_unwind` fail-safety.
  - Added Unicode NFKC/casefold confusable normalization, shell heredoc/glued-redirect/ANSI-C `$'...'` decoding, wrapper unwrapping (`sh -c`, `eval`, `sudo`, `env`, `command`), inline Python static evaluation, 13 write utilities plus pure-Rust `tar`/`zip` Zip-Slip detection, G3 interactive scratch confirmation vs unattended/force denial, G7 triage firewall, and G8 Zero-ACE `PolicyIR` runtime verification (`[G8:CRYSTALLIZED_RULE_VIOLATION]` + `[G8:INTEGRITY_DRIFT]`).
- **Lossless CAS + Dual-FTS5 Return Pager & 3-Strike Retry Circuit Breaker (`crates/vesper-ctx`, `crates/vesper`)**:
  - Added `--rust-pager` differential verification to `conformance/run_oracle.py`, achieving **`22 / 22` (100%)** Rust pager/exec vector parity (`153 / 153` total across all 5 suites).
  - Stored both `exit 0` and `exit != 0` folded outputs in SHA-256 CAS (`blobs/sha256/<prefix>/<digest>`), enforcing a `<= 1400 B` diagnostic budget, 4 unconditional passthrough locks, `head`/`tail` `already_sliced` credit honesty, atomic `porter` + `trigram` FTS5 indexing, `< 2.0 ms` Reciprocal Rank Fusion (`k = 60`) `vesper search`, recall-deducted `vesper page`, and 3rd-identical-failure `exit 125` retry circuit breaking with immediate workspace-change reset.
- **7-Day Real Waste & Near-Miss `vesper up` + Cache-Honest `vesper card`/`gain` (`crates/vesper-hud`, `02_kernel/_cli_handlers.py`)**:
  - Implemented the Rust binary's `< 5 s` read-only `vesper up [--sessions-dir <dir>] [--days 7] [--json]` scanning local Claude Code and Codex JSONL transcripts for cache-discounted avoidable waste, Turn-0 instruction bloat, secret-redacted Top-3 near-misses, honest host coverage (`FULL-DUPLEX` / `GUARD-ONLY` / `INACTIVE`), and 3 live self-verifying `0700` temp-sandbox drills.
  - Implemented `vesper card [--svg <out.svg>] [--json]` (alias `vesper gain`) in Rust and Python stdlib fallback, reading real ledger metrics (`0` fabricated demo numbers) and exporting an atomic `0600` pure-ASCII `#0B0F14` dark industrial SVG badge with zero gradients, glows, emojis, or external URLs.

## [0.0.10] - 2026-12-31

### Added & Improved
- **Zero-Network Rust Single-Binary Cargo Workspace (`Cargo.toml`, `deny.toml`, `crates/`)**:
  - Scaffolded a 5-crate offline Cargo workspace at `0.0.10` (`vesper-core`, `vesper-guard`, `vesper-ctx`, `vesper-hud`, `vesper`) with strict `cargo-deny` bans against outbound network/TLS client crates (`reqwest`, `ureq`, `hyper`, `tokio`, `axum`, `curl`, `attohttpc`, `isahc`, `rustls`, `openssl`, `openssl-sys`) and zero banned crates in resolved Cargo metadata.
  - Implemented `O_NOFOLLOW` symlink-refusing atomic `0600` file primitives, SHA-256 Content-Addressed Storage (`blobs/sha256/<prefix>/<digest>`), bundled SQLite WAL state with dual `porter` + `trigram` FTS5 virtual tables, append-only `events.jsonl` cursor streaming, `3x4 ratchet` cell evaluation, and cache-honest `NetSavedBreakdown` accounting (`1.0x` uncached + `0.10x` cache-read discount minus recall and 60s retry penalty).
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
