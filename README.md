# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v0.0.17` · `Layer 2.5 Bidirectional Chokepoint Customs` · `Single Verified Rust Binary` · `100% Python Stdlib Control Plane` · `Host-Agnostic` · `Local-First` · [Install & Lifecycle](docs/INSTALL_AND_LIFECYCLE.md) · [Changelog](CHANGELOG.md) · English | [简体中文](README.zh-CN.md)

> **Undo the agent's changes. Keep yours.**
>
> VesperOS (`v0.0.17`) is a **Layer 2.5 local safety and transaction runtime for AI coding agents** (**Layer 2.5 Bidirectional Chokepoint Customs**), sitting between **Layer 2 (Claude Code, Cursor, Codex, Antigravity, or generic JSON hook clients)** and **Layer 3 (local OS processes, filesystems, and the model context window)**. It ships as one standalone `vesper` binary requiring zero Python or Rust toolchain on your machine: `<= 2.5 ms` `G1`--`G8` outbound guard hooks with zero command mangling, `VTX` speculative capability transactions (`vesper tx`), SHA-256 CAS + Dual-FTS5 lossless log folding (`vesper exec` / `vesper page` / `vesper search`) with a 3-strike retry breaker (`exit 125`), and a `38`-lock Mechanical Displacement Receipt (`vesper rules`). When an agent modifies `20` files and you edit `1` of them afterwards, `vesper tx undo` reverts the `19` uncontended agent files byte-for-byte and preserves your conflicted file whole (`UNDONE_PARTIAL_MVCC`) for human review rather than silently overwriting it.

---

## Step 1 — Install One Verified Binary (60s, macOS Apple Silicon & Linux x86_64)

Download `install.sh` and `SHA256SUMS.txt` from the `v0.0.17` release, verify the installer digest, and install one standalone `vesper` executable into `~/.local/bin/vesper` (zero Python, `uv`, or Rust toolchain required; [`install.sh`](scripts/install.sh) verifies the tarball SHA-256 before extracting a single byte):

```sh
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.17/install.sh &&
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.17/SHA256SUMS.txt &&
(
  if command -v shasum >/dev/null 2>&1; then
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | shasum -a 256 -c -
  else
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | sha256sum -c -
  fi
) &&
sh install.sh --version v0.0.17 &&
export PATH="$HOME/.local/bin:$PATH" &&
vesper --version && vesper doctor
```

---

## Step 2 — Try `19+1` Undo Safely in a Temporary Folder (30s, Zero Repo Touch)

Run a self-contained `20`-file agent edit + `1`-file human edit inside `/tmp/vesper-try` without touching any of your repositories:

```sh
mkdir -p /tmp/vesper-try && cd /tmp/vesper-try
i=1; while [ "$i" -le 20 ]; do printf 'orig_%02d\n' "$i" > "file_$i.txt"; i=$((i + 1)); done
printf 'agent_rewrite\n' > /tmp/vesper-agent-patch.txt

# 1. Simulate an agent modifying all 20 files inside a VTX transaction
vesper tx run --tx-id demo-19p1 -- sh -c 'for f in file_*.txt; do cp /tmp/vesper-agent-patch.txt "$f"; done'

# 2. Simulate your own human edit on 1 of those 20 files after the agent finishes
printf 'my_human_fix\n' > file_1.txt

# 3. Preview and execute conflict-safe undo (reverts 19 agent files, preserves file_1.txt whole)
vesper tx undo demo-19p1 --dry-run
vesper tx undo demo-19p1
cat file_1.txt && cat file_2.txt

# 4. Recall verified CAS command output and inspect the 38-lock mechanical rule audit
vesper tx read demo-19p1 --verify
vesper exec --force-fold -- sh -c 'i=1; while [ "$i" -le 90 ]; do echo "build_line_$i"; i=$((i + 1)); done'
vesper page <PAGE_ID> --lines 1:20 --verify
vesper rules --workspace .
```

---

## Step 3 — Enable, Disable, or Uninstall Cleanly (Zero Config Clobber)

Wire VesperOS hooks into **Claude Code** (`~/.claude/settings.json`) and **Cursor** (`~/.cursor/hooks.json`), disable them at any time, or uninstall cleanly. Existing `mcpServers`, `permissions`, `env`, and third-party hooks remain intact (`0600` atomic merge with timestamped `0600` backups under `~/.vesper/backups/host_configs/`), and `~/.vesper` audit/undo history is preserved by default on uninstall:

```sh
# Enable Claude Code + Cursor hooks (refuses symlinks fail-closed; idempotent on repeat runs)
vesper activate

# Temporarily remove only VesperOS hooks while keeping custom settings and the binary intact
vesper deactivate

# Deactivate hooks first and remove the binary (preserves ~/.vesper logs & undo history by default)
vesper uninstall

# Optional: remove the binary AND explicitly delete ~/.vesper state data
vesper uninstall --purge-data
```

Full lifecycle options and offline `--tarball` installation are documented in [`docs/INSTALL_AND_LIFECYCLE.md`](docs/INSTALL_AND_LIFECYCLE.md).

![VesperOS Architecture](docs/architecture-16x9.png)

<details>
<summary>Vertical Architecture Diagram (3:4)</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS Vertical Architecture Diagram" width="600">
</p>

</details>

---

## Core Porcelain Workflows (`v0.0.17`)

Running bare `vesper` prints a zero-write tactical status card showing detected local CLIs, startup rule bytes, and token/hazard counters. `vesper --help` organizes the CLI into clear workflows (`vesper --help-all` prints all 70+ plumbing commands when the Python control plane is installed):

| # | Workflow | Primary Commands | What It Does |
| :--- | :--- | :--- | :--- |
| **1** | **Host Lifecycle (`activate` / `deactivate` / `uninstall`)** | `vesper activate`, `vesper deactivate` (`disable`), `vesper uninstall` | Merges or removes Claude Code and Cursor hook entries non-destructively (`0600` atomic write + pre-modification `0600` backup, fail-closed `exit 2` on symlinks), and uninstalls cleanly while preserving `~/.vesper` user data unless `--purge-data` is passed. |
| **2** | **Speculative Transactions (`tx`)** | `vesper tx run\|undo\|read\|status` | **"Undo the agent's changes. Keep yours."** Wraps commands in an `L0` (`0` disk pre-snapshots, `0 B` undo staging) or `L1` (APFS `clonefile(2)` / portable CoW staging, `O(\|Delta\|)` pruned undo ring `DAR = 1.0x`, `> max_deletes` exit `70` auto-abort) transaction with macOS Seatbelt capability isolation (`macos_seatbelt`) or portable CoW gating (`portable_tx_gate`), `19+1` MVCC human-edit protection (`UNDONE` vs `UNDONE_PARTIAL_MVCC`, `--dry-run`, conflict diff disclosure, `--verify-cmd` `deliverable_ready` gate, `--depends-on` exit `75`), and `O(1)`-memory unified CAS causal anchor folding (`0` MCP schema tokens). |
| **3** | **Output Pager & Search (`exec` / `page` / `search`)** | `vesper exec -- <cmd>`, `vesper page <id>`, `vesper search <query>` | Captures oversized output at the process boundary (`>= 4096 B` or `>= 80` lines), stores raw bytes in SHA-256 CAS, returns a `<= 1400 B` failure slice, indexes chunks into Dual-FTS5 (`porter` + `trigram` RRF `< 2 ms` recall), and trips an `exit 125` retry breaker on repeated identical failures. |
| **4** | **38-Lock Rule Receipt (`rules`)** | `vesper rules [--workspace <dir>] [--file <path>...]` | Runs natively in the single Rust binary (`0` Python required) to display the `38` built-in runtime locks (`28` outbound + `10` return/cockpit) and audit `CLAUDE.md` / `AGENTS.md` / `.cursorrules` across 3 buckets (`COVERED_BY_BUILTIN`, `CODIFIABLE_TO_G8`, `KEEP_AS_PROSE`) while respecting `unless`/`except` qualifiers. |
| **5** | **Onboarding, Card & Doctor (`up` / `card` / `doctor`)** | `vesper up`, `vesper card` (`gain`), `vesper doctor` | Audits 7-day transcript waste and near-misses in `< 5 s` plus live sandbox drills (`vesper up`), exports `0600` cache-honest SVG cards (`vesper card --svg`), and verifies SQLite WAL, FTS5, engine skew, and per-host takeover scope (`vesper doctor`). |
| **6** | **Context X-Ray & Slimmers (`xray` / `slim`)** | `vesper xray [path] --share --svg card.svg`, `vesper slim memory\|skills\|rules\|undo\|status` | Audits Turn-0 startup disk bytes, skills, MCP servers, duplicates, and KV-cache breakers with zero writes, and slims `MEMORY.md`, `SKILL.md`, or 4-client rule files reversibly (Python control plane). |
| **7** | **Local Cockpit (`ui`)** | `vesper ui [--port 0] [--idle-timeout 1800] [--export-html PATH]` | Serves a `127.0.0.1` 5-lock read-only dark graphite dashboard over local ledgers and folded logs, or writes a `0600` offline HTML snapshot (Python control plane). |
| **8** | **Poteto Evolution & Council (`evolve` / `council`)** | `vesper evolve ruminate\|ablate\|principles\|init`, `vesper council models\|ask\|review` | Mines recurring session friction, scores blind position-swapped A/B rule ablations, gates `PRINCIPLES.md` / `GOALS.md`, and runs zero-key anti-recursion heterogeneous CLI reviews (Python control plane). |

---

## Layer 2.5 `VTX` Speculative Capability Transactions (`vesper tx`)

**"Undo the agent's changes. Keep yours."** When an agent modifies `20` files and you edit `1` of them afterwards, `vesper tx undo <tx_id>` reverts the `19` uncontended agent files byte-for-byte (`pre_sha256` verified), keeps your `1` edited file untouched (`0` clobber), and reports side-by-side status honesty:

- **Clean full revert (`0` conflicts)**: `status = "UNDONE"`, `reverted_count = 20`, `conflict_count = 0`, `review_required = false`.
- **Partial MVCC revert (`>= 1` conflict preserved)**: `status = "UNDONE_PARTIAL_MVCC"`, `reverted_count = 19`, `conflict_count = 1`, `review_required = true` (`"Partial undo: 19 file(s) reverted, 1 conflict preserved for review"`), archiving the pre-transaction baseline under `<state_dir>/vtx/conflicts/<tx_id>/` and printing a bounded unified diff summary so mixed edits inside the skipped file are visible immediately. Undo preserves the whole conflicted file, including any agent edits it still contains.
- **Pre-undo preview & post-undo project verification (`--dry-run` & `--verify-cmd`)**: `vesper tx undo <tx_id> --dry-run` inspects on-disk hashes with zero writes to list `would_revert` and `would_preserve_conflicts`. Passing `--verify-cmd "<check>"` runs your build or test check after revert (exiting `76` on check failure) and sets `deliverable_ready = true` strictly when `conflict_count == 0` and `verification_status == "passed"`.
- **Kernel capability envelope & honest cross-OS reporting**: On macOS with the Rust binary (`cap_backend = "macos_seatbelt"`), `vesper tx run` generates an ephemeral `0600` XNU Seatbelt profile outside `<workspace>` (`0` workspace dotfiles), denying `.env` secret reads (while keeping `stat`/`lstat` open so `git status` and file watchers work), `.git/hooks` and `~/.local/bin` persistence writes, non-loopback network outbound, and `localhost:9233` host Chrome CDP port access. On Linux or pure-Python wheel installs, `vesper tx` reports `cap_backend = "portable_tx_gate"` and enforces CoW staging plus post-execution blast-radius and `.git/hooks`/`.git/config` rollback without faking kernel isolation.
- **Zero-disk-staging `L0`, `DAR = 1.0x` `L1`, and `O(1)`-memory unified CAS folding**: `--tier L0` writes `0` disk pre-snapshots (`0 B` undo staging). Seatbelt denies workspace writes directly. The portable gate holds managed pre-images in memory for rollback. `--tier L1` skips `.gitignore`d trees (`node_modules/`, `target/`), aborts mass deletes above `--max-deletes` (`exit 70`), prunes untouched pre-images to `O(|Delta|)` changed files (`DAR = 1.0x`), blocks stale downstream `--depends-on` chains (`exit 75`), and folds oversized logs in `O(1)` memory into unified SHA-256 CAS (`10/10` mid-log hard-fault and high-risk `exit 0` warning anchor retention on the localization suite, `< 2 ms` `vesper tx read --verify` and `vesper page --verify` readback, `0` MCP schema startup tokens).

---

## Honest Security Boundaries

VesperOS enforces physical boundaries in deterministic local code and states its exact limits up front:

### 1. Guardrail Cold Start & Coverage Boundaries
- **`<= 2.5 ms` Native Rust Hook & `<= 19.0 ms` Python Stdlib Fast Path**: `vesper hook <host>` evaluates `G1`--`G8` and `Stop` payloads in `<= 2.5 ms` with zero command mangling (`68/68` strict parity with `python/03_guards/redline_guard.py` running under `python3 -B -S`).
- **Hooks vs PATH Shims vs OS Sandboxes**:
  - **Host Editor Hooks (`vesper activate` / `vesper install-hooks`)**: Intercept tool calls directly inside Claude Code, Cursor, Antigravity, or `--protocol generic` orchestrators ([docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)).
  - **PATH Shims (`vesper activate --preset recommended`)**: Intercept PATH-resolved invocations of 13 write commands (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`) with an inline SHA-256 drift gate. Shims do not intercept absolute paths like `/bin/rm` or in-process calls like Python `os.remove()`.
  - **OS Sandboxes (`HealArbiter`)**: Runs 4-gate isolated `git worktree` verification inside macOS Seatbelt (`sandbox-exec`) or Linux `bubblewrap` (`bwrap`) with anti-test-tampering `immutable_paths`. In `--mode unattended`, a failed live sandbox probe fails closed by default (`--sandbox-fallback auto`).
- **Static-Analysis Script Boundary & G6 Keys**: Inline `python -c`, heredocs, here-strings, and literal pipes are analyzed statically. External script files on disk are not traced dynamically by the hook guard; list sensitive scripts in `guarded_script_patterns` inside `.vesper/protected_paths.json` and prefer offline `ssh-ed25519` keys for G6 unlock envelopes.
- **Unverified Release-Host Configurations (macOS)**: Live Linux `systemd` (`systemd-analyze verify`) and Linux `BubblewrapSandboxRunner` detection run in GitHub Actions `ubuntu-24.04` and `ubuntu-latest` CI. Live kernel `bwrap --unshare-net` execution requires unprivileged user namespaces on Linux; upstream `srt` binaries and nested `sandbox-exec rc=71` containers remain explicitly unverified on the macOS release host.

### 2. `127.0.0.1` 5-Lock Read-Only Cockpit (`vesper ui`)
- **AST Network Quarantine**: Network stdlib imports (`http`, `socket`, `socketserver`, `urllib`, `webbrowser`) are restricted strictly to `python/04_cockpit/`. Every other production module retains zero network imports.
- **Loopback, 256-Bit Fragment Token, Zero-Write & Idle Watchdog**: Hardcoded to `127.0.0.1` with exact `Host` checking (`403` on forgery), `#t=<token>` fragment bootstrap sent strictly via `X-Vesper-Token` with strict CSP (`default-src 'none'; frame-ancestors 'none'`), `GET`/`HEAD`-only `405` enforcement with zero disk writes and `textContent`-only DOM rendering, and automatic `--idle-timeout` shutdown (`1800 s` default).

---

## Mental Model & Layer 2.5 Architecture

- **LLM** (Claude / GPT / Gemini) = Engine
- **Layer 2 (AI Coding Agent Hosts: Claude Code, Codex CLI, Cursor, Antigravity, Generic Hooks)** = Steering wheel and chassis (native approval and Auto Mode preserved, zero vendor lock-in)
- **Layer 2.5 (VesperOS — Local Bidirectional Chokepoint Customs)**:
  - **Downward Outbound Customs (`vesper-guard` / `python/03_guards`, `<= 2.5 ms` Rust, `68/68` parity)**: Deterministic G1-G8 and `Stop` inspection before OS execution with **Zero Command Mangling**, 13-utility write + PAX/ZIP Zip-Slip and symlink defense, and monotonic prompt-budget ceilings.
  - **Upward Return Customs (`vesper-ctx` / `python/02_kernel`, `30/30` parity, `< 1.0 ms` Dual-FTS5)**: Lossless output folding (`>= 4 KB` or `>= 80` lines -> `<= 1.4 KB` pinned diagnostics + `[...elided Lx-Ly...]`), storing both `exit 0` and non-zero runs in SHA-256 CAS with `porter`+`trigram` RRF `vesper search`, exact `vesper page` readback, 4 passthrough locks, and `exit 125` retry circuit breaking.
  - **Speculative Capability Transactions (`crates/vesper/src/vtx` / `python/02_kernel/vtx_portable.py`, `12/12` parity)**: Ephemeral macOS Seatbelt capability isolation (`macos_seatbelt`) and portable CoW gating (`portable_tx_gate`), `L0` zero-staging runs, `L1` APFS `clonefile(2)` CoW staging pruned to `O(|Delta|)` (`DAR = 1.0x`), `exit 70` blast-radius auto-abort, `19+1` MVCC human-edit preservation (`UNDONE_PARTIAL_MVCC`), and unified CAS causal anchor folding.
  - **Single-Binary Lifecycle & Shared `vesper-core` Spine (`crates/vesper/src/{rules_cmd,lifecycle_cmd}.rs`, `8/8` parity)**: Native `38`-lock `vesper rules`, non-destructive `0600` `vesper activate` / `deactivate` / `uninstall`, SHA-256 verified POSIX `install.sh`, `vesper up`, `vesper card`/`gain`, and optional Python control-plane surfaces (`vesper xray`/`slim`, `vesper ui`, `vesper evolve`/`council`).
- **Layer 3 (Local OS Processes, Filesystem & Context Window)** = macOS / Linux processes and PATH shims, Git workspace and protected files, zero-network Cargo lock (`deny.toml`), and model context / 5h quota budget.

### Core Modules & Conformance Suites

| Layer | Directory | Contents |
| :--- | :--- | :--- |
| **Guardrails & Lifecycle** | `python/03_guards/`, `scripts/` | `redline_guard` (`_redline_ast`, `_redline_crypto`, `_redline_g3`, `_redline_g8`, `_redline_policy`, `_redline_prompt_budget`, `_redline_write_targets`), `activation_manager`, `hardening_manager`, `shim_generator`, `heal_arbiter`, `undo_journal`, `escalation_triage`, `evolution_guard`, `privacy_lint`, `doc_parity_lint`, `fast_verify`; release tooling `scripts/package_release.py` and `scripts/install.sh` |
| **Kernel & Contracts** | `python/01_contracts/`, `python/02_kernel/` | 11 JSON schemas & runtime lock catalog (`builtin_mechanical_catalog.json`), `_cli_handlers`, `ledger_spine` (`up`/`down`), `vtx_portable` (`vesper tx`), `output_pager` (`exec`/`page`/retry breaker/slimmers), `adapters`, `constitution_compiler`, `fast_scan_cache` |
| **Context, Cockpit & Evolution** | `python/04_cockpit/`, `python/05_engines/`, `python/07_context/`, `python/08_evolve/` | `cockpit_server` (`127.0.0.1` 5-lock UI); `rule_receipt`, `rule_crystallizer`, `_rule_lexicon`, `mutation_tester`; `context_xray` & `memory_slimmer`; `poteto_loop` (`ruminate`, `ablate`, `principles`, `init`) & `model_council` (`models`, `ask`, `review`) |
| **Rust Workspace & Conformance** | `crates/`, `conformance/`, `contrib/labs/` | Zero-network Rust `0.0.17` Cargo workspace (`vesper-core`, `vesper-guard`, `vesper-ctx`, `vesper-hud`, `vesper` + `deny.toml`); 7 black-box JSON suites (`181/181` conformance vectors: `68` `hook_guard` with optional strict Rust hook comparison, `30` `pager_exec` with `--rust-pager` verification, `32` `policy_ir`, `17` `cockpit_http`, `14` `ablate_scoring`, `12` `vtx`, and `8` `lifecycle`); archived early prototypes (`contrib/labs/`) |

---

## Developer & From-Source Reference

New users only need the single prebuilt `vesper` binary from Step 1. Contributors extending the Python control plane (`vesper ui`, `vesper xray`, `vesper slim`, `vesper evolve`, `vesper council`, G8 rule compilation) or building from source can use the zero-dependency Python wheel (`requires = []`, `dependencies = []`, isolated `vesper_os/` namespace with `62` files scanned by `vesper doctor`) and offline Cargo workspace:

```sh
# 1. Build the standalone zero-network Rust binary offline from source
cargo build --release --offline
target/release/vesper up --sessions-dir /path/to/sessions --days 7 --json

# 2. Install the zero-dependency Python 3.9+ stdlib control-plane wheel (@v0.0.17)
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v0.0.17

# 3. Python control-plane & advanced CLI workflows (cockpit, X-Ray, slimmers, Poteto evolution, council, hardening)
vesper up --json
vesper ui --port 0 --idle-timeout 1800
vesper ui --export-html /tmp/cockpit.html --json
vesper search "migration checksum"
vesper card --svg /tmp/vesper_card.svg && vesper gain --json
vesper xray . --share --svg context_card.svg
vesper slim memory MEMORY.md --plan && vesper slim memory MEMORY.md --apply
vesper evolve init --workspace .
vesper evolve ruminate --sessions-dir ~/.claude/projects --min-sessions 2 --json
vesper evolve ablate --rule-file rule.md --tasks-file tasks.json --pack-dir /tmp/pack --json
vesper evolve principles --workspace . --json
vesper council models --json
vesper council review --diff patch.diff --author-vendor anthropic --require-heterogeneous --json
vesper install-hooks --client generic --dry-run
vesper policy validate .vesper/protected_paths.json --json
vesper harden --level immutable --json && vesper audit --json

# 4. Run the 181/181 conformance oracle and multi-core Tier 0 / Tier 1 / Tier 2 verification gates
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py --strict-rust-decisions --rust-pager
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 1 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 2 --json
```

GitHub Actions tests Python `3.9` on `ubuntu-24.04` and Python `3.11` and `3.12` on `ubuntu-latest` (including the Rust single-binary tarball, SHA-256 verification, and host lifecycle suite `tests/test_single_binary_lifecycle.py`, offline wheel install of `62` files, `privacy_lint`, `doc_parity_lint`, pure-English gate, and Linux `systemd` units), plus dedicated release builds in [`.github/workflows/release.yml`](.github/workflows/release.yml).

- Single-binary install, upgrade, and host lifecycle reference: [docs/INSTALL_AND_LIFECYCLE.md](docs/INSTALL_AND_LIFECYCLE.md).
- Client-neutral hook wire spec and adapter guide: [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md).
- Contributor setup and 4 hard PR merge gates: [CONTRIBUTING.md](CONTRIBUTING.md).
- Release history: [CHANGELOG.md](CHANGELOG.md).
- Python is released under the [MIT License](LICENSE). The Rust workspace declares Apache-2.0 in its Cargo manifest.
