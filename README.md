# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v0.0.19` | `Layer 2.5 Bidirectional Chokepoint Customs` | `Pure-Rust Single-Engine Binary` | `6 Porcelain Commands` | `Host-Agnostic` | `Local-First` | [Install & Lifecycle](docs/INSTALL_AND_LIFECYCLE.md) | [Hook Protocol](docs/HOOK_PROTOCOL.md) | [Changelog](CHANGELOG.md) | English | [简体中文](README.zh-CN.md)

> **Undo the agent's changes. Keep yours.**
>
> VesperOS (`v0.0.19`) is a **Layer 2.5 local safety and speculative transaction runtime for AI coding agents** (**Layer 2.5 Bidirectional Chokepoint Customs**), sitting between **Layer 2 (Claude Code, Cursor, Codex, Antigravity, or generic JSON hook clients)** and **Layer 3 (local OS processes, filesystems, and the model context window)**. It ships as one standalone, zero-network Rust executable (`vesper`) with zero runtime dependencies: `<= 2.5 ms` `G1`--`G8` outbound guard hooks with zero command mangling, `VTX` speculative capability transactions (`vesper tx`), lossless SHA-256 CAS + Dual-FTS5 output folding with a 3-strike retry breaker (`exit 125`), and a `38`-lock Mechanical Displacement Receipt (`vesper rules`). When an agent modifies `20` files and you edit `1` of them afterwards, `vesper tx undo` reverts the `19` uncontended agent files byte-for-byte and preserves your conflicted file whole (`UNDONE_PARTIAL_MVCC`) for human review rather than overwriting your work.

---

## Step 1 -- Install One Verified Binary (60s, macOS Apple Silicon & Linux x86_64)

Download `install.sh` and `SHA256SUMS.txt` from the `v0.0.19` release, verify the installer digest, and install one standalone `vesper` executable into `~/.local/bin/vesper` ([`scripts/install.sh`](scripts/install.sh) verifies the tarball SHA-256 before extracting a single byte):

```sh
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.19/install.sh &&
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.19/SHA256SUMS.txt &&
(
  if command -v shasum >/dev/null 2>&1; then
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | shasum -a 256 -c -
  else
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | sha256sum -c -
  fi
) &&
sh install.sh --version v0.0.19 &&
export PATH="$HOME/.local/bin:$PATH" &&
vesper --version && vesper doctor
```

---

## Step 2 -- Try `19+1` Undo Safely in a Temporary Folder (30s, Zero Repo Touch)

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
vesper tx status --json
vesper rules --workspace .
```

---

## Step 3 -- Enable, Disable, or Uninstall Cleanly (Zero Config Clobber)

Wire VesperOS hooks into **Claude Code** (`~/.claude/settings.json`) and **Cursor** (`~/.cursor/hooks.json`), disable them at any time, or uninstall cleanly. Existing `mcpServers`, `permissions`, `env`, and third-party hooks remain intact (`0600` atomic merge with timestamped `0600` backups under `~/.vesper/backups/host_configs/`), and `~/.vesper` audit and undo history is preserved by default on uninstall:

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

## 4-Pillar Porcelain CLI (`vesper --help`)

`vesper --help` (and bare `vesper`) exposes **6 daily commands** organized into **4 product pillars**. Host-adapter and plumbing commands (`hook`, `exec`, `page`, `search`, `up`, `card`, `gain`, `top`, `rewind`, `disable`) remain compiled into the same Rust binary for backward compatibility and appear under `vesper --help-all`:

| Pillar | Porcelain Commands | What It Does |
| :--- | :--- | :--- |
| **1. Lifecycle** | `vesper activate`, `vesper deactivate`, `vesper uninstall` | Non-destructively merges or removes Claude Code and Cursor hook entries (`0600` atomic write + pre-modification `0600` backup, fail-closed `exit 2` on symlinks), and uninstalls cleanly while preserving `~/.vesper` state unless `--purge-data` is passed. |
| **2. Health & Coverage** | `vesper doctor` | Verifies single-binary engine status (`topology: "single-binary"`), SQLite WAL + Dual-FTS5 integrity, active capability backend (`macos_seatbelt` vs `portable_tx_gate`), `38` built-in locks + custom G8 locks, and honest per-host takeover scope. |
| **3. Layer 2.5 Transactions & Recall** | `vesper tx` (`run`, `read`, `undo`, `status`) | **"Undo the agent's changes. Keep yours."** Wraps commands in `L0` (`0` disk pre-snapshots, `0 B` undo staging) or `L1` (APFS `clonefile(2)` / portable CoW staging, `O(\|Delta\|)` pruned undo ring `DAR = 1.0x`, `> max_deletes` exit `70` auto-abort) transactions with `19+1` MVCC human-edit protection (`UNDONE` vs `UNDONE_PARTIAL_MVCC`, `--dry-run`, conflict diff disclosure, `--verify-cmd` exit `76`, `--depends-on` exit `75`) and `O(1)`-memory unified SHA-256 CAS causal folding. |
| **4. Mechanical Rules Receipt** | `vesper rules` (`list`, `scan`, `report`) | Displays the `38` built-in runtime locks (`28` outbound + `10` return/cockpit) and audits `CLAUDE.md` / `AGENTS.md` / `.cursorrules` across 3 buckets (`COVERED_BY_BUILTIN`, `CODIFIABLE_TO_G8`, `KEEP_AS_PROSE`) while respecting `unless`/`except` qualifiers and exporting share-safe `0600` SVG badges. |

---

## Layer 2.5 Architecture & Honest Security Boundaries

- **Layer 2 (AI Coding Agent Hosts: Claude Code, Codex CLI, Cursor, Antigravity, Generic Hooks)** = Pluggable agent hosts with native approvals intact and `0` MCP schema startup tokens.
- **Layer 2.5 (VesperOS -- Pure-Rust Bidirectional Chokepoint Customs)**:
  - **Outbound Customs (`crates/vesper-guard/`, `<= 2.5 ms` cold start)**: Deterministic `G1`--`G8` and `Stop` inspection across 5 host protocols ([docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)) with zero command mangling (`0` `updatedInput` rewrites on `Allow`), 13-utility write + PAX/ZIP Zip-Slip defense, NFKC identifier folding, monotonic prompt-budget ceilings with 2-bounce circuit breaking, and Zero-ACE G8 `PolicyIR` evaluation.
  - **Speculative Capability Transactions (`crates/vesper/src/vtx/`)**: On macOS (`cap_backend = "macos_seatbelt"`), runs child processes under an ephemeral `0600` XNU Seatbelt profile outside `<workspace>` (`0` workspace dotfiles), denying `.env` data reads (keeping `stat`/`lstat` open for `git status`), `.git/hooks` and `~/.local/bin` persistence writes, non-loopback network outbound, and `localhost:9233` host Chrome CDP access. On Linux (`cap_backend = "portable_tx_gate"`), enforces CoW staging and post-execution blast-radius / `.git/hooks` rollback without claiming kernel isolation.
  - **Return Customs (`crates/vesper-ctx/`) & Shared Spine (`crates/vesper-core/`, `crates/vesper-hud/`)**: Folds oversized output (`>= 4 KB` or `>= 80` lines) into `<= 1.4 KB` diagnostic slices backed by unified SHA-256 CAS (`blobs/sha256/`) and SQLite WAL Dual-FTS5 (`porter` + `trigram` RRF `< 2 ms` recall), enforces 4 unconditional passthrough locks (real TTY, binary NUL, `--json` machine flags, user `head`/`tail` pipelines), trips `exit 125` on 3rd identical failure when workspace state is unchanged, and renders cache-honest `0600` SVG cards (`1.0x` uncached, `0.10x` cached).
- **Static-Analysis Boundary**: Inline `python -c`, shell heredocs, here-strings, and literal pipes are analyzed statically by `vesper hook`. External script files on disk are not traced dynamically by the hook guard; declare sensitive scripts under `guarded_script_patterns` in `.vesper/protected_paths.json` or execute untrusted steps inside `vesper tx run`.

### Workspace Crates, Scripts & Conformance Suites

| Area | Directory | Contents |
| :--- | :--- | :--- |
| **Pure-Rust Engine** | `crates/` | 5-crate zero-network Cargo workspace (`vesper-core`, `vesper-guard`, `vesper-ctx`, `vesper-hud`, `vesper`) locked by [`Cargo.lock`](Cargo.lock) and [`deny.toml`](deny.toml) (`0` banned network/TLS crates) |
| **Conformance Oracle** | `conformance/` | 7 pure-ASCII black-box suites verified strictly against the compiled `vesper` binary (`189/189` conformance vectors: `68` `hook_guard`, `30` `pager_exec`, `32` `policy_ir`, `17` `cockpit_http`, `14` `ablate_scoring`, `12` `vtx`, and `16` `lifecycle`) via [`conformance/run_oracle.py`](conformance/run_oracle.py) |
| **Release & Dev Gates** | `scripts/`, `tests/` | Checksum installer [`scripts/install.sh`](scripts/install.sh), deterministic tarball builder [`scripts/package_release.py`](scripts/package_release.py), [`scripts/privacy_lint.py`](scripts/privacy_lint.py), [`scripts/doc_parity_lint.py`](scripts/doc_parity_lint.py), multi-core runner [`scripts/fast_verify.py`](scripts/fast_verify.py), offline Retina diagram renderer [`scripts/render_visual_png.py`](scripts/render_visual_png.py), and parallel black-box integration suites in `tests/` |

---

## Building & Verifying From Source

```sh
# 1. Build the standalone zero-network Rust binary offline and run crate unit tests
cargo test --offline
cargo build --release --offline --bin vesper

# 2. Inspect the 4-group porcelain CLI and full plumbing command reference
./target/release/vesper --help
./target/release/vesper --help-all

# 3. Run the 189/189 strict conformance oracle and multi-core Tier 1 / Tier 2 verification gates
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py --rust-bin ./target/release/vesper
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 1 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 2 --json
```

- Single-binary install, upgrade, and host lifecycle reference: [docs/INSTALL_AND_LIFECYCLE.md](docs/INSTALL_AND_LIFECYCLE.md).
- Headless cloud sandbox, 13-command shim topology, `v0.0.12` rule migration, and `audit`/`harden` guide: [docs/CLOUD_SANDBOX_SHIM_MIGRATION.md](docs/CLOUD_SANDBOX_SHIM_MIGRATION.md).
- Client-neutral hook wire spec and adapter guide: [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md).
- Contributor setup and merge gates: [CONTRIBUTING.md](CONTRIBUTING.md).
- Release history: [CHANGELOG.md](CHANGELOG.md).
- Licensed under Apache-2.0 (`Cargo.toml`) and [MIT](LICENSE).
