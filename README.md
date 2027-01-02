# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v0.0.16` · `Layer 2.5 Bidirectional Chokepoint Customs` · `100% Python Stdlib + Zero-Network Rust Workspace` · `Zero Python Runtime & Build Dependencies` · `Host-Agnostic` · `Local-First` · `MIT License (Python)` · [Changelog](CHANGELOG.md) · English | [简体中文](README.zh-CN.md)

> VesperOS v0.0.16 is **Layer 2.5 — the local bidirectional chokepoint customs** sitting between **Layer 2 (autonomous coding agent hosts: Claude Code, Codex, Cursor, Antigravity, or any generic JSON hook/CLI client)** and **Layer 3 (local OS processes, filesystem, and the model context window)**. It pairs deterministic `<= 19.0 ms` Python safety guardrails and a zero-network Rust `0.0.16` single binary (`<= 2.5 ms` G1-G8 zero-mangling outbound hook across Claude Code and Cursor camelCase hooks, SHA-256 CAS + Dual-FTS5 lossless return pager with 3-strike retry circuit breaker, `< 5 s` 7-day transcript waste & near-miss audit `vesper up`, and cache-honest `vesper card`/`gain` SVG badge) with **Layer 2.5 `VTX` speculative capability transactions (`vesper tx`)** — **"Undo the agent's changes. Keep yours."** — plus a zero-config `38`-lock Mechanical Displacement Receipt (`vesper rules`), lossless context slimming, a Poteto self-evolution loop, an anti-recursion multi-model CLI council, and a `127.0.0.1` 5-lock read-only cockpit.

```sh
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v0.0.16
# 1. Run 5s Python context check + 2 live safety & log-folding drills (add --activate to arm shims):
vesper up
# 2. Run speculative VTX transactions ("Undo the agent's changes. Keep yours."):
vesper tx run -- pytest -q
vesper tx undo <TX_ID> --dry-run
vesper tx undo <TX_ID> --verify-cmd "pytest -q"
vesper tx read <TX_ID> --lines 1:80 --verify
# 3. Open the 127.0.0.1 5-lock read-only cockpit (or export an offline 0600 HTML snapshot):
vesper ui
vesper ui --export-html /tmp/vesper_cockpit.html
# 4. Page out oversized build/test logs losslessly and stop retry loops:
vesper exec -- pytest -q
vesper page <PAGE_ID> --lines 1:80
# 5. Inspect Turn-0 context tax and slim MEMORY.md, SKILL.md, or 4-client rule files reversibly:
vesper xray . --share --svg context_card.svg
vesper slim memory MEMORY.md --plan && vesper slim memory MEMORY.md --apply
# 6. Run the Poteto evolution loop and zero-key heterogeneous multi-model review:
vesper evolve ruminate --sessions-dir ~/.claude/projects
vesper evolve principles --workspace .
vesper council review --diff patch.diff --author-vendor anthropic --require-heterogeneous
```

![VesperOS Architecture](docs/architecture-16x9.png)

<details>
<summary>Vertical Architecture Diagram (3:4)</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS Vertical Architecture Diagram" width="600">
</p>

</details>

---

## Core Porcelain Workflows (`v0.0.16`)

Running bare `vesper` prints a 12-line zero-write status card showing detected local CLIs, static startup rule bytes, and guardrail activation state. `vesper --help` organizes the CLI into clear workflows (`vesper --help-all` prints all 70+ plumbing commands):

| # | Workflow | Primary Commands | What It Does |
| :--- | :--- | :--- | :--- |
| **1** | **Onboarding (`up` / `down`)** | `vesper up [--activate --preset recommended]`, `vesper down` | Runs a 5-second read-only Context X-Ray plus 2 live drills (blocking a synthetic `rm -rf` decoy via `-B -S redline_guard.py` and folding a 20 KB failing test log with SHA-256 readback). Optionally arms 13 write shims transactionally and removes them cleanly with `vesper down`. |
| **2** | **Speculative Transactions (`tx`)** | `vesper tx run\|undo\|read\|status` | **"Undo the agent's changes. Keep yours."** Wraps commands in an `L0` (`0` disk pre-snapshots, `0 B` undo staging) or `L1` (APFS `clonefile(2)` / portable CoW staging, `O(\|Delta\|)` pruned undo ring `DAR = 1.0x`, `> max_deletes` exit `70` auto-abort) transaction with macOS Seatbelt capability isolation (`macos_seatbelt`) or honest portable CoW gating (`portable_tx_gate`), `19+1` MVCC human-edit protection (`UNDONE` vs `UNDONE_PARTIAL_MVCC`, `--dry-run`, conflict diff disclosure, `--verify-cmd` `deliverable_ready` gate, `--depends-on` exit `75` lineage invalidation), and `O(1)`-memory unified CAS causal anchor folding (`0` MCP schema tokens). |
| **3** | **Local Cockpit (`ui`)** | `vesper ui [--port 0] [--idle-timeout 1800] [--export-html PATH]` | Serves a `127.0.0.1` read-only dark graphite instrument view with 5 real-data cards (Guardrails, Split-Pane Folded vs Raw Log Inspector, Context X-Ray 3-Ledger Receipt, Undo & Slim Journals, Poteto Evolution & Council Status) or writes a standalone `0600` offline HTML snapshot. |
| **4** | **Output Pager (`exec` / `page`)** | `vesper exec -- <cmd>`, `vesper run -- <cmd>`, `vesper page <id>` | Captures oversized command output at the process boundary (`>= 4096 B` or `>= 80` lines), saves the exact raw stream under `<state_dir>/pages/` and unified CAS with SHA-256 verification, returns a `<= 1400 B` high-signal failure slice, and trips a deterministic retry breaker (exit `125`) after repeated identical failures on an unchanged workspace. |
| **5** | **Context X-Ray & Slimmers (`xray` / `slim`)** | `vesper xray [path] --share --svg card.svg`, `vesper slim memory\|skills\|rules\|undo\|status` | Audits Turn-0 startup disk bytes, skills, MCP servers, duplicates, and KV-cache breakers with zero disk writes. Offloads non-pinned `MEMORY.md` entries with SHA-256 byte conservation, marks `SKILL.md` files `disable-model-invocation: true`, renders 4-client managed rule blocks (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `GEMINI.md`), and rolls back any transaction conflict-safely with `vesper slim undo --latest`. |
| **6** | **Poteto Evolution (`evolve`)** | `vesper evolve ruminate\|ablate\|principles\|init` | Mines recurring agent friction from local session logs, runs blind position-swapped A/B rule ablation, and gates `PRINCIPLES.md` and `GOALS.md` against vague rules, placeholder targets, and byte/line bloat. |
| **7** | **Multi-Model Council (`council`)** | `vesper council models\|ask\|review` | Invokes installed local agent CLIs (`claude`, `codex`, `gemini`, or trusted config entries) with zero API keys, hard recursion-depth fuses, stdin EOF, bounded output capture, and process-group timeout cleanup. Emits SHA-256 signed review receipts separating `heterogeneous_verified` from `same_vendor_advisory`. |
| **8** | **Guardrails, Hardening & Undo** | `vesper doctor`, `vesper harden`, `vesper audit`, `vesper rules`, `vesper undo` | Checks live coverage (`--require-active`) and `vtx_capability_backend`, hardens static defense files reversibly (`uchg`/`chattr +i` with `chmod a-w` fallback), compiles mechanical prompt clauses into G8 Zero-ACE declarative IR, and provides 10-minute APFS CoW snapshots plus 30-day same-volume tombstones. |

---

## Layer 2.5 `VTX` Speculative Capability Transactions (`vesper tx`)

**"Undo the agent's changes. Keep yours."** When an agent modifies `20` files and you edit `1` of them afterwards, `vesper tx undo <tx_id>` reverts the `19` uncontended agent files byte-for-byte (`pre_sha256` verified), keeps your `1` edited file untouched (`0` clobber), and reports side-by-side status honesty:

- **Clean full revert (`0` conflicts)**: `status = "UNDONE"`, `reverted_count = 20`, `conflict_count = 0`, `review_required = false`.
- **Partial MVCC revert (`>= 1` conflict preserved)**: `status = "UNDONE_PARTIAL_MVCC"`, `reverted_count = 19`, `conflict_count = 1`, `review_required = true` (`"Partial undo: 19 file(s) reverted, 1 conflict preserved for review"`), archiving the pre-transaction baseline under `<state_dir>/vtx/conflicts/<tx_id>/` and printing a bounded unified diff summary so mixed edits inside the skipped file are visible immediately. Undo preserves the whole conflicted file, including any agent edits it still contains.
- **Pre-undo preview & post-undo project verification (`--dry-run` & `--verify-cmd`)**: `vesper tx undo <tx_id> --dry-run` inspects on-disk hashes with zero writes to list `would_revert` and `would_preserve_conflicts`. Passing `--verify-cmd "<check>"` runs your build or test check after revert (exiting `76` on check failure) and sets `deliverable_ready = true` strictly when `conflict_count == 0` and `verification_status == "passed"`.
- **Kernel capability envelope & honest cross-OS reporting**: On macOS with the Rust binary (`cap_backend = "macos_seatbelt"`), `vesper tx run` generates an ephemeral `0600` XNU Seatbelt profile outside `<workspace>` (`0` workspace dotfiles), denying `.env` secret reads (while keeping `stat`/`lstat` open so `git status` and file watchers work), `.git/hooks` and `~/.local/bin` persistence writes, non-loopback network outbound, and `localhost:9233` host Chrome CDP port access. On Linux or pure-Python wheel installs, `vesper tx` reports `cap_backend = "portable_tx_gate"` and enforces CoW staging plus post-execution blast-radius and `.git/hooks`/`.git/config` rollback without faking kernel isolation.
- **Zero-disk-staging `L0`, `DAR = 1.0x` `L1`, and `O(1)`-memory unified CAS folding**: `--tier L0` writes `0` disk pre-snapshots (`0 B` undo staging). Seatbelt denies workspace writes directly. The portable gate holds managed pre-images in memory for rollback. `--tier L1` skips `.gitignore`d trees (`node_modules/`, `target/`), aborts mass deletes above `--max-deletes` (`exit 70`), prunes untouched pre-images to `O(|Delta|)` changed files (`DAR = 1.0x`), blocks stale downstream `--depends-on` chains (`exit 75`), and folds oversized logs in `O(1)` memory into unified SHA-256 CAS (`10/10` mid-log hard-fault and high-risk `exit 0` warning anchor retention on the localization suite, `< 2 ms` `vesper tx read --verify` and `vesper page --verify` readback, `0` MCP schema startup tokens).

---

## 5-Step Poteto Self-Evolution Loop

Instead of accumulating unverified prompt rules across months of sessions, VesperOS v0.0.16 runs an auditable 5-step engineering loop:

1. **Ruminate (`vesper evolve ruminate`)**: Scans local session JSONL transcripts read-only, pairs assistant outputs with user corrections, redacts secrets and `/Users/<name>` paths, and promotes only friction signatures seen across `>= 2` distinct sessions. Never modifies user rule files.
2. **Principles & Goals Gate (`vesper evolve init` / `vesper evolve principles`)**: Enforces binary trade-off phrasing (`A over B`) in `PRINCIPLES.md`, 4-element anti-gaming fields (`Baseline`, `Target`, `Metric`, `Guardrail`, rejecting `TBD`/`TODO`/`N/A`) in `GOALS.md`, and hard `<= 100` line / `<= 6000 B` caps on both files.
3. **Blind A/B Ablation (`vesper evolve ablate`)**: Builds position-swapped blind evaluation packs with zero exam-leak tokens, detects position bias automatically, and classifies candidate rules as `KEEP`, `DROP_CANDIDATE`, or `INCONCLUSIVE` (live CLI execution is strictly opt-in behind `--run --yes`).
4. **Heterogeneous Council Review (`vesper council review`)**: Reviews candidate diffs across independent model vendors using host-installed CLIs with `VESPER_DEPTH=1` recursion locks, verifying vendor provenance before emitting a receipt compatible with `vesper evolve verify-receipt`.
5. **Inspect or Crystallize (`vesper ui` / `vesper rules apply`)**: Inspect real ledger metrics, folded logs, slim journals, and review receipts inside the read-only cockpit (`vesper ui`), or compile proven mechanical rules into Zero-ACE G8 runtime IR (`vesper rules apply` + `vesper rules promote`).

```sh
# Initialize PRINCIPLES.md and GOALS.md templates and run the mechanical gate
vesper evolve init --workspace .
vesper evolve principles --workspace . --json

# Mine recurring friction across local sessions (read-only, redacted)
vesper evolve ruminate --sessions-dir ~/.claude/projects --min-sessions 2 --json

# Generate a blind A/B ablation pack and score judge results
vesper evolve ablate --rule-file candidate_rule.md --tasks-file tasks.json --pack-dir /tmp/ablate_pack --json
vesper evolve ablate --pack-dir /tmp/ablate_pack --score /tmp/judgments.json --json

# Discover local model CLIs and run an anti-recursion heterogeneous diff review
vesper council models --json
vesper council review --diff /tmp/candidate.diff --author-vendor anthropic --require-heterogeneous --json
```

---

## Honest Security Boundaries

VesperOS enforces physical boundaries in pure stdlib code and states its exact limits up front:

### 1. `127.0.0.1` 5-Lock Read-Only Cockpit (`vesper ui`)
- **AST Network Quarantine**: Network stdlib imports (`http`, `socket`, `socketserver`, `urllib`, `webbrowser`) are restricted strictly to `python/04_cockpit/`. Every other production module in the repository retains zero network imports.
- **Loopback-Only & Host Lock**: Hardcoded to `127.0.0.1` (no `--host` flag exists), with a `5.0 s` per-socket timeout and exact single-header `Host` verification (`127.0.0.1:<port>` or `localhost:<port>`, returning `403` on missing, duplicate, or forged hosts).
- **256-Bit Fragment Bootstrap & Same-Origin Lock**: Uses a 256-bit `secrets.token_urlsafe(32)` token delivered via URL fragment (`/#t=<token>`), immediately erased from the address bar via `history.replaceState`, and sent strictly in `X-Vesper-Token` headers. Query-string tokens (`/?token=...` or `/api/*?token=...`), cross-origin `Origin` headers, and non-`same-origin`/`none` `Sec-Fetch-Site` headers return `403`. Every response carries strict CSP (`default-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and zero CORS headers.
- **Read-Only & XSS Immunity**: Only `GET` and `HEAD` are accepted (all other verbs return `405` with `Allow: GET, HEAD`). HTTP endpoints perform zero disk writes (including page inspection, which never mutates `readback_count` or `ledger.jsonl`). Client rendering uses `textContent` only (zero dynamic `innerHTML`), `--export-html` escapes `<`, `>`, `&`, `\u2028`, and `\u2029` inside embedded JSON script blocks, and all dynamic output passes secret/path redaction.
- **Idle Auto-Shutdown**: Automatically closes the loopback server after `--idle-timeout` seconds (default `1800 s`) without blocking on lingering TCP sockets.

### 2. Guardrail Cold Start & Coverage Boundaries
- **`<= 19.0 ms` Fast Path**: `python/03_guards/redline_guard.py` runs under `python3 -B -S` with lazy-loaded AST, crypto, policy, prompt-budget, G8 IR, and write-target helpers, keeping benign read-only fast-path medians at `<= 19.0 ms`.
- **Hooks vs PATH Shims vs OS Sandboxes**:
  - **Native Hooks (`vesper install-hooks`)**: Intercept tool calls directly inside Claude Code, Antigravity, or `--protocol generic` orchestrators ([docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)).
  - **PATH Shims (`vesper activate --preset recommended`)**: Intercept PATH-resolved invocations of 13 write commands (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`) with an inline SHA-256 drift gate. Shims do not intercept absolute paths like `/bin/rm` or in-process calls like Python `os.remove()`.
  - **OS Sandboxes (`HealArbiter`)**: Runs 4-gate isolated `git worktree` verification inside macOS Seatbelt (`sandbox-exec`) or Linux `bubblewrap` (`bwrap`) with anti-test-tampering `immutable_paths`. In `--mode unattended`, a failed live sandbox probe fails closed by default (`--sandbox-fallback auto`).
- **Static-Analysis Script Boundary**: Inline `python -c`, heredocs, here-strings, and literal pipes are analyzed statically by `redline_guard.py`. External script files on disk are not traced at runtime; protect sensitive scripts by listing them in `guarded_script_patterns` inside `.vesper/protected_paths.json` (requiring interactive approval or a signed `run_guarded_script` G6 envelope matching exact SHA-256 bytes).
- **G6 Unlock Keys**: Prefer asymmetric `ssh-ed25519` (human-held offline private key) over shared-environment HMAC secrets for production G6 unlocks.
- **Unverified Release-Host Configurations (macOS)**: Live Linux `systemd` (`systemd-analyze verify`) and Linux `BubblewrapSandboxRunner` detection run in GitHub Actions `ubuntu-latest` CI. Live kernel `bwrap --unshare-net` execution requires unprivileged user namespaces on Linux; upstream `srt` binaries, nested `sandbox-exec rc=71` containers, and live Claude Code host sessions remain explicitly unverified on the macOS release host.

---

## Mental Model & Layer 2.5 Architecture

- **LLM** (Claude / GPT / Gemini) = Engine
- **Layer 2 (AI Coding Agent Hosts: Claude Code, Codex CLI, Cursor, Antigravity, Generic Hooks)** = Steering wheel and chassis (native approval and Auto Mode preserved, zero vendor lock-in)
- **Layer 2.5 (VesperOS — Local Bidirectional Chokepoint Customs)**:
  - **Downward Outbound Customs (`vesper-guard` / `python/03_guards`, `<= 2.5 ms` Rust, `68/68` parity)**: Deterministic G1-G8 and `Stop` inspection before OS execution with **Zero Command Mangling** (`Allow` and `Neutral` emit `0` `updatedInput` mutations so host approval flows never break), 13-utility write + PAX/ZIP Zip-Slip and symlink defense, and monotonic prompt-budget ceilings.
  - **Upward Return Customs (`vesper-ctx` / `python/02_kernel`, `30/30` parity, `< 1.0 ms` Dual-FTS5)**: Lossless output folding (`>= 4 KB` or `>= 80` lines -> `<= 1.4 KB` pinned diagnostics + `[...elided Lx-Ly...]`), storing both `exit 0` and non-zero runs in SHA-256 CAS with `< 1.0 ms` `porter`+`trigram` RRF `vesper search`, exact `vesper page` readback, 4 unconditional passthrough locks, and 3rd-identical-failure `exit 125` retry circuit breaking.
  - **Speculative Capability Transactions (`crates/vesper/src/vtx` / `python/02_kernel/vtx_portable.py`, `12/12` parity)**: Ephemeral macOS Seatbelt capability isolation (`macos_seatbelt`) with honest portable CoW transaction gating (`portable_tx_gate`), `L0` read-only runs with `0 B` undo staging, `L1` APFS `clonefile(2)` CoW staging pruned to `O(|Delta|)` changed files (`DAR = 1.0x`), blast-radius auto-abort (`exit 70`), `19+1` MVCC human-edit preservation (`UNDONE_PARTIAL_MVCC`, `--dry-run`, conflict diff disclosure, `--verify-cmd` `deliverable_ready` gate, `--depends-on` `exit 75`), and unified CAS two-priority causal anchor folding.
  - **Shared `vesper-core` Spine + Tactical & Evolution Surfaces (`python/07_context`, `python/08_evolve`, `vesper-hud`, `python/04_cockpit`)**: `O_NOFOLLOW` `0600` atomic I/O, SHA-256 CAS `blobs/`, SQLite WAL `state.sqlite`, `events.jsonl`, Zero-ACE `PolicyIR`, `vesper up` (`< 5 s` 7-day waste & redacted near-miss audit + 3 sandbox drills), `vesper card`/`gain` (cache-honest `1.0x`/`0.10x` dark SVG ledger), `vesper xray`/`slim`, `vesper ui` (5-lock `127.0.0.1` read-only cockpit), and `vesper evolve`/`council`.
- **Layer 3 (Local OS Processes, Filesystem & Context Window)** = macOS / Linux processes and PATH shims, Git workspace and protected files, zero-network Cargo lock (`deny.toml`), and model context / 5h quota budget.

Strictly built on **macOS / Linux + Git + Python 3.9+ stdlib** (`requires = []`, `dependencies = []`) and an offline **zero-network Rust workspace**. No vendor lock-in, no background daemon required, no cloud telemetry.

### Core Modules & Experimental Extensions

| Layer | Directory | Contents |
| :--- | :--- | :--- |
| **Guardrails & Arbitration** | `python/03_guards/` | `redline_guard` (`_redline_ast`, `_redline_crypto`, `_redline_g3`, `_redline_g8`, `_redline_policy`, `_redline_prompt_budget`, `_redline_write_targets`), `activation_manager`, `hardening_manager`, `shim_generator`, `heal_arbiter`, `undo_journal` (10-min snapshots + 30-day same-volume tombstones), `escalation_triage`, `evolution_guard`, `privacy_lint`, `doc_parity_lint`, `fast_verify` |
| **Kernel & Contracts** | `python/01_contracts/`, `python/02_kernel/` | 11 JSON schemas & runtime lock contracts (`builtin_mechanical_catalog.json`), `_cli_handlers`, `ledger_spine` (`up`/`down` + `ledger.jsonl`), `vtx_portable` (`vesper tx` portable CoW & MVCC engine), `output_pager` (`exec`/`page`/retry breaker/skill & rule slimmers), `adapters`, `constitution_compiler`, `fast_scan_cache` |
| **Context X-Ray & Slimmer** | `python/07_context/` | Zero-write 3-ledger `context_xray` (disk static, optional session telemetry, recoverable preview + SVG card) and SHA-256 conserved `memory_slimmer` |
| **Self-Evolution & Council** | `python/08_evolve/` | `poteto_loop` (`ruminate`, `ablate`, `principles`, `init`) and zero-key anti-recursion `model_council` (`models`, `ask`, `review`) |
| **Cockpit** | `python/04_cockpit/` | `cockpit_server` (127.0.0.1 5-lock read-only UI & `--export-html`) |
| **Rule Source & Engines** | `python/00_constitution/`, `python/05_engines/`, `python/06_playbooks/` | `redlines.json`; prompt-to-code `rule_receipt`, `rule_crystallizer`, `_rule_lexicon`, `mutation_tester`; `prompt_to_code_extraction.md` |
| **Rust Workspace & Conformance** | `crates/`, `conformance/`, `contrib/labs/` | Zero-network Rust `0.0.16` Cargo workspace (`vesper-core`, `vesper-guard`, `vesper-ctx`, `vesper-hud`, `vesper` + `deny.toml`); 6 black-box JSON suites (`173/173` conformance vectors: `68` `hook_guard` with optional strict Rust hook comparison, `30` `pager_exec` with `--rust-pager` verification, `32` `policy_ir`, `17` `cockpit_http`, `14` `ablate_scoring`, and `12` `vtx`); archived early prototypes (`contrib/labs/`) |

---

## Zero-Dependency Install (uv / pipx / Source)

Both build (`requires = []`) and runtime (`dependencies = []`) use only Python stdlib. The wheel installs into an isolated `vesper_os/` namespace so `vesper doctor` scans only packaged core files (`62` files, excluding `contrib/`, `crates/`, and `conformance/`).

- **Python Wheel (`uv tool install` / `pipx` / `pip`)**: Ships the 100% Python stdlib runtime (`<= 19.0 ms` `-B -S` guard, `vesper up` 2-drill onboarding and 13-command shim setup, `vesper ui`, `vesper xray`/`slim`, `vesper evolve`/`council`, `vesper rules`, plus pure-stdlib fallbacks for `vesper card`/`gain` and SQLite FTS5 `vesper search`).
- **Offline Rust Binary (`cargo build --release --offline` -> `target/release/vesper`)**: Adds the `<= 2.5 ms` native Rust G1-G8 zero-mangling hook (`target/release/vesper hook <host>`), SHA-256 CAS + Dual-FTS5 indexing `exec`/`page` and `< 2.0 ms` `search`, and the `< 5 s` 7-day transcript waste & near-miss audit:

```sh
cargo build --release --offline
target/release/vesper up --sessions-dir /path/to/sessions --days 7 --json
```

```sh
# Option A: Install pinned v0.0.16 release from GitHub with uv
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v0.0.16

# Option B: Clone locally and install offline
git clone https://github.com/vanceship/vesper-os.git
cd vesper-os
uv tool install --no-build-isolation .
# or:
pipx install --pip-args="--no-build-isolation --no-deps" .

# Option C: Run directly from source (Python 3.9+ and Git)
PYTHONDONTWRITEBYTECODE=1 python3 -B python/vesper.py
```

---

## Hook Integration & Zero-Idle Timers

Adopt `redline_guard` standalone in under a minute without enabling any other layer. See [`docs/HOOK_PROTOCOL.md`](docs/HOOK_PROTOCOL.md) for the client-neutral wire contract:

```sh
# Preview or atomically merge Claude Code, Antigravity, or generic hook configs
vesper install-hooks --client claude-code --dry-run
vesper install-hooks --client claude-code --output /path/to/settings.json
vesper install-hooks --client generic --dry-run

# Validate custom protected_paths.json policy and sign an offline G6 unlock envelope
vesper policy validate .vesper/protected_paths.json --json
vesper sign-envelope --input ./draft_envelope.json --alg ssh-ed25519 --key-id human-ops --key-file /path/to/id_ed25519 --output ./signed_envelope.json

# Generate macOS launchd or Linux systemd zero-idle event-tick scheduler templates
vesper emit-timer --target launchd --interval 300 --state-dir /path/to/vesper-state
vesper emit-timer --target systemd --interval 300 --state-dir /path/to/vesper-state --output /path/to/units_dir
```

---

## CLI Quick Reference

```sh
# 1. Onboarding, cockpit, and doctor checks
vesper
vesper up --json
vesper up --activate --preset recommended --json
vesper ui --port 0 --idle-timeout 1800
vesper ui --export-html /tmp/cockpit.html --json
vesper doctor --json && vesper doctor --require-active --json
vesper down --json

# 2. VTX speculative transactions, output paging, retry breaker, Dual-FTS5 search, and tactical card
vesper tx run -- pytest -q
vesper tx run --tier L0 -- git status
vesper tx undo <TX_ID> --dry-run
vesper tx undo <TX_ID> --verify-cmd "pytest -q" --json
vesper tx read <TX_ID> --lines 1:80 --verify
vesper tx status --limit 10 --json
vesper exec -- pytest -q
vesper page <PAGE_ID> --lines 1:80
vesper page <PAGE_ID> --grep FAILED
vesper search "migration checksum"
vesper card --svg /tmp/vesper_card.svg && vesper gain --json

# 3. Context X-Ray and reversible memory, skill, and 4-client rule slimmers
vesper xray . --share --svg context_card.svg
vesper slim memory MEMORY.md --plan && vesper slim memory MEMORY.md --apply
vesper slim skills .agents/skills --all-non-dmi --plan
vesper slim rules --spec rules.json --targets claude,codex,cursor,gemini --plan
vesper slim status --json && vesper slim undo --latest

# 4. Poteto self-evolution trio and multi-model CLI council
vesper evolve init --workspace .
vesper evolve ruminate --sessions-dir ~/.claude/projects --json
vesper evolve ablate --rule-file rule.md --tasks-file tasks.json --pack-dir /tmp/pack --json
vesper evolve principles --workspace . --json
vesper council models --json
vesper council ask --models claude,codex --prompt "Check edge cases" --json
vesper council review --diff patch.diff --author-vendor anthropic --require-heterogeneous --json

# 5. Guardrails, mechanical displacement receipt, prompt-to-code rules, hardening, and rollback
vesper rules && vesper rules scan --diff
vesper rules --svg /tmp/vesper_rules.svg
vesper rules scan AGENTS.md --repo . --json
vesper rules apply --spec specs/no_env.json --no-source --repo . --ledger .vesper/rule_ledger.json --json
vesper rules promote --ledger .vesper/rule_ledger.json --rule-id RULE-FORBID-PATH-001 --gate-receipt /tmp/r.json --json
vesper harden --level immutable --json && vesper audit --json
vesper heal --repo /path/to/repo --finding /path/to/finding.json --immutable-path "tests/**" --mode unattended --json
vesper undo snapshot --target /path/to/draft.md --json
```

---

## Local Verification, CI & Contributing

GitHub Actions tests Python `3.9` on `ubuntu-24.04` and Python `3.11` and `3.12` on `ubuntu-latest`, covering the core and archived lab unit suites, `privacy_lint`, `doc_parity_lint`, `vesper doctor`, offline zero-dependency wheel install (`62` files), pure-English doc and CLI lint, and Linux `systemd` unit generation. See [the CI workflow](.github/workflows/ci.yml).

```sh
# 1. Multi-core tiered verification runner (< 5s Tier 0 static/docs, Tier 1 dev/QA, Tier 2 dual-Python + cold wheel)
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 0 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 1 --json

# 2. Or run core, archived lab, conformance, privacy, and doc-parity gates individually
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s contrib/labs/tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/privacy_lint.py --root . --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/doc_parity_lint.py --root . --json
```

- Release history: [CHANGELOG.md](CHANGELOG.md).
- Client-neutral hook wire spec and adapter guide: [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md).
- Issues, discussions, and Pull Requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
- Python is released under the [MIT License](LICENSE). The Rust workspace declares Apache-2.0 in its Cargo manifest.
