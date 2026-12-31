# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v2.1.0` · `100% Python Stdlib` · `Zero Runtime & Build Dependencies` · `Host-Agnostic` · `Local-First` · `MIT License` · [Changelog](CHANGELOG.md) · English | [简体中文](README.zh-CN.md)

> Inspect your startup context tax in 10 seconds with zero disk writes (`vesper xray --share --svg card.svg`), offload bloated `MEMORY.md` entries with 100% verbatim SHA-256 conservation and atomic undo (`vesper slim memory MEMORY.md --plan|--apply` + `vesper slim undo`), and bolt zero-dependency deterministic guardrails, **G8 Zero-ACE Declarative IR Runtime Enforcement**, and a **Token-Saving Prompt-to-Code Ratchet** onto Claude Code, Codex, Cursor, Antigravity, or any agent client (`--protocol generic` + `vesper activate --preset recommended` / `vesper harden` / `vesper audit`).

```sh
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v2.1.0
# 1. 10-second zero-write Context X-Ray receipt + share-safe dark SVG card:
vesper xray . --share --svg context_card.svg
# 2. 100% lossless memory slimming (plan-first, SHA-256 byte conservation, conflict-safe undo):
vesper slim memory MEMORY.md --plan
vesper slim memory MEMORY.md --apply
vesper slim undo --latest
# 3. Validate policy, activate 13-command write shims with inline SHA drift gate, harden & audit:
vesper policy validate .vesper/protected_paths.json --json
vesper activate --preset recommended --policy .vesper/protected_paths.json --mode interactive --json
vesper harden --level immutable --json && vesper audit --json
# 4. Crystallize English/Chinese prompt rules or pure specs into Zero-ACE G8 runtime IR:
vesper rules scan AGENTS.md --json
vesper rules apply --spec specs/no_env.json --no-source --repo . --ledger .vesper/rule_ledger.json --receipt-out /tmp/r.json --json
vesper rules promote --ledger .vesper/rule_ledger.json --rule-id RULE-FORBID-PATH-001 --gate-receipt /tmp/r.json --json
```

![VesperOS Architecture](docs/architecture-16x9.png)

<details>
<summary>Vertical Architecture Diagram (3:4)</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS Vertical Architecture Diagram" width="600">
</p>

</details>

---

## 10-Second Context X-Ray & Lossless Memory Slimmer (`v2.1.0`)

Before adding more guardrails or editing prompts blindly, inspect exactly what your agent loads on Turn 0 and shrink overgrown `MEMORY.md` files without losing a single byte:

1. **Zero-Write Context X-Ray (`vesper xray`)**: Strictly read-only and offline (zero network stdlib imports, zero secret-file reads). Separates **exact disk bytes** (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `GEMINI.md`, `SOUL.md`, `MEMORY.md`, symlink-deduplicated `SKILL.md` descriptions with `disable-model-invocation` classification, and key-only MCP server counts) from **heuristic token estimates**, **optional local Claude Code / Codex JSONL session counters** (`billed_tokens: "unavailable"` when absent), and **recoverable previews** (bloat score `0-100`, grade `A+` to `F`, duplicate rules, KV-cache breakers, unresolved local links). Pass `--share` to strip all paths, usernames, and repo names, and `--svg card.svg [--svg-aspect 16:9|4:5]` to render a standalone share-safe dark SVG card.
2. **100% Lossless Memory Slimmer (`vesper slim`)**: Plan-first (`--plan` default, zero writes) offloader supporting both dated bulleted lists and `## Section` Markdown files. Automatically pins `<!-- vesper:pin -->`, `[PIN]`, and hard-constraint rules (`NEVER`, `MUST`, `CRITICAL`, `FORBIDDEN`, `DO NOT`, `REDLINE`, `SECRET`, and CJK hard-rule tokens) in resident context, appends non-pinned heavy entries verbatim into `memory/offloaded_*.md`, proves byte-for-byte SHA-256 conservation on disk before touching `MEMORY.md`, records a `0700`/`0600` transaction journal, and enforces conflict-safe `vesper slim undo --latest` (refusing overwrite if post-apply edits exist unless `--force`). When the G5 prompt-budget ratchet blocks a `MEMORY.md` edit, its deny contract now points directly to `vesper slim memory <target> --plan`.

```sh
# Diagnose startup bloat with zero writes and export a share-safe 16:9 SVG card
vesper xray . --share --svg context_card.svg

# Preview exact diff and non-resident offload list without touching disk
vesper slim memory MEMORY.md --target-bytes 3500 --plan

# Apply atomically (verifies cold-file SHA-256 conservation before updating MEMORY.md)
vesper slim memory MEMORY.md --target-bytes 3500 --apply

# Inspect journal or roll back cleanly to exact pre-apply bytes
vesper slim status --json
vesper slim undo --latest
```

---

## Token-Saving Prompt-to-Code Ratchet (30-Second Walkthrough)

Every byte you keep inside `AGENTS.md`, `CLAUDE.md`, `SOUL.md`, `MEMORY.md`, or `SKILL.md` is re-paid in prompt tokens on every single turn—and splitting 1 bloated file into 10 linked Markdown files still inflates the loaded prompt closure. VesperOS `v1.7.0` ships a 100% zero-LLM, pure-stdlib ratchet that shrinks prompts permanently without ever losing a rule:

1. **Ratchet Blocks Growth (`[G5:PROMPT_BUDGET_EXCEEDED]`)**: Set `prompt_budgets` (workspace-relative or global absolute/`~/` keys) and `prompt_closure_budget` in `.vesper/protected_paths.json` (plus optional `allow_flat_rewrite` for `O == B` and `closure_scan_roots` for bounded `**` globs). Evaluated under an exact 3x4 truth table (`ALLOW_NOOP`, `ALLOW_UNDER_BUDGET`, `ALLOW_SHRINK`, `ALLOW_FLAT_OPT_IN`, `DENY_BUDGET_EXCEEDED`, `DENY_RATCHET_GROWTH`, `DENY_RATCHET_FLAT_AT_BUDGET`, `DENY_RATCHET_FLAT_OVER_BUDGET`): true no-ops and strict shrinks are always allowed (zero deadlock), growth or over-budget flat edits—or spilling bloat across linked `[sub](./sub.md)`, `@./sub.md`, or `include: sub.md` files—are denied with a machine-readable JSON compile contract, and an XDG-isolated G6-protected 2-bounce circuit breaker (`COOLDOWN_DEFER`) stops retry loops.
2. **Rule Conservation Lock (`[G5:RULE_EVAPORATION_BLOCKED]`)**: Tracked mechanical rules cannot be deleted from prose until their compiled validator is `status: "verified"` on disk (exact SHA-256 + existing tests) or unlocked with a signed `retire_prompt_rule` G6 envelope; subjective prose marked `protected_judgment: true` is conserved the same way.
3. **`scan -> compile -> mutate -> verify -> gate -> shrink -> report`**:

```sh
# 1. Partition bloated prompt clauses into mechanical (codifiable) vs judgment (kept as prose)
vesper rules scan AGENTS.md --repo . --json

# 2. Compile a mechanical spec into a 0-token stdlib validator + independent unittest suite
vesper rules compile --spec specs/no_env.json --rule-id RULE-001 \
  --validator-out validators/check_no_env.py --test-out tests/test_check_no_env.py \
  --source-file AGENTS.md --line-start 4 --line-end 5 --repo . --json

# 3. Reject hollow stubs and weak tests via pure-stdlib AST mutation testing (>= 80% kill score)
vesper rules mutate --validator validators/check_no_env.py --test tests/test_check_no_env.py --min-score 0.80 --repo . --json

# 4. Run combined drift + AST mutation + anti-test-tampering gate (defaults to HOLD / NO-AUTO-MERGE)
vesper rules gate --ledger .vesper/rule_ledger.json --repo . --mode unattended --json

# 5. Shrink AGENTS.md (ratchet allows strict shrink!) and quantify recurring token savings
vesper rules report --ledger .vesper/rule_ledger.json --baseline-bytes 8192 --repo . --json
```

See [`06_playbooks/prompt_to_code_extraction.md`](06_playbooks/prompt_to_code_extraction.md) for the full pipeline guide.

---

## Mental Model & Positioning

- **LLM** (Gemini / Claude / GPT) = **Engine**
- **Local agent client / orchestrator** (Claude Code, Antigravity, Codex CLI, etc.) = **Steering wheel & chassis**
- **VesperOS** = **ABS brakes, airbags, dashcam, and auto start-stop system** bolted on the outside

### What It Is Built On

- Strictly **OS (macOS / Linux) + Git + Python 3.9+ stdlib** (`requires = []`, `dependencies = []`).
- **Not built on top of Antigravity, Orca, or any single vendor or framework.** Agent clients are interchangeable upper-layer adapters connected via `HookProtocolAdapter`.

### Who It Is For (and Not For)

- **For**: Heavy solo developers, indie builders, and tinkerers running unattended, overnight, or multi-lane local AI coding workflows who need hard deterministic boundaries—instead of prompt promises—before letting agents run unsupervised.
- **Not for**: Casual web-chat users, or cloud enterprise multi-tenant orchestration platforms.

---

## Core Flagship Quartet (Main Track)

| Module | Path | Deterministic Capabilities |
| :--- | :--- | :--- |
| **`redline_guard`** | `03_guards/redline_guard.py` (`_redline_ast.py`, `_redline_crypto.py`, `_redline_policy.py`, `_redline_prompt_budget.py`, `_redline_g8.py`, `_redline_write_targets.py`, `hardening_manager.py`) | G1–G8 + `Stop` anti-hand-off hook guard; lazy-loaded **G8 Zero-ACE Declarative IR runtime evaluator** (`_redline_g8.py`, evaluating verified pure-data IR directly with zero runtime execution of `validators/*.py`), **13-command exact write-target & Zip-Slip extractor** (`_redline_write_targets.py`, `os.walk == 0`), **inline zero-TOCTOU SHA drift gate** (`defense_manifest.json`), auto-G6 defense set self-protection, reversible WAL-journaled `vesper harden`/`unharden`, and one-shot `vesper audit`; lazy-loaded `shlex` + `ast` analyzer closing inline `python -c`, heredoc (`<<`/`<<-`), here-string (`<<<`), input redirection (`<`), and pipe blind spots; lazy-loaded **Prompt-Budget Closure Ratchet, Rule Conservation Lock (`retire_prompt_rule`), and 2-Bounce Circuit Breaker (`COOLDOWN_DEFER`)**; fail-closed `ssh-ed25519` / `hmac-sha256` cryptographic G6 unlock verification; tri-protocol native support for **Claude Code Hooks**, **Antigravity**, and **`--protocol generic`** ([Hook Protocol & Adapter Guide](docs/HOOK_PROTOCOL.md)); `-B -S` cold start kept **`<= 19.0 ms`** on benign read-only fast paths. |
| **`heal_arbiter`** | `03_guards/heal_arbiter.py` | 4-gate isolated `git worktree` verification (`base must fail -> patch must pass -> regression must pass -> revert must re-fail`) with **anti-test-tampering `immutable_paths` enforcement** (union of arbiter-level `--immutable-path` + `finding.immutable_paths`, verified pre- and post-apply before `verify_cmd`, rejecting tampered tests with `PATCH_TOUCHES_IMMUTABLE`) and platform-native live-probed no-network + credential-directory read-only/write-deny sandboxing (**macOS Seatbelt `sandbox-exec`** and **Linux `bubblewrap` (`bwrap`)**); fails closed automatically in unattended mode (`--sandbox-fallback auto\|fail-closed\|allow-unsafe`, `--mode auto\|interactive\|unattended`, `--runner auto\|seatbelt\|bwrap\|srt`, `--allow-network`). |
| **`event_kernel`** | `02_kernel/event_kernel.py` | $0 deterministic sensor/hook tick scheduler with cooldown, deduplication, and batch aggregation; strict zero-LLM-idle guarantee (`should_wake=false` when quiet), `<= 500 B` UTF-8 wake payload, and `vesper emit-timer` for `launchd` / `systemd`. |
| **`undo_journal`** | `03_guards/undo_journal.py` | macOS APFS `cp -c` (cross-volume/Linux `copy2` fallback) 10-minute TTL instant rollback journal with SHA-256 verification, plus an in-place **30-day same-volume tombstone mode** (6 hard locks: `ephemeral_roots` default-deny, sovereign data & `.vesper-keep` guard, `st_dev` enforcement, symlink refusal, write-ahead `fsync` ledger, and restore collision guard); `GitVcsUndoAdapter` separates read-only `verify_checkpoint()` from explicit worktree `restore_checkpoint(paths=..., force=...)`. |
| **`evolution_guard`** | `03_guards/evolution_guard.py` | Offline self-evolution guard with 4 hard brakes: host-injected heterogeneous multi-vendor council receipt verification, frozen hot-path lock with single-use signed unlock envelopes & SQLite WAL nonce ledger, canonical-target anti-loop circuit breaker (opens at `>= 2` consecutive failures), and 1-card 3-line morning digest (default `HOLD / NO-AUTO-MERGE`). |

### Also Included in `02_kernel/` & `03_guards/`

- `02_kernel/constitution_compiler.py`: Single-source JSON constitution compiler with strict byte budgets and 1-byte drift verification.
- `02_kernel/fast_scan_cache.py`: SQLite WAL content-addressed incremental scan cache with anti-false-green checks.
- `02_kernel/brain_db.py` & `02_kernel/compiler_6op.py`: SQLite WAL single-database ledger and deterministic 6-operator pipeline.
- `03_guards/privacy_lint.py`: Day-0 zero-privacy scanner blocking personal paths, secrets, and optional plaintext or SHA-256 blocklists.
- `03_guards/escalation_triage.py`: G7 human-attention firewall that routes routine self-healing away from human interruption.
- `02_kernel/adapters.py`: `GitVcsUndoAdapter`, `MacOsSandboxExecRunner`, Linux `BubblewrapSandboxRunner`, `default_sandbox_runner()`, `SrtSandboxRunnerAdapter`, and pure-stdlib cgroup v2/v1 + host memory worker-budget helpers (`recommended_max_workers`).
- `pyproject.toml`: Pure-stdlib PEP 517/660 build backend with zero build or runtime dependencies.

---

## Experimental / Personal-Lab Extensions & Honest Boundaries

The following modules live in the repository as personal-lab prototypes or reserved slots and are intentionally separated from the core flagship quartet:

- **`05_engines/rule_crystallizer.py`, `05_engines/mutation_tester.py` & `06_playbooks/prompt_to_code_extraction.md`**: Zero-LLM deterministic prompt-to-code rule scanner, 6-kind declarative compiler, pure-stdlib AST hollow-validator linter & single-site mutation tester (`>= 80%` kill gate), drift verifier, and token-savings reporter (`vesper rules {scan,compile,mutate,verify,gate,report,hash-slice}`), detecting 1-byte `SOURCE_LINE_DRIFT` and `VALIDATOR_CODE_DRIFT`, preserving `non_codifiable_reason` prose rules, enforcing `test_paths` as mandatory `immutable_paths` in `HealArbiter`, and emitting a `HOLD / NO-AUTO-MERGE` morning digest.
- **`05_engines/jit_crystallizer.py`**: Standalone SQLite WAL (`0600`) JIT incremental crystallizer (`vesper jit {observe,promote,check,deopt,run,status}`) with fail-closed zero-token `REUSE_RECEIPT` verification and automatic `DEOPT_FALLBACK` + Immunity Bank recording.
- **`05_engines/tournament_arena.py`**: Standalone offline APFS CoW (`cp -cR` / symlink-safe `copytree` fallback) 2-implementer vs 2-adversarial-oracle + JSONL Immunity Bank machine judge (`vesper tournament {run,immunity-list,immunity-add}`).
- **`04_cockpit/intent_compiler.py`**: Deterministic rule-based routing prototype (currently Chinese-keyword/rule oriented, not a general multilingual NLU model).
- **`05_engines/knowledge_graph.py`**: Lightweight SQLite FTS5 local Markdown index & 1-hop recall (no vector embeddings or graph DB).
- **`05_engines/nightwatch_racer.py`**: 5-lane blind-race runner with real `ProcessPoolExecutor` isolation for subprocess `command` lanes and per-lane `SIGKILL` timeout/crash isolation (legacy unpicklable closures fall back to `inprocess_fallback`).
- **`JjVcsUndoAdapter`** (`02_kernel/adapters.py`): Experimental reserved slot (methods raise `NotImplementedError`).

### Production Key-Isolation, Script Boundary & Sandbox Caveats

- **Static-Analysis Boundary & `guarded_script_patterns`**: Inline `python -c`, heredoc, here-string, and literal pipe code is analyzed statically by `redline_guard.py`; external script files on disk are **not** traced at runtime. Declare `guarded_script_patterns` in `.vesper/protected_paths.json` to require interactive confirmation (`ask` / `force_ask`) or unattended denial (`deny`) unless unlocked by a signed `run_guarded_script` G6 envelope matching the exact script file SHA-256 bytes.
- **Command Shim Boundary (`vesper install-shims`)**: Generated POSIX shims intercept PATH-resolved command invocations only (not absolute paths like `/bin/rm` or in-process calls like `os.remove()`).
- **G6 Unlock Keys & Custom Protected Paths**: For G6 protected-path unlocks in production, strongly prefer asymmetric `ssh-ed25519` (human-held offline private key) over shared-environment HMAC secrets. Optional custom rules in `<cwd>/.vesper/protected_paths.json` (or `VESPER_PROTECTED_PATHS_FILE`) are strictly additive, self-protected against unapproved edits/renames/deletes, and fail closed (`[G6:PROTECTED_PATHS_POLICY_INVALID]`) on symlink/oversize/malformed policy files.
- **HealArbiter Sandbox Auto-Probe & Unattended Fail-Closed**: `HealArbiter` auto-selects `MacOsSandboxExecRunner` (macOS) or `BubblewrapSandboxRunner` (Linux) and performs a cached live probe. In **unattended mode** (`--mode unattended` or `VESPER_RUN_MODE=unattended`), a failed live sandbox probe (nested `sandbox-exec rc=71` or missing Linux `bwrap`/userns) now **fails closed** by default (`--sandbox-fallback auto`). Pass `--sandbox-fallback fail-closed` to require fail-closed everywhere, or `--sandbox-fallback allow-unsafe` / `--allow-network` to explicitly opt out.
- **Container Memory Awareness**: `02_kernel/adapters.py` reads Linux cgroup v2 (`memory.max`) / v1 (`memory.limit_in_bytes`) and host physical memory (`recommended_max_workers`) so `nightwatch_racer` avoids container OOMs by default and `vesper doctor --json` reports platform sandbox and memory budgets truthfully.

### Explicit Unverified Boundaries on Release Host (macOS)

The following host configurations are covered by GitHub Actions Linux CI (`ubuntu-latest`) or remain explicitly unverified on the local macOS release host:

- Live Linux `systemd` (`systemd-analyze verify`) and Linux `BubblewrapSandboxRunner` detection run in GitHub Actions `ubuntu-latest` CI; live kernel `bwrap --unshare-net` execution requires a Linux host/container that permits unprivileged user namespaces (macOS release host verifies `BubblewrapSandboxRunner` via mocked probes and argv contract tests).
- Real upstream `anthropics/sandbox-runtime` (`srt`) binary.
- Restricted nested-sandbox containers where `sandbox-exec` returns `rc=71`.
- Live Claude Code host session hook mounting.

---

## Zero-Dependency Install (uv / pipx / Source)

Both build (`requires = []`) and runtime (`dependencies = []`) are 100% stdlib-only. The package installs into an isolated `vesper_os/` namespace so `vesper doctor` scans only packaged files rather than `site-packages`.

```sh
# Option A: Install pinned release directly from GitHub with uv (zero third-party deps)
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v2.1.0

# Option B: Clone locally and install offline with uv or pipx
git clone https://github.com/vanceship/vesper-os.git
cd vesper-os
uv tool install --no-build-isolation .
# or:
pipx install --pip-args="--no-build-isolation --no-deps" .

# Option C: Run directly from source (Python 3.9+ & Git)
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json
```

---

## 1-Minute Hook Integration (Claude Code, Antigravity & Generic Protocol)

Adopt `redline_guard` standalone without deploying any other layer. One command generates or safely merges `PreToolUse` / `Stop` / `UserPromptSubmit` / `PreInvocation` hook configs using `-B -S` for sub-20 ms cold starts. See [`docs/HOOK_PROTOCOL.md`](docs/HOOK_PROTOCOL.md) for the client-neutral wire contract and adapter guide:

```sh
# 1. Preview generated Claude Code hooks JSON (never edits home directories automatically)
vesper install-hooks --client claude-code --dry-run

# 2. Safely merge into a target settings.json (preserves existing plugins via atomic replace)
vesper install-hooks --client claude-code --output /path/to/settings.json

# 3. Emit the client-neutral generic hook descriptor JSON (for Cursor, Codex, or custom orchestrators)
vesper install-hooks --client generic --dry-run

# Also supports Antigravity hook format
vesper install-hooks --client antigravity --dry-run
```

To lock project-specific files or govern sensitive external scripts under G6 cryptographic unlock requirements without modifying built-in constitution rules, place a `.vesper/protected_paths.json` file in your workspace (or point `VESPER_PROTECTED_PATHS_FILE` to it; schema in `01_contracts/protected_paths.schema.json`):

```json
{
  "schema_version": "1.0",
  "protected_paths": ["deploy/prod/k8s.yaml"],
  "protected_basenames": ["billing_rules.py"],
  "protected_dir_segments": ["migrations"],
  "protected_globs": ["**/*.tfstate"],
  "guarded_script_patterns": ["promote.py", "scripts/deploy_*.sh"]
}
```

For clients without native hook APIs, generate fail-closed POSIX PATH shims (intercepts PATH-resolved commands only, not `/bin/rm` or `os.remove()`):

```sh
vesper install-shims rm git --policy .vesper/protected_paths.json --mode unattended --output-dir /path/to/vesper-shims
export PATH="/path/to/vesper-shims:$PATH"
```

A reference configuration template is also kept in `03_guards/redline_guard_hooks.json`. To sign an offline G6 protected-path unlock envelope:

```sh
# SSH Ed25519 offline signing (recommended for production; uses host ssh-keygen -Y sign)
vesper sign-envelope --input ./draft_envelope.json --alg ssh-ed25519 --key-id human-ops --key-file /path/to/id_ed25519 --output ./signed_envelope.json

# HMAC-SHA256 offline signing (reads secret from VESPER_ENVELOPE_HMAC_KEY or --key-file; never echoes key)
vesper sign-envelope --input ./draft_envelope.json --alg hmac-sha256 --key-id human-ops --output ./signed_envelope.json
```

---

## Zero-Idle Scheduler Templates (`vesper emit-timer`)

Generate macOS `launchd` (`.plist`) or Linux `systemd` (`.service` + `.timer`) templates that run `event-tick` on a schedule and wake an LLM only on high-signal events (never writes to `~/Library/LaunchAgents` or `/etc/systemd/` automatically):

```sh
# Print macOS launchd plist to stdout (or pass --output /path/to/local.vesper.event-tick.plist)
vesper emit-timer --target launchd --interval 300 --state-dir /path/to/vesper-state

# Write Linux systemd .service and .timer files into a target directory
vesper emit-timer --target systemd --interval 300 --state-dir /path/to/vesper-state --output /path/to/units_dir
```

---

## CLI Quick Reference

```sh
# 1. One-shot health check & strict active-protection enforcement
vesper doctor --json
vesper doctor --require-active --json
vesper policy validate .vesper/protected_paths.json --json
vesper activate --policy .vesper/protected_paths.json --mode interactive --json
eval "$(vesper activate --print-env)"
vesper activate --dry-run --persist-hint
vesper deactivate --json

# 2. End-to-end synthetic 5-layer walkthrough (generates offline cockpit.html)
vesper --state-dir /path/to/vesper-state nightwatch-demo --out /path/to/demo-output --json

# 3. 4-gate isolated git worktree self-healing arbitration with anti-test-tampering lock (alias: `vesper heal`)
vesper heal --repo /path/to/target-repo --finding /path/to/finding.json --immutable-path "tests/**" --runner auto --sandbox-fallback auto --mode unattended --json

# 4. 10-minute instant rollback journal
vesper --state-dir /path/to/vesper-state undo snapshot --target /path/to/draft.md --json
vesper --state-dir /path/to/vesper-state undo restore --action-id <ACTION_ID> --json

# 5. G7 human-attention firewall triage & audit summary
vesper triage --role worker --text "Completed routine schema backfill and offline checks, ready to verify" --json

# 6. Constitution drift check / 1,000-file scan cache benchmark / single event tick
vesper compile-rules --sample --dry-run --json
vesper scan-cache-bench --json
vesper --state-dir /path/to/vesper-state event-tick --json

# 7. Zero-LLM multilingual prompt-to-code ratchet pipeline & fail-closed PATH shims
vesper rules scan AGENTS.md --repo . --json
vesper rules init-spec --kind forbid_path --output specs/rule.json --json
vesper rules apply --spec specs/rule.json --repo . --ledger rule_ledger.json --json
vesper rules compile --spec specs/rule.json --rule-id RULE-001 --validator-out validators/check.py --test-out tests/test_check.py --repo . --json
vesper rules mutate --validator validators/check.py --test tests/test_check.py --min-score 0.80 --repo . --json
vesper rules verify --ledger rule_ledger.json --repo . --json
vesper rules gate --ledger rule_ledger.json --repo . --mode unattended --json
vesper rules report --ledger rule_ledger.json --baseline-bytes 8192 --repo . --json
vesper rules hash-slice --file docs/POLICY.md --line-start 1 --line-end 10 --json
vesper install-shims rm git --dry-run

# 8. Standalone engines & evolution brakes (JIT, Tournament Arena, Evolution Guard, Tombstone)
vesper --state-dir /path/to/vesper-state jit status --json
vesper --state-dir /path/to/vesper-state tournament immunity-list --json
vesper --state-dir /path/to/vesper-state evolve digest --crystallized 2 --wins 1 --silenced 3 --json
vesper --state-dir /path/to/vesper-state undo tombstone-list --json
```

---

## Directory Map

| Layer | Directory | Current Status |
| :--- | :--- | :--- |
| **Guards & Arbitration (Core)** | `03_guards/` | `redline_guard` (`_redline_ast`, `_redline_crypto`, `_redline_g3`, `_redline_policy`, `_redline_prompt_budget`; tri-protocol `claude-code`/`antigravity`/`generic` + tiered G3 recursive-delete escape prevention + Prompt-Budget Closure Ratchet, Rule Conservation & 2-Bounce Breaker + custom G6 `protected_paths.json` & `guarded_script_patterns` & `scratch_roots` + heredoc/pipe + `shlex`/`ast` + cryptographic G6), `activation_manager` (`vesper activate`/`deactivate` + truthful `doctor --require-active` coverage), `shim_generator` (`vesper install-shims` with shared policy pre-validation), `heal_arbiter` (`immutable_paths` anti-test-tampering + dual-base `patch_diff_path` diagnostics + Seatbelt/bwrap/srt + unattended fail-closed), `undo_journal` (instant snapshots + 30-day same-volume tombstones), `escalation_triage`, `evolution_guard`, `privacy_lint` |
| **Contracts & Kernel (Core)** | `01_contracts/`, `02_kernel/` | 10 JSON Schemas (`envelope`, `finding`, `undo`, `triage`, `constitution`, `jit_receipt`, `council`, `hook_protocol`, `protected_paths`, `rule_ledger`), `adapters` (`GitVcsUndoAdapter`, `MacOsSandboxExecRunner`, `BubblewrapSandboxRunner`, `SrtSandboxRunnerAdapter`, container cgroup memory helpers; `JjVcsUndoAdapter` experimental reserved), `brain_db`, `compiler_6op`, `constitution_compiler`, `fast_scan_cache`, `event_kernel` |
| **Rule Source (Core)** | `00_constitution/` | Dual-layer (software + OS) red-line rule source `redlines.json` protected by local hooks and cryptographic verification |
| **Cockpit (Experimental)** | `04_cockpit/` | Rule-based routing prototype (`intent_compiler`), 7-line decision card & `/usr/bin/say` briefing (`decision_card`), offline zero-external-link cockpit (`cockpit_ui`) |
| **Engines & Playbooks (Experimental)** | `05_engines/`, `06_playbooks/` | `rule_crystallizer`, `_rule_lexicon` & `mutation_tester` (`vesper rules {scan,init-spec,apply,compile,mutate,verify,gate,report,hash-slice}`), `jit_crystallizer`, `tournament_arena`, SQLite FTS5 local index & 1-hop recall (`knowledge_graph`), multiprocess 5-lane blind racer (`nightwatch_racer`); `06_playbooks/prompt_to_code_extraction.md` |

---

## Local Verification, CI & Contributing

Continuous integration runs Python `3.9` on `ubuntu-24.04` and Python `3.11` and `3.12` on `ubuntu-latest`. The workflow verifies the full unit suite, `privacy_lint`, `vesper doctor`, offline zero-dependency wheel install, English-only doc/CLI lint, and Linux `systemd` unit generation. See [the CI workflow](.github/workflows/ci.yml).

```sh
# 1. Run full unit & red-team regression suite (zero .pyc residue)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 2. Run Day-0 zero-privacy gate
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

- Release history: [CHANGELOG.md](CHANGELOG.md).
- Client-neutral hook wire spec & adapter guide: [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md).
- Issues, discussions, and Pull Requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
- Released under the [MIT License](LICENSE).
