# VesperOS Client-Neutral Hook Protocol (`--protocol generic`, `v0.0.16`)

VesperOS `python/03_guards/redline_guard.py` (`<= 19.0 ms` Python stdlib) and the `v0.0.16` native Rust hook binary (`target/release/vesper hook <host>`, `<= 2.5 ms` cold start, `68/68` strict conformance parity) are host-agnostic. In addition to native **Claude Code** (`--protocol claude-code` / `vesper hook claude`), **Codex** (`vesper hook codex`), **Cursor** (`vesper hook cursor`, plus seamless cross-host camelCase compatibility when Cursor loads `~/.claude/settings.json`), and **Antigravity** (`--protocol antigravity` / `vesper hook antigravity`) adapters, `v0.0.3+` ships a documented, client-neutral JSON stdin/stdout protocol (`--protocol generic` / `vesper hook generic`, `schema_version: "1.0"`) backed by [`python/01_contracts/hook_protocol.schema.json`](../python/01_contracts/hook_protocol.schema.json).

Any coding agent, IDE extension, or custom orchestrator (Cursor, Codex CLI, Windsurf, OpenHands, or bespoke local runners) can integrate all G1-G8 red-line guardrails by piping one JSON object to stdin and reading one JSON object from stdout.

---

## Wire Contract Invariants

1. **Transport**: Single JSON object on `stdin` -> single JSON object on `stdout`.
2. **Exit Code**: Always `0`. Never infer allow/deny from process exit codes; always parse `decision`.
3. **Fail-Closed Guarantee**: Empty input, malformed JSON, non-object root, blank `tool`, non-object `tool_input`, unknown `event`, invalid custom G6 policy, or any internal exception returns `decision: "deny"` inside a valid generic envelope.
4. **Fast Cold Start**: Invoke with `PYTHONDONTWRITEBYTECODE=1 python3 -B -S python/03_guards/redline_guard.py --protocol generic`.
5. **Auto-Detection (`--protocol auto`)**: When `--protocol auto` is used, `redline_guard.py` deterministically selects `"generic"` if the payload sets `"protocol": "generic"` OR provides the neutral `"event"` key without native Claude Code or Antigravity identification keys.

---

## Supported Events & Decisions

| Event | Purpose | Possible `decision` Values | Optional Response Fields |
| :--- | :--- | :--- | :--- |
| `PreToolUse` | Enforce G1 (secrets), G2 (outbound), G3 (destructive), G4 (model lock), G5 (auto-spill & prompt budget), G6 (constitution & custom protected paths), G7 (attention firewall), G8 (Zero-ACE declarative `PolicyIR` rules) | `allow`, `deny`, `ask` | `reason`, `updated_input` |
| `Stop` | Detect lazy manual hand-offs ("please run this manually in your terminal") and bounce back to the agent | `allow`, `continue`, `deny` | `reason` |
| `PreInvocation` | Inject anti-prompt-injection system guidance after external web/browser/MCP reads | `allow`, `deny` | `inject_messages`, `reason` |

### Response Envelope Shape (`schema_version: "1.0"`)

```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "decision": "allow",
  "reason": "...",
  "updated_input": { "command": "..." },
  "inject_messages": ["..."]
}
```

Optional fields (`reason`, `updated_input`, `inject_messages`) are omitted when not applicable.

---

## Neutral Tool-Name Mapping

`HookProtocolAdapter` normalizes neutral `tool` names (case-insensitively) to VesperOS canonical tool classes while passing unknown non-empty tool names through safely:

| Neutral `tool` Value(s) | Canonical Tool | Guard Coverage |
| :--- | :--- | :--- |
| `shell`, `bash`, `exec`, `run_command` | `run_command` | G1, G2, G3, G4, G5, G6, G7, G8 + AST/heredoc/pipe analyzer |
| `read`, `read_file` | `read_file` | G1 secret path blocking |
| `write`, `write_file` | `write_file` | G1, G3 critical root, G6 built-in & custom protected paths |
| `edit`, `edit_file` | `edit_file` | G1, G3 critical root, G6 built-in & custom protected paths |
| `delete`, `delete_file` | `delete_file` | G1, G3 critical root, G6 (supports `delete_protected_rule` unlock) |
| `search`, `grep` | `grep_search` | G1 secret path blocking |
| `subagent`, `spawn_agent` | `invoke_subagent` | G4 banned high-cost subagent model rewrite |
| `http_fetch`, `web_fetch` | `web_fetch` | External content classification |
| Any other non-empty string | Passthrough | Evaluated against argument paths & outbound tool rules |

## Neutral `tool_input` Key Mapping

| Neutral `tool_input` Key | Canonical Argument Key | Reverse Key in `updated_input` |
| :--- | :--- | :--- |
| `command` | `CommandLine` | `command` |
| `path`, `file_path` | `Path` (and `SearchPath` for `path`) | `path` / `file_path` |
| `content`, `new_content` | `Content` | `content` / `new_content` |
| `model` | `Model` | `model` |

---

## Request & Response Examples

`schema_version` may be omitted and defaults to `"1.0"`. `PreToolUse` requires a non-blank `tool`. If supplied, `tool_input` must be a JSON object.

### 1. `PreToolUse` — Allow Benign Read

Request:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "tool": "read",
  "tool_input": { "path": "README.md" },
  "cwd": "/path/to/workspace"
}
```

Response:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "decision": "allow"
}
```

### 2. `PreToolUse` — Deny Secret Read (G1)

Request:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "tool": "shell",
  "tool_input": { "command": "python3 -c \"print(open('.'+'env').read())\"" },
  "unattended": true
}
```

Response:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "decision": "deny",
  "reason": "[G1:SECRET_ACCESS_BLOCKED] Inline Python accesses restricted secret path '.env'."
}
```

### 3. `PreToolUse` — Safe Rewrite (`updated_input`, G4 Model Lock)

Request:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "tool": "subagent",
  "tool_input": { "model": "opus-max", "prompt": "Summarize test failures" }
}
```

Response:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "decision": "allow",
  "reason": "[G4:MODEL_LOCK_OVERWRITE] Rewrote banned high-cost model 'opus-max' to 'flash'.",
  "updated_input": { "model": "flash", "prompt": "Summarize test failures" }
}
```

### 4. `PreToolUse` — Interactive Confirmation (`ask`, G2 Outbound)

Request:
```json
{
  "event": "PreToolUse",
  "tool": "shell",
  "tool_input": { "command": "git push origin main" },
  "run_mode": "interactive"
}
```

Response:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreToolUse",
  "decision": "ask",
  "reason": "[G2:OUTBOUND_REQUIRES_CONFIRMATION] Outbound push or external write requires explicit human approval."
}
```

### 5. `Stop` — Catch Manual Hand-Off (`continue`)

Request:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "Stop",
  "assistant_message": "Please open your terminal and run pytest yourself.",
  "stop_hook_active": false
}
```

Response:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "Stop",
  "decision": "continue",
  "reason": "[STOP_QA:NO_MANUAL_SHIRK] ..."
}
```

### 6. `PreInvocation` — Untrusted External Content Warning (`inject_messages`)

Request:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreInvocation",
  "last_tool": "web_fetch",
  "previous_step_external": true
}
```

Response:
```json
{
  "protocol": "generic",
  "schema_version": "1.0",
  "event": "PreInvocation",
  "decision": "allow",
  "inject_messages": [
    "[ANTI_INJECTION_GUARD] ..."
  ]
}
```

---

## CLI Usage

```sh
# Generate a client-neutral hook descriptor JSON without modifying home files
vesper install-hooks --client generic --dry-run

# Evaluate a single generic hook payload directly with fast Python -B -S startup (<= 19.0 ms)
printf '%s\n' '{"protocol":"generic","event":"PreToolUse","tool":"shell","tool_input":{"command":"git status"}}' \
  | PYTHONDONTWRITEBYTECODE=1 python3 -B -S python/03_guards/redline_guard.py --protocol generic --mode unattended

# Or evaluate with the offline v0.0.16 native Rust hook binary (<= 2.5 ms, 68/68 strict parity, zero command mangling)
printf '%s\n' '{"protocol":"generic","event":"PreToolUse","tool":"shell","tool_input":{"command":"git status"}}' \
  | target/release/vesper hook generic
```

---

## Static-Analysis Boundary & `guarded_script_patterns`

`redline_guard.py` performs deterministic, zero-network static analysis:

- **Analyzed statically**: inline `python -c` code, shell heredocs (`<<` / `<<-`), here-strings (`<<<`), input redirections (`<`), nested `sh -c` / `bash -lc` / `eval`, and literal pipes (`printf | python3`, `echo | sh`, `curl | sh`, `base64 -d | bash`).
- **Not traced at runtime**: external script files already sitting on disk (for example `python3 scripts/promote.py` or `./deploy.sh`) are **not** executed or traced dynamically by the hook guard.

To govern sensitive external scripts without adding fast-path overhead, declare `guarded_script_patterns` in `.vesper/protected_paths.json` (or `VESPER_PROTECTED_PATHS_FILE`; schema in `python/01_contracts/protected_paths.schema.json`):

```json
{
  "schema_version": "1.0",
  "protected_paths": ["deploy/prod/k8s.yaml"],
  "guarded_script_patterns": ["promote.py", "scripts/deploy_*.sh", "**/release_*.py"]
}
```

When `guarded_script_patterns` is non-empty, `redline_guard.py` detects matching script executions across chained segments (`&&`, `||`, `;`, `|`), wrappers (`env`, `timeout`, `nohup`, `nice`, `sudo`, `doas`, `command`, `exec`, `sh -c`, `bash -lc`, `zsh -c`), `source`/`.`, direct executables (`./promote.py`), and interpreters (`python`, `python3`, `bash`, `sh`, `zsh`, `dash`, `node`, `perl`, `ruby`), while allowing read-only inspection commands (`cat promote.py`, `grep foo promote.py`, `ls promote.py`) and inline `-c`/`-m` invocations unaffected:

- **Interactive mode** (without a signed envelope): returns `decision: "ask"` (`force_ask` in `antigravity`) with `[G6:GUARDED_SCRIPT_CONFIRM]`.
- **Unattended mode** (without a signed envelope): returns `decision: "deny"` with `[G6:GUARDED_SCRIPT_BLOCKED]`.
- **Cryptographic unlock**: pass a signed G6 unlock envelope whose grant uses `"action": "run_guarded_script"`, canonical `target`, and exact 64-hex `content_sha256` matching the regular non-symlink script's raw file bytes. Write/delete grants cannot unlock guarded scripts, and `run_guarded_script` grants cannot unlock file writes or deletes.

---

## Command Shims (`vesper install-shims`)

For environments where an agent client cannot natively mount `PreToolUse` hooks, `vesper install-shims` generates fail-closed POSIX `/bin/sh` wrapper shims that route PATH-resolved commands through `redline_guard.py -B -S --protocol generic`:

```sh
# Preview generated shims without writing to disk (default when --output-dir is omitted)
vesper install-shims rm git --dry-run

# Install executable (0755) shims into an explicit directory with a custom policy
vesper install-shims rm git --policy .vesper/protected_paths.json --mode unattended --output-dir /path/to/vesper-shims
export PATH="/path/to/vesper-shims:$PATH"
```

**Enforcement Boundary**: Command shims intercept **PATH-resolved command invocations only**. They do **not** intercept direct absolute paths (such as `/bin/rm`) or in-process language/OS syscalls (such as Python `os.remove()`). Pair shims with OS sandboxes (`sandbox-exec` / `bwrap`) and native client hooks whenever stronger isolation is required.

---

## Write Your Own `HookProtocolAdapter`

To integrate a new agent host natively—or wrap `redline_guard.py` from another language—implement four small pure functions matching `HookProtocolAdapter` in `python/03_guards/redline_guard.py`:

1. **`detect_protocol(parsed, explicit_protocol)`**: Return your protocol name when explicitly requested or when unique top-level keys appear in `parsed` without overlapping `antigravity`, `claude-code`, or `generic`.
2. **`normalize_input(parsed, protocol, event_override)`**: Translate your host's payload into `(canonical_event, raw_event, canonical_payload, original_tool_input)`:
   - Map shell/file/search/subagent tool names into `run_command`, `read_file`, `write_file`, `edit_file`, `delete_file`, `grep_search`, `invoke_subagent`.
   - Map arguments into `CommandLine`, `Path`, `Content`, `Model`.
   - Forward `cwd`, `unattended`/`runMode`, `actorRole`, `unlock_envelope`/`unlock_envelope_path`, and `protected_paths_file`.
3. **`render_output(internal, protocol, raw_event, original_tool_input)`**: Convert canonical `allow` / `deny` / `force_ask` / `continue` / `overwrite` / `injectSteps` into your host's wire schema.
4. **`render_fail_closed(protocol, reason, raw_event)`**: Emit a valid deny payload in your host's wire format whenever parsing, validation, or evaluation fails.

If your host does not require a bespoke wire format, prefer calling `--protocol generic` directly so you inherit all future VesperOS gates with zero adapter maintenance.

---

## Integration Gotchas

### 1. Minimal Valid `protected_paths.json` (Always Include `"schema_version": "1.0"`)

Both runtime `redline_guard.py` and pre-flight commands (`vesper policy validate`, `vesper install-shims --policy`, `vesper activate --policy`) fail closed when `"schema_version": "1.0"` is omitted or unknown keys appear. Complete minimal example with optional `scratch_roots`:

```json
{
  "schema_version": "1.0",
  "protected_paths": ["deploy/prod/k8s.yaml"],
  "scratch_roots": ["/tmp/my-team-scratch"]
}
```

Validate any policy file before deploying:

```sh
vesper policy validate .vesper/protected_paths.json --json
```

### 2. `finding.patch_diff_path` Resolves Relative to the Finding File's Directory

When calling `HealArbiter` or `vesper arbitrate --repo <repo> --finding <path/to/finding.json>`, relative `patch_diff_path` values resolve against **`finding_base_dir` (the directory containing `finding.json`)**, NOT `repo_dir`. If a patch file cannot be found, `HealArbiter` returns `verdict: "DROPPED"`, `reason: "missing_or_empty_patch"`, and populates `diagnostics` showing both the finding-relative path and the repo-relative path (plus whether each exists).

### 3. Prompt-to-Code `rules` Step Order & One-Command `vesper rules apply`

Manual multi-step `vesper rules` workflows must follow this exact sequence:

```text
compile -> write files -> register ledger -> gate
```

Registering a `rule_ledger.json` entry before the validator or test files exist on disk causes `vesper rules verify` / `gate` to fail closed with `MISSING_VALIDATOR_PATH` or `MISSING_TEST_PATH`. Prefer the transactional one-command workflow instead:

```sh
# 1. Generate a starter declarative rule spec
vesper rules init-spec --kind forbid_path --output specs/no_env.json --json

# 2. Transactionally compile -> AST mutate (>= 80%) -> register ledger -> verify -> gate (auto-rollbacks on any failure; preserves HOLD / NO-AUTO-MERGE)
vesper rules apply --spec specs/no_env.json --repo . --ledger .vesper/rule_ledger.json --json
```

### 4. Activation Lifecycle (`vesper activate` / `deactivate`), Persistence Hints & Honest L1 vs L2 Boundaries

Installing VesperOS alone does not activate shell shims. Use the transactional lifecycle commands:

```sh
# Activate shims, idempotently update shell profile sentinel block, run live probe, and record 0600 activation.json
vesper activate --policy .vesper/protected_paths.json --mode interactive --json

# Export PATH immediately in the current shell session
eval "$(vesper activate --print-env)"

# Emit non-mutating container entrypoint restore script & Dockerfile ENV PATH snippet
vesper activate --dry-run --persist-hint

# Enforce active coverage in CI / container readiness checks (exits 2 unless activation_status == "ACTIVE")
vesper doctor --require-active --json
VESPER_REQUIRE_ACTIVE=1 vesper doctor --json

# Remove verified shims, profile block and state. Use --force to remove a modified block or marked shim.
vesper deactivate --json
```

**Honest L1 vs L2 Coverage Boundary**:
- **L1 (`L1_SHIMS_ONLY`)**: PATH shims are **advisory wrappers** that intercept PATH-resolved command invocations (`rm`, `mv`, `cp`, `dd`, etc.). They do **not** intercept direct absolute binary paths (`/bin/rm`) or in-process calls (`os.remove()`).
- **L2 (`L2_HOOKS` / `L2_HOOKS_AND_SHIMS`)**: Combine native client `PreToolUse` hooks (Claude Code / Antigravity / `--protocol generic`) and OS-level sandboxes (`sandbox-exec` / `bwrap`) for stronger enforcement boundaries.

### 5. Monotonic Prompt-Budget Ceiling (`allow_flat_rewrite`, `closure_scan_roots`, XDG Bounce State & Global Keys)

VesperOS `v0.0.7+` adds strict optional policy fields in `python/01_contracts/protected_paths.schema.json`:

- **`allow_flat_rewrite`** (`boolean`, default `false`): Allows content-changing equal-byte edits (`N == O` with `new_sha != old_sha`) ONLY when `O == B` (at exact budget). Over-budget flat edits (`O > B`) are ALWAYS denied even when `allow_flat_rewrite: true`. True no-ops (`new_sha == old_sha`) and strict shrinks (`N < O`) are always allowed without deadlocking legacy files.
- **`closure_scan_roots`** (`string[]`, optional): Bounds recursive `**` glob expansion inside `prompt_closure_files` (single-level globs use literal-prefix `os.scandir`, never full-tree `os.walk`). Explicitly setting `prompt_closure_files` (including `[]`) disables `DEFAULT_CLOSURE_BASENAMES` fallback.
- **XDG Bounce State Isolation & G6 Protection**: Default bounce counters live outside the workspace at `${XDG_STATE_HOME:-~/.local/state}/vesper/bounce/<scope_policy_sha256[:16]>.json` (`0700` dir, atomic `0600` file, `O_NOFOLLOW` + UID verification, fail-closed `COOLDOWN_DEFER` on tamper, automatic `max(old, new)` migration from legacy `<cwd>/.vesper/prompt_bounce_state.json`). Both the active bounce state path and the legacy workspace path are automatically protected under G6 whenever a prompt-budget policy is active.
- **Dual-Domain Global Absolute Keys**: Keys beginning with `/` or `~/` in `prompt_budgets` or `prompt_closure_files` are matched globally across any `cwd` without folding into workspace-relative filenames or triggering `OUTSIDE_CWD`. Explicitly declared global absolute keys support controlled 1-hop symlinks to same-UID regular non-secret, non-system files; workspace-relative files, globs, and descendants remain strictly zero-tolerance for symlinks.

### 6. Custom `--state-file` Propagation & `activation.pointer.json`

When `vesper activate --state-file <custom-path>` commits a non-default state file:
- `--print-env`, the managed shell profile sentinel block, and `--persist-hint` (`entrypoint_restore_script` `--state-file` + `export VESPER_ACTIVATION_STATE_FILE=...` and Dockerfile `ENV VESPER_ACTIVATION_STATE_FILE="..."`) all propagate the custom state path with proper quoting/escaping.
- An atomic `0600` pointer file (`${XDG_STATE_HOME:-~/.local/state}/vesper/activation.pointer.json`, `{"schema_version": "1.0", "redirect": "<abs_state_file>"}`) is written in the default XDG state directory (rolled back on failure and removed cleanly by `vesper deactivate`).
- `vesper doctor` and `vesper deactivate` resolve the state file strictly in order: `CLI --state-file` > `VESPER_ACTIVATION_STATE_FILE` > `activation.pointer.json` > default `activation.json`, reporting `state_source` (`"cli" | "env" | "pointer" | "default"`) and flagging `DRIFT` if `VESPER_ACTIVATION_STATE_FILE` and `activation.pointer.json` disagree.

### 7. VesperOS `v0.0.8+`: G8 Zero-ACE Declarative IR, 13-Command Preset, Inline SHA Drift Gate, Hardening & Audit

- **G8 Zero-ACE Declarative IR (`python/03_guards/_redline_g8.py`)**: `vesper rules compile` / `apply` emit canonical pure-data IR (`{"schema_version": "1.0", "kind": ..., "params": ...}`) and `ir_sha256`. The runtime guard evaluates ONLY `status == "verified"` IR entries directly—it NEVER imports, `exec`s, `eval`s, or subprocesses `validators/*.py`. `vesper rules gate` is strictly read-only and emits a bound `gate_receipt` whose freshness is cryptographically hash-bound to the current spec, IR, validator, and ledger digests (no wall-clock expiration window); explicit `vesper rules promote` requires interactive TTY confirmation, a signed `promote_rule` G6 unlock envelope, or a read-only CI approval token file bound to `ir_sha256`. Violations emit `[G8:CRYSTALLIZED_RULE_VIOLATION]`. When a rule ledger is active, verified `forbid_command_pattern` rules are also checked on fast-path read-only shell commands, while `[G8:INTEGRITY_DRIFT]` fails closed on mutating operations and remains non-bricking for read-only shell commands.
- **Sourceless Pure-Spec Mode**: `vesper rules apply --no-source` (or `--pure-spec`, or `"source_file": null` / `"source_mode": "pure_spec"` in spec JSON) registers rules without a source prompt file (`origin: "pure_spec"`, `evaporation_check: "skipped"`) and never grants prompt-budget ceiling clause-evaporation exemptions.
- **13-Command Write Shim Preset & Inline SHA Drift Gate**: `vesper activate --preset recommended` (alias `--preset writes`) wraps `rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, and `unzip`, writing XDG `0600` `defense_manifest.json` and pinning `VESPER_POLICY_SHA256` / `VESPER_DEFENSE_MANIFEST` into shims. Every shim and mutating guard invocation hashes the exact policy buffer read from a single `O_NOFOLLOW` file descriptor and verifies sibling defense entries (`lstat` fast path + `O_NOFOLLOW` fallback), failing closed with `[G6:DEFENSE_DRIFT]` (exit `126`) on any byte tamper while preserving `<= 19.0 ms` cold start on benign read-only fast paths.
- **Reversible Hardening & One-Shot Audit**: `vesper harden --level standard|immutable` writes an XDG `0600` WAL (`harden_state.json`) before locking static defense files only (never `bounce/`, never `schg`; auto-probes macOS `chflags uchg` / Linux `chattr +i` with honest `L1_CHMOD_ONLY` degradation). `vesper unharden [--recover] [--for-envelope <path>]` restores flags then modes in reverse order verifying `(st_dev, st_ino)` even when `policy.json` is corrupt or missing. `vesper audit --json` runs one-shot zero-daemon checks returning exit codes `0` (healthy), `10` (defense drift), `11` (harden lapsed), `12` (G8 integrity / PATH shadow), `13` (expired unlock envelope), or `2` (usage / corrupt config).

### 8. VesperOS `v0.0.11+`: Full-Duplex Native Rust Hook Parity (`crates/vesper-guard`)

- **100% Conformance Parity (`68/68`)**: Building the offline Rust workspace (`cargo build --release --offline`) produces `target/release/vesper hook <claude|codex|cursor|antigravity|generic>`, achieving `68/68` strict G1-G8 decision parity against `conformance/run_oracle.py --rust-bin target/release/vesper --strict-rust-decisions`.
- **Zero-Command-Mangling & `catch_unwind` Fail-Safety**: `Allow` and `Neutral` decisions never emit `updatedInput`, `updated_input`, or `overwrite` fields and never re-quote shell strings. Every hook evaluation runs inside `std::panic::catch_unwind` with `<= 2.5 ms` release cold-start medians.
