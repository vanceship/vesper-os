# Headless Cloud Sandbox, Shim Topology & Legacy Rule Migration Guide

> **English** | [简体中文](CLOUD_SANDBOX_SHIM_MIGRATION.zh-CN.md)
>
> Applies to VesperOS pure-Rust `v0.0.19` (headless Linux/POSIX cloud sandboxes, CI runners, and upgrades from legacy `v0.0.12` rule ledgers).

---

## 1. Headless / Cloud Sandbox / CI Shim Topology Deployment

When running coding agents in a **headless container, CI runner, or POSIX sandbox without IDE host hooks** (no `~/.claude/settings.json`, `~/.cursor/hooks.json`, or host environment markers), deploy the **13 write-command shim topology** with `--no-profile`:

```sh
vesper activate \
  --shims \
  --policy .vesper/protected_paths.json \
  --preset recommended \
  --bin-dir "$HOME/.local/share/vesper/shims" \
  --rule-ledger .vesper/rule_ledger.json \
  --no-profile

# Prepend the shim directory to the sandbox PATH
export PATH="$HOME/.local/share/vesper/shims:$PATH"
```

### Covered Write-Command Shims (13)

`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`, `install`, `rsync`, `patch`, `tar`, `unzip`

- Each shim is an executable wrapper that evaluates `G1`--`G8` policy checks before delegating to the real OS binary resolved outside `--bin-dir` (preventing infinite recursion when `--bin-dir` is prepended to `PATH`).
- Protected paths in `protected_paths.json` and `forbid_path` rules in `rule_ledger.json` are blocked with non-zero exit status while unprotected scratch operations proceed normally.
- `--no-profile` skips shell rc mutations (`~/.bashrc`, `~/.zshrc`), making CI and container image builds deterministic and repeatable.

---

## 2. Security vs. Output Folding Decoupling

Output folding and security enforcement are **strictly decoupled**:

| Subsystem | Activation Requirement | Headless `env -i` Shell Behavior |
| :--- | :--- | :--- |
| **Security Guards (`G1`--`G8`)** | Always active on `vesper exec`, `vesper hook`, and shims | **Enforced** even with zero IDE markers (`CLAUDECODE`, `CODEX_SANDBOX`, `CURSOR_TRACE_ID`, `ANTIGRAVITY_*`, `ORCA_*` stripped) |
| **Lossless Output Folding** | `VESPER_AGENT_MODE=1` (or host marker / explicit `vesper exec` flags) | Passes stdout/stderr through unchanged unless folding is requested, respecting TTY, NUL, and machine-output locks |

> Do **not** set `VESPER_AGENT_MODE=1` just to enable protection. Leave it unset in plain human/CI terminals if you want raw output; security checks remain enforced.

---

## 3. Migrating Legacy `v0.0.12` Python `re` Lookarounds & Pure-Rust Rule Lifecycle

The pure-Rust `regex` engine enforces linear-time evaluation and deterministically lowers or migrates legacy Python `re` lookarounds such as `(?!...)` / `(?=...)`.

### Step A: Verify and Auto-Migrate Legacy Rules (`vesper rules verify`)

```sh
# Diagnose lookarounds, schema drift, or malformed regexes without modifying disk
vesper rules verify --ledger .vesper/rule_ledger.json --json

# Rewrite supported negative lookaheads into linear patterns + except_patterns
vesper rules verify --ledger .vesper/rule_ledger.json --fix --json

# Confirm exit 0
vesper rules verify --ledger .vesper/rule_ledger.json --json
```

**Example lowering**:
- Legacy Python `re`: `^rm\s+-rf\s+(?!/tmp/safe_scratch)`
- Linear Rust `PolicyIR`: `patterns: ["^rm\\s+-rf\\s+"]` + `except_patterns: ["^rm\\s+-rf\\s+/tmp/safe_scratch"]`

### Step B: Domain-Scoped Fail-Closed Guarantee

If a `verified` `forbid_command_pattern` rule contains a genuinely malformed regex (for example, `^rm\s+([unclosed`):
- The **command domain fails closed** (`decision: "deny"`, `[G8:RULE_COMPILE_ERROR]`) and prints an actionable `vesper rules verify --fix` / `vesper rules demote --rule-id <ID>` hint. It never silently fails open on shell commands.
- **Non-command operations** (for example, unrelated file writes and path checks) and recovery commands (`vesper rules verify`, `vesper rules demote`) stay operational so operators are never locked out.

### Step C: Pure-Rust End-to-End Rule Lifecycle

No Python runtime is required to move a Markdown prohibition clause into a verified G8 lock:

```sh
# 1. Compile codifiable clauses from Markdown into draft PolicyIR candidates
vesper rules compile --workspace . --file AGENTS.md --ledger .vesper/rule_ledger.json --json

# 2. Persist candidate entries into the workspace ledger
vesper rules apply --workspace . --ledger .vesper/rule_ledger.json --json

# 3. Run mutation self-proof and mint a read-only 0400 gate token
vesper rules gate --workspace . --ledger .vesper/rule_ledger.json --rule-id <ID> --json

# 4. Promote the gated rule to verified G8 enforcement
vesper rules promote --workspace . --ledger .vesper/rule_ledger.json --rule-id <ID> --json

# 5. Cleanly revoke a rule at any time
vesper rules demote --workspace . --ledger .vesper/rule_ledger.json --rule-id <ID> --json
```

---

## 4. Integrity Auditing & Hardening (`vesper audit`, `vesper harden`)

```sh
# Check shim, manifest, and ledger integrity (exit 0 = HEALTHY, non-zero = DRIFTED)
vesper audit --json

# Lock manifests, ledger, and shims read-only (0444/0555) or OS-immutable
vesper harden --level immutable --json
```

- **Drift Detection**: Modifying even 1 byte in a shim or policy manifest causes `vesper audit` to exit non-zero (`DRIFTED`) and `vesper doctor --json` to surface defense drift.
- **Container / Non-Root Honest Fallback**: When OS-level immutable flags (e.g. `chflags uchg` / `chattr +i`) are unavailable inside unprivileged containers or non-root Linux sandboxes, `vesper harden --level immutable` applies strict `0444`/`0555` POSIX read-only permissions (L1 fallback), reports the exact active hardening level in `--json`, and exits `0` without claiming kernel immutability it does not hold.
