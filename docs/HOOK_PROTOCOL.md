# VesperOS Client-Neutral Hook Protocol (`vesper hook <host>`, `v0.0.17`)

The VesperOS pure-Rust hook engine (`vesper hook <host>`, `<= 2.5 ms` cold start, `68/68` strict `hook_guard` conformance vectors, implemented in [`crates/vesper-guard/src/lib.rs`](../crates/vesper-guard/src/lib.rs)) is host-agnostic. In addition to native **Claude Code** (`vesper hook claude`), **Codex** (`vesper hook codex`), **Cursor** (`vesper hook cursor`, plus cross-host camelCase compatibility when Cursor loads `~/.claude/settings.json`), and **Antigravity** (`vesper hook antigravity`) adapters, VesperOS implements a client-neutral JSON stdin/stdout protocol (`vesper hook generic`, `schema_version: "1.0"`).

Any coding agent, IDE extension, or custom orchestrator (Cursor, Codex CLI, Windsurf, OpenHands, or local runners) can integrate all `G1`--`G8` and `Stop` guardrails by piping one JSON object to `stdin` and reading one JSON object from `stdout`.

---

## Wire Contract Invariants

1. **Transport**: Single JSON object on `stdin` -> single JSON object on `stdout`.
2. **Exit Code**: Valid hook invocations (`vesper hook <known-host>`) exit `0` even on malformed payloads so host editors parse the JSON deny envelope cleanly; unknown host names (`vesper hook unknown`) exit `2` with empty `stdout`.
3. **Fail-Closed & Panic-Safe Guarantee**: Empty input, malformed JSON, non-object root, blank `tool`, non-object `tool_input`, unknown `event`, invalid custom G6 policy, or any internal `catch_unwind` recovery returns `decision: "deny"` inside a valid host envelope.
4. **Zero Command Mangling**: On `Allow` or `Neutral` outcomes, `vesper hook` emits `0` `updatedInput` / `updated_input` rewrites so native host approval prompts and Auto Mode classifiers stay intact.

---

## Supported Events & Decisions

| Event | Purpose | Possible `decision` Values | Optional Response Fields |
| :--- | :--- | :--- | :--- |
| `PreToolUse` | Enforce G1 (secrets), G2 (outbound), G3 (destructive & archive traversal), G4 (model lock), G5 (heavy-command fold & prompt budget ratchet + 2-bounce breaker), G6 (constitution & custom protected paths), G7 (attention firewall), G8 (Zero-ACE declarative `PolicyIR` rules) | `allow`, `deny`, `ask` | `reason`, `updated_input` |
| `Stop` | Detect manual hand-off shirking ("please run this manually in your terminal") and bounce back to the agent (`stop_hook_active` loop-safe) | `allow`, `continue`, `deny` | `reason` |
| `PreInvocation` | Inject anti-prompt-injection guidance after untrusted external reads | `allow`, `deny` | `inject_messages`, `reason` |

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

## Neutral Tool-Name & `tool_input` Mapping

| Neutral `tool` Value(s) | Canonical Tool Class | Guard Coverage |
| :--- | :--- | :--- |
| `shell`, `bash`, `exec`, `run_command` | Shell execution | G1--G8 + recursive shell AST, heredoc, pipe, and PAX/ZIP archive analyzer |
| `read`, `read_file` | File read | G1 secret and symlink target blocking |
| `write`, `write_file`, `edit`, `edit_file`, `MultiEdit` | File write / edit | G1, G3 critical root, G5 full-buffer ratchet & rule conservation, G6 protected paths, G8 `PolicyIR` |
| `delete`, `delete_file` | File delete | G1, G3 critical root, G5 conservation, G6 protected paths, G8 `PolicyIR` |
| `search`, `grep` | Search | G1 secret path blocking |
| `subagent`, `spawn_agent` | Subagent dispatch | G4 banned high-cost subagent model rewrite |

---

## CLI Usage

```sh
# Evaluate a generic hook payload with the standalone pure-Rust binary (<= 2.5 ms)
printf '%s\n' '{"protocol":"generic","event":"PreToolUse","tool":"shell","tool_input":{"command":"git status"}}' \
  | vesper hook generic

# Evaluate a Claude Code PreToolUse payload
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | vesper hook claude

# Evaluate a Cursor beforeShellExecution camelCase payload
printf '%s\n' '{"hook_event_name":"beforeShellExecution","command":"git status","cwd":"/tmp"}' \
  | vesper hook cursor
```

---

## Static-Analysis Boundary & `guarded_script_patterns`

`vesper hook` performs deterministic, zero-network static analysis:

- **Analyzed statically**: inline `python -c` code, shell heredocs (`<<` / `<<-`), here-strings (`<<<`), input redirections (`<`), nested `sh -c` / `bash -lc` / `eval` (fail-closed above depth `4`), and literal pipes (`printf | python3`, `echo | sh`, `curl | sh`, `base64 -d | bash`).
- **Not traced dynamically in the hook**: external script files already sitting on disk (such as `python3 ops/promote.py` or `./deploy.sh`).

To govern sensitive external scripts, declare `guarded_script_patterns` in `.vesper/protected_paths.json` (or run commands inside `vesper tx run` for macOS Seatbelt kernel containment and CoW rollback):

```json
{
  "schema_version": "1.0",
  "protected_paths": ["deploy/prod/k8s.yaml"],
  "guarded_script_patterns": ["promote.py", "ops/deploy_*.sh", "**/release_*.py"]
}
```
