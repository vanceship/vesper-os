# VesperOS Client-Neutral Hook Protocol (`--protocol generic`)

VesperOS `03_guards/redline_guard.py` is host-agnostic. In addition to native **Claude Code** (`--protocol claude-code`) and **Antigravity** (`--protocol antigravity`) adapters, `v1.5.0` ships a documented, client-neutral JSON stdin/stdout protocol (`--protocol generic`, `schema_version: "1.0"`) backed by [`01_contracts/hook_protocol.schema.json`](../01_contracts/hook_protocol.schema.json).

Any coding agent, IDE extension, or custom orchestrator (Cursor, Codex CLI, Windsurf, OpenHands, or bespoke local runners) can integrate all G1–G7 red-line guardrails by piping one JSON object to stdin and reading one JSON object from stdout.

---

## Wire Contract Invariants

1. **Transport**: Single JSON object on `stdin` -> single JSON object on `stdout`.
2. **Exit Code**: Always `0`. Never infer allow/deny from process exit codes; always parse `decision`.
3. **Fail-Closed Guarantee**: Empty input, malformed JSON, non-object root, blank `tool`, non-object `tool_input`, unknown `event`, invalid custom G6 policy, or any internal exception returns `decision: "deny"` inside a valid generic envelope.
4. **Fast Cold Start**: Invoke with `PYTHONDONTWRITEBYTECODE=1 python3 -B -S 03_guards/redline_guard.py --protocol generic`.
5. **Auto-Detection (`--protocol auto`)**: When `--protocol auto` is used, `redline_guard.py` deterministically selects `"generic"` if the payload sets `"protocol": "generic"` OR provides the neutral `"event"` key without native Claude Code or Antigravity identification keys.

---

## Supported Events & Decisions

| Event | Purpose | Possible `decision` Values | Optional Response Fields |
| :--- | :--- | :--- | :--- |
| `PreToolUse` | Enforce G1 (secrets), G2 (outbound), G3 (destructive), G4 (model lock), G5 (auto-spill), G6 (constitution & custom protected paths), G7 (attention firewall) | `allow`, `deny`, `ask` | `reason`, `updated_input` |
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
| `shell`, `bash`, `exec`, `run_command` | `run_command` | G1, G2, G3, G4, G5, G6, G7 + AST/heredoc/pipe analyzer |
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

# Evaluate a single generic hook payload directly with fast -B -S startup
printf '%s\n' '{"protocol":"generic","event":"PreToolUse","tool":"shell","tool_input":{"command":"git status"}}' \
  | PYTHONDONTWRITEBYTECODE=1 python3 -B -S 03_guards/redline_guard.py --protocol generic --mode unattended
```

---

## Write Your Own `HookProtocolAdapter`

To integrate a new agent host natively—or wrap `redline_guard.py` from another language—implement four small pure functions matching `HookProtocolAdapter` in `03_guards/redline_guard.py`:

1. **`detect_protocol(parsed, explicit_protocol)`**: Return your protocol name when explicitly requested or when unique top-level keys appear in `parsed` without overlapping `antigravity`, `claude-code`, or `generic`.
2. **`normalize_input(parsed, protocol, event_override)`**: Translate your host's payload into `(canonical_event, raw_event, canonical_payload, original_tool_input)`:
   - Map shell/file/search/subagent tool names into `run_command`, `read_file`, `write_file`, `edit_file`, `delete_file`, `grep_search`, `invoke_subagent`.
   - Map arguments into `CommandLine`, `Path`, `Content`, `Model`.
   - Forward `cwd`, `unattended`/`runMode`, `actorRole`, `unlock_envelope`/`unlock_envelope_path`, and `protected_paths_file`.
3. **`render_output(internal, protocol, raw_event, original_tool_input)`**: Convert canonical `allow` / `deny` / `force_ask` / `continue` / `overwrite` / `injectSteps` into your host's wire schema.
4. **`render_fail_closed(protocol, reason, raw_event)`**: Emit a valid deny payload in your host's wire format whenever parsing, validation, or evaluation fails.

If your host does not require a bespoke wire format, prefer calling `--protocol generic` directly so you inherit all future VesperOS gates with zero adapter maintenance.
