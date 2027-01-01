# Prompt-to-Code Rule Extraction Playbook

> **Zero-LLM, Zero-Network Shrink-Only Ceiling Pipeline**: VesperOS enforces hard UTF-8 prompt byte budgets (per-file and transitive prompt-closure ceilings) with a **Monotonic Shrink-Only Ceiling**, a **Rule Conservation Law**, a **2-Bounce Circuit Breaker (`COOLDOWN_DEFER`)**, a deterministic **Prompt Scanner & Declarative Rule Compiler**, and a **Pure-Stdlib AST Mutation Tester (`>= 80%`)**. Subjective editorial/judgment rules stay explicitly preserved as prose (`codifiable: false`), while mechanical checks compile into G8 Zero-ACE declarative `PolicyIR` rules plus 0-token Python 3.9+ stdlib validators.

---

## Why Crystallize Prose Rules into Code?

- Bloated `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SOUL.md`, `MEMORY.md`, and `SKILL.md` files burn recurring prompt tokens on every single turn and encourage LLMs to rationalize around rules during long unattended runs.
- Naive per-file caps are easy to bypass by splitting 1 bloated file into 10 smaller linked files. VesperOS closes that loophole with a **transitive SHA-256-deduplicated prompt-closure budget** (`prompt_closure_budget`) covering local relative Markdown links (`[x](./sub.md)`), `@./sub.md` imports, and `include: sub.md` directives.
- Naive size caps also risk **deadlocking legacy bloated files** or **silently deleting uncompiled rules**. VesperOS prevents both:
  - **Monotonic Byte-Ceiling Anti-Deadlock**: Reading is always allowed, and any edit that strictly shrinks every exceeded byte ceiling (`new_bytes < old_bytes`) is always allowed so a legacy 20 KB prompt can shrink step-by-step without deadlock.
  - **Rule Conservation Law (`[G5:RULE_EVAPORATION_BLOCKED]`)**: Removing or mutating a tracked mechanical rule from a prompt file is blocked unless its validator is `status == "verified"` on disk (exact `validator_sha256` + existing `test_paths`) or a signed `retire_prompt_rule` G6 unlock envelope matches the exact projected prompt bytes.
  - **2-Bounce Circuit Breaker (`[G5:PROMPT_BOUNCE_BREAKER]`)**: After exceeding `prompt_bounce_limit` (default `2`) consecutive denials on the same target, VesperOS emits `"status": "COOLDOWN_DEFER"` so agents stop burning tokens in retry loops.

---

## Complete 7-Step Pipeline (`scan -> compile -> mutate -> verify -> gate -> shrink -> report`)

### Step 0 — Enable Prompt Budgets in `.vesper/protected_paths.json`

Configure optional prompt-budget fields in `<cwd>/.vesper/protected_paths.json` (strict schema: `python/01_contracts/protected_paths.schema.json`; 0.0 ms fast-path overhead when unset):

```json
{
  "schema_version": "1.0",
  "prompt_budgets": {
    "AGENTS.md": 4096,
    "MEMORY.md": 4096,
    "SKILL.md": 4096
  },
  "prompt_closure_budget": 12288,
  "rule_ledger_path": ".vesper/rule_ledger.json",
  "prompt_bounce_limit": 2
}
```

Whenever an agent tries to grow a budgeted prompt (or spill bloat into linked files), `redline_guard.py` blocks the write with `[G5:PROMPT_BUDGET_EXCEEDED]` and returns a machine-readable JSON compile contract pointing directly to this pipeline.

### Step 1 — Scan Prompt Clauses (`vesper rules scan`)

Deterministically partition a prompt document into **mechanical** (`codifiable: true`, with starter `suggested_spec`) vs **judgment** (`codifiable: false`, with explicit `non_codifiable_reason` — never faked into brittle regex):

```sh
vesper rules scan AGENTS.md --repo . --json
```

Each clause includes exact 1-based `[line_start..line_end]`, LF-normalized `source_sha256`, UTF-8 `byte_size`, and `estimated_reducible_bytes`.

### Step 2 — Compile Mechanical Specs into 0-Token Stdlib Validators (`vesper rules compile`)

Compile any of the 6 declarative pure-stdlib rule kinds (`forbid_path`, `forbid_command_pattern`, `require_file_exists`, `max_file_bytes`, `forbid_regex_in_files`, `require_json_keys`) into a standalone validator, an independent `unittest` suite, an optional `finding.json` (with `immutable_paths` pre-locked), and a ready-to-paste `rule_ledger.json` entry:

```sh
vesper rules compile \
  --spec specs/no_env_touch.json \
  --rule-id RULE-001 \
  --validator-out validators/check_no_env.py \
  --test-out tests/test_check_no_env.py \
  --source-file AGENTS.md --line-start 4 --line-end 5 \
  --repo . --json
```

Attempting to compile a `judgment` or `codifiable: false` rule fails closed immediately.

### Step 3 — Verify Validator Strength with Pure-Stdlib AST Mutation Testing (`vesper rules mutate`)

Block hollow stubs (`pass`, constant `return True`, bare `except: pass`) and weak test suites via deterministic single-site AST mutation testing (default kill threshold `>= 0.80`):

```sh
vesper rules mutate \
  --validator validators/check_no_env.py \
  --test tests/test_check_no_env.py \
  --min-score 0.80 --repo . --json
```

### Step 4 — Register & Verify 1-Byte Drift (`vesper rules verify`)

Record the compiled entry (plus any `codifiable: false` judgment rules, optionally marked `"protected_judgment": true` for Rule Conservation) in `.vesper/rule_ledger.json` conforming to [`python/01_contracts/rule_ledger.schema.json`](../01_contracts/rule_ledger.schema.json), then run:

```sh
vesper rules verify --ledger .vesper/rule_ledger.json --repo . --json
```

`verify_ledger()` checks fail-closed schema conformance, strict repository containment (no `..` traversal or symlinks), 1-byte `SOURCE_LINE_DRIFT`, and 1-byte `VALIDATOR_CODE_DRIFT`.

### Step 5 — Run Combined Mutation + Anti-Test-Tampering Gate (`vesper rules gate`)

Run the unified deterministic gate:

```sh
vesper rules gate --ledger .vesper/rule_ledger.json --repo . --mode unattended --json
```

`gate_ledger()` enforces three guarantees:

1. **Fail-Closed Ledger Pre-Check**: Halts immediately if any rule is invalid or drifted.
2. **AST Mutation Gate (default on)**: Runs `run_ast_mutation_test()` on every codifiable rule (`HOLLOW_VALIDATOR` or `MUTATION_SCORE_TOO_LOW` rejects the rule; `--skip-mutation` is strictly opt-in for legacy fast smoke checks).
3. **Anti-Test-Tampering Arbitration & `HOLD / NO-AUTO-MERGE`**: When a rule specifies `finding_path`, runs `HealArbiter` in an isolated `git worktree` with `rule["test_paths"]` enforced as mandatory arbiter-level `immutable_paths`, and emits a 1-card 3-line morning digest strictly defaulting to `HOLD / NO-AUTO-MERGE`.

### Step 6 — Shrink the Prompt Safely

Once a mechanical rule passes gating and is promoted to `"status": "verified"` in `rule_ledger.json` via `vesper rules apply` + `vesper rules promote` (binding its canonical G8 `PolicyIR` `ir_sha256`, live `validator_path` matching `validator_sha256`, and existing `test_paths`), remove its redundant prose slice from `AGENTS.md` / `MEMORY.md` / `SKILL.md`.

- The **Monotonic Byte Ceiling** allows the shrinking edit immediately.
- The **Rule Conservation Law** verifies the rule is conserved in verified code before allowing the prose slice to retire.
- To retire a `"protected_judgment": true` prose rule or an unverified mechanical rule intentionally, sign an offline G6 envelope with `"action": "retire_prompt_rule"` matching the exact projected prompt bytes SHA-256 (strictly separated from `write_protected_rule`, `delete_protected_rule`, and `run_guarded_script`).

### Step 7 — Quantify Real Byte & Token Savings (`vesper rules report`)

Measure exact prompt shrinkage, mechanical vs judgment ratio, and heuristic recurring token savings (`utf8_bytes_div_3.5_heuristic`):

```sh
vesper rules report --ledger .vesper/rule_ledger.json --baseline-bytes 8192 --repo . --json
```

---

## Safety Invariants

- 100% Python 3.9+ stdlib: zero LLM API calls, zero network calls, zero third-party packages.
- Zero fast-path overhead (`<= 19.0 ms` cold start in `redline_guard.py -B -S`) when prompt budgets are unset.
- All ledger, spec, validator, and test files must pass `python/03_guards/privacy_lint.py` with `0` violations.
- Built-in red-line constitution paths (`python/00_constitution/`, `python/03_guards/`) remain locked under G6 cryptographic unlock envelopes and are never weakened.
